"""Hardened local registry for portable avatar and voice packs."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from tutorial_craft.models import (
    PACK_ID_RE,
    AvatarPack,
    AvatarProviderKind,
    BubbleStyle,
    ConsentAttestation,
    SubjectType,
    VoicePack,
    VoiceProviderKind,
)
from tutorial_craft.security import (
    MAX_AUDIO_BYTES,
    MAX_AVATAR_VIDEO_BYTES,
    MAX_AVATAR_VIDEO_DURATION_SEC,
    MAX_CONFIG_FILE_BYTES,
    MAX_IMAGE_BYTES,
    MAX_IMAGE_DIM,
    MAX_VOICE_REF_DURATION_SEC,
    MIN_VOICE_REF_DURATION_SEC,
    SecurityError,
    assert_no_user_symlinks_in_ancestors,
    enforce_owner_only_permissions,
    inspect_image_metadata,
    safe_extract_zip,
    safe_resolve_under,
    sha256_file,
    strip_image_metadata,
    validate_audio_file,
    validate_image_file,
    validate_video_file,
)

MAX_AVATAR_PACK_TOTAL_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_VOICE_PACK_TOTAL_BYTES = 30 * 1024 * 1024  # 30 MiB

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
VIDEO_EXTS = {".mp4", ".mov", ".webm"}
AUDIO_EXTS = {".wav", ".mp3"}


class PackError(SecurityError):
    """Base error for pack validation, integrity, and registry failures."""


class PackExistsError(PackError, FileExistsError):
    """Raised when importing a pack ID that already exists and overwrite=False."""


class PackNotFoundError(PackError, FileNotFoundError):
    """Raised when a requested pack ID does not exist in the registry."""


@dataclass(frozen=True)
class ResolvedAvatarPack:
    pack: AvatarPack
    pack_dir: Path
    asset_path: Path


@dataclass(frozen=True)
class ResolvedVoicePack:
    pack: VoicePack
    pack_dir: Path
    reference_audio_path: Path | None


def resolve_packs_dir(packs_dir: Path | str | None = None) -> Path:
    """Resolve the managed pack root directory with CLI > env > default precedence."""
    if packs_dir is not None:
        root = Path(packs_dir).expanduser()
    elif os.environ.get("TUTORIAL_CRAFT_PACKS_DIR"):
        root = Path(os.environ["TUTORIAL_CRAFT_PACKS_DIR"]).expanduser()
    else:
        root = Path.home() / ".tutorial-craft" / "packs"

    try:
        assert_no_user_symlinks_in_ancestors(root)
    except SecurityError as exc:
        raise PackError(str(exc)) from exc
    if os.path.lexists(root) and os.path.islink(root):
        raise PackError(f"Packs directory must not be a symlink: {root}")
    for sub in ("avatars", "voices"):
        sub_path = root / sub
        if os.path.lexists(sub_path) and os.path.islink(sub_path):
            raise PackError(f"Packs subdirectory must not be a symlink: {sub_path}")
    return root


def _read_pack_manifest_json(manifest_path: Path, label: str) -> dict[str, Any]:
    if os.path.islink(manifest_path) or not manifest_path.is_file():
        raise PackError(f"{label} must be a regular non-symlink file")
    size = manifest_path.stat().st_size
    if size > MAX_CONFIG_FILE_BYTES:
        raise PackError(
            f"{label} exceeds max manifest size ({size} > {MAX_CONFIG_FILE_BYTES} bytes)"
        )
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackError(f"Failed to parse {label}: {exc}") from exc
    if not isinstance(data, dict):
        raise PackError(f"{label} must be a JSON object")
    return data


def _enforce_pack_tree_permissions(pack_dir: Path) -> None:
    enforce_owner_only_permissions(pack_dir, is_dir=True)
    for dirpath, dirnames, filenames in os.walk(pack_dir, followlinks=False):
        for d in dirnames:
            enforce_owner_only_permissions(Path(dirpath) / d, is_dir=True)
        for f in filenames:
            enforce_owner_only_permissions(Path(dirpath) / f, is_dir=False)


def _validate_pack_id(pack_id: str) -> str:
    if not PACK_ID_RE.fullmatch(pack_id):
        raise PackError(
            f"Invalid pack ID {pack_id!r}: must match {PACK_ID_RE.pattern}"
        )
    return pack_id


def _assert_tree_no_symlinks_and_size(root: Path, max_bytes: int) -> int:
    if os.path.lexists(root) and os.path.islink(root):
        raise PackError(f"Symlink refused at {root}")
    if root.is_file():
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(root, flags)
        os.close(fd)
        size = root.stat().st_size
        if size > max_bytes:
            raise PackError(f"Source file exceeds pack size cap ({size} > {max_bytes})")
        return size

    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for d in dirnames:
            dp = Path(dirpath) / d
            if os.path.islink(dp):
                raise PackError(f"Symlink directory refused in pack source: {dp}")
        for f in filenames:
            fp = Path(dirpath) / f
            if os.path.islink(fp):
                raise PackError(f"Symlink file refused in pack source: {fp}")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(fp, flags)
            os.close(fd)
            total += fp.stat().st_size
            if total > max_bytes:
                raise PackError(f"Pack total uncompressed size exceeds cap ({max_bytes} bytes)")
    return total


def _find_single_file_by_ext(root: Path, exts: set[str], label: str) -> Path:
    matches = sorted(
        p
        for p in root.rglob("*")
        if p.is_file() and not p.is_symlink() and p.suffix.lower() in exts
    )
    if not matches:
        raise PackError(f"No supported {label} file found in {root}")
    if len(matches) > 1:
        raise PackError(
            f"Multiple {label} candidates found in {root}; include a manifest JSON to disambiguate"
        )
    return matches[0]


def _atomic_install_pack_dir(
    staging_dir: Path,
    dest_dir: Path,
    *,
    overwrite: bool,
) -> None:
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(dest_dir):
        if os.path.islink(dest_dir):
            raise PackError(f"Refusing to overwrite symlinked pack path: {dest_dir}")
        if not overwrite:
            raise PackExistsError(
                f"Pack {dest_dir.name!r} already exists; pass overwrite=True to replace"
            )
        backup_dir = dest_dir.parent / f".backup-{dest_dir.name}-{os.getpid()}"
        if backup_dir.exists():
            shutil.rmtree(backup_dir)
        os.replace(dest_dir, backup_dir)
        try:
            os.replace(staging_dir, dest_dir)
        except Exception:
            if not dest_dir.exists() and backup_dir.exists():
                os.replace(backup_dir, dest_dir)
            raise
        shutil.rmtree(backup_dir, ignore_errors=True)
    else:
        os.replace(staging_dir, dest_dir)


def import_avatar_pack(
    source_path: Path | str,
    *,
    avatar_id: str,
    name: str,
    consent_attested: bool,
    subject_type: SubjectType,
    source_note: str,
    provider: AvatarProviderKind = "bubble",
    provider_config: dict[str, Any] | None = None,
    accent_color: str | None = None,
    bubble_shape: BubbleStyle = "circle",
    overwrite: bool = False,
    packs_dir: Path | str | None = None,
) -> AvatarPack:
    """Validate and import an avatar pack from a local file, directory, or .zip bundle."""
    _validate_pack_id(avatar_id)
    consent = ConsentAttestation(
        consent_attested=consent_attested,
        subject_type=subject_type,
        source_note=source_note,
    )

    packs_root = resolve_packs_dir(packs_dir)
    dest_dir = safe_resolve_under(packs_root / "avatars", avatar_id, must_exist=False)
    if os.path.lexists(dest_dir) and not overwrite:
        if os.path.islink(dest_dir):
            raise PackError(f"Symlinked destination pack path refused: {dest_dir}")
        raise PackExistsError(
            f"Avatar pack {avatar_id!r} already exists; pass overwrite=True to replace"
        )

    src = Path(source_path)
    if os.path.lexists(src) and os.path.islink(src):
        raise PackError(f"Symlink source refused: {src}")
    if not src.exists():
        raise PackNotFoundError(f"Avatar source path does not exist: {src}")

    with tempfile.TemporaryDirectory(prefix="tc_avatar_src_") as tmp_extract_raw, tempfile.TemporaryDirectory(
        prefix="tc_avatar_stage_"
    ) as tmp_stage_raw:
        tmp_extract = Path(tmp_extract_raw)
        tmp_stage = Path(tmp_stage_raw)

        if src.is_file() and src.suffix.lower() == ".zip":
            safe_extract_zip(src, tmp_extract, max_uncompressed_bytes=MAX_AVATAR_PACK_TOTAL_BYTES)
            work_root = tmp_extract
            _assert_tree_no_symlinks_and_size(work_root, MAX_AVATAR_PACK_TOTAL_BYTES)
        elif src.is_dir():
            _assert_tree_no_symlinks_and_size(src, MAX_AVATAR_PACK_TOTAL_BYTES)
            work_root = src
        elif src.is_file():
            _assert_tree_no_symlinks_and_size(src, MAX_AVATAR_PACK_TOTAL_BYTES)
            work_root = src
        else:
            raise PackError(f"Unsupported avatar source path type: {src}")

        asset_src: Path
        if work_root.is_file():
            asset_src = work_root
        else:
            manifest_candidates = [
                p
                for p in work_root.rglob("avatar.json")
                if p.is_file() and not p.is_symlink()
            ]
            if len(manifest_candidates) > 1:
                raise PackError("Multiple avatar.json manifests found in pack source")
            if manifest_candidates:
                manifest_path = manifest_candidates[0]
                manifest_data = _read_pack_manifest_json(
                    manifest_path, "avatar.json in pack source"
                )
                if not isinstance(manifest_data.get("asset_path"), str):
                    raise PackError("avatar.json in source must define string 'asset_path'")
                asset_src = safe_resolve_under(
                    manifest_path.parent,
                    manifest_data["asset_path"],
                    must_exist=True,
                )
            else:
                asset_src = _find_single_file_by_ext(
                    work_root, IMAGE_EXTS | VIDEO_EXTS, "avatar media"
                )

        ext = asset_src.suffix.lower()
        if ext in IMAGE_EXTS:
            validate_image_file(
                asset_src,
                max_bytes=MAX_IMAGE_BYTES,
                max_width=MAX_IMAGE_DIM,
                max_height=MAX_IMAGE_DIM,
            )
            media_type: Literal["image", "video"] = "image"
        elif ext in VIDEO_EXTS:
            validate_video_file(
                asset_src,
                max_bytes=MAX_AVATAR_VIDEO_BYTES,
                max_duration_sec=MAX_AVATAR_VIDEO_DURATION_SEC,
            )
            media_type = "video"
        else:
            raise PackError(f"Unsupported avatar media extension: {ext!r}")

        target_filename = asset_src.name
        staged_pack_dir = tmp_stage / avatar_id
        staged_pack_dir.mkdir(parents=True, exist_ok=True)
        staged_asset = safe_resolve_under(staged_pack_dir, target_filename, must_exist=False)
        shutil.copyfile(asset_src, staged_asset)
        if media_type == "image":
            strip_image_metadata(staged_asset)
            remaining_meta = inspect_image_metadata(staged_asset)
            if remaining_meta:
                raise PackError(
                    f"Image metadata remained after stripping: {', '.join(remaining_meta)}"
                )
        asset_sha = sha256_file(staged_asset)

        pack = AvatarPack(
            id=avatar_id,
            name=name,
            provider=provider,
            asset_path=target_filename,
            asset_sha256=asset_sha,
            media_type=media_type,
            accent_color=accent_color,
            bubble_shape=bubble_shape,
            consent=consent,
            provider_config=dict(provider_config or {}),
        )
        manifest_out = staged_pack_dir / "avatar.json"
        manifest_out.write_text(
            json.dumps(pack.model_dump(), indent=2) + "\n", encoding="utf-8"
        )

        # Stage under <packs_root>/avatars for atomic os.replace on same filesystem
        avatars_root = packs_root / "avatars"
        avatars_root.mkdir(parents=True, exist_ok=True)
        enforce_owner_only_permissions(packs_root, is_dir=True)
        enforce_owner_only_permissions(avatars_root, is_dir=True)
        same_fs_stage = Path(
            tempfile.mkdtemp(prefix=f".stage-{avatar_id}-", dir=str(avatars_root))
        )
        try:
            shutil.copytree(staged_pack_dir, same_fs_stage, dirs_exist_ok=True)
            _enforce_pack_tree_permissions(same_fs_stage)
            _atomic_install_pack_dir(same_fs_stage, dest_dir, overwrite=overwrite)
            _enforce_pack_tree_permissions(dest_dir)
        except Exception:
            shutil.rmtree(same_fs_stage, ignore_errors=True)
            raise

    return pack


def import_voice_pack(
    *,
    voice_id: str,
    name: str,
    voice_name: str,
    consent_attested: bool,
    subject_type: SubjectType,
    source_note: str,
    source_path: Path | str | None = None,
    provider: VoiceProviderKind = "mock",
    provider_config: dict[str, Any] | None = None,
    style_prompt: str | None = None,
    sample_rate_hz: int = 24000,
    overwrite: bool = False,
    packs_dir: Path | str | None = None,
) -> VoicePack:
    """Validate and import a voice pack (preset-only or with a 5-30s cloning reference clip)."""
    _validate_pack_id(voice_id)
    consent = ConsentAttestation(
        consent_attested=consent_attested,
        subject_type=subject_type,
        source_note=source_note,
    )

    packs_root = resolve_packs_dir(packs_dir)
    dest_dir = safe_resolve_under(packs_root / "voices", voice_id, must_exist=False)
    if os.path.lexists(dest_dir) and not overwrite:
        if os.path.islink(dest_dir):
            raise PackError(f"Symlinked destination pack path refused: {dest_dir}")
        raise PackExistsError(
            f"Voice pack {voice_id!r} already exists; pass overwrite=True to replace"
        )

    with tempfile.TemporaryDirectory(prefix="tc_voice_src_") as tmp_extract_raw, tempfile.TemporaryDirectory(
        prefix="tc_voice_stage_"
    ) as tmp_stage_raw:
        tmp_extract = Path(tmp_extract_raw)
        staged_pack_dir = Path(tmp_stage_raw) / voice_id
        staged_pack_dir.mkdir(parents=True, exist_ok=True)

        ref_filename: str | None = None
        ref_sha256: str | None = None

        if source_path is not None:
            src = Path(source_path)
            if os.path.lexists(src) and os.path.islink(src):
                raise PackError(f"Symlink source refused: {src}")
            if not src.exists():
                raise PackNotFoundError(f"Voice source path does not exist: {src}")

            ref_src: Path | None = None
            if src.is_file() and src.suffix.lower() == ".zip":
                safe_extract_zip(src, tmp_extract, max_uncompressed_bytes=MAX_VOICE_PACK_TOTAL_BYTES)
                _assert_tree_no_symlinks_and_size(tmp_extract, MAX_VOICE_PACK_TOTAL_BYTES)
                work_root = tmp_extract
            elif src.is_dir():
                _assert_tree_no_symlinks_and_size(src, MAX_VOICE_PACK_TOTAL_BYTES)
                work_root = src
            elif src.is_file():
                _assert_tree_no_symlinks_and_size(src, MAX_VOICE_PACK_TOTAL_BYTES)
                work_root = src
            else:
                raise PackError(f"Unsupported voice source path type: {src}")

            if work_root.is_file():
                ref_src = work_root
            else:
                manifest_candidates = [
                    p
                    for p in work_root.rglob("voice.json")
                    if p.is_file() and not p.is_symlink()
                ]
                if len(manifest_candidates) > 1:
                    raise PackError("Multiple voice.json manifests found in pack source")
                if manifest_candidates:
                    mpath = manifest_candidates[0]
                    mdata = _read_pack_manifest_json(mpath, "voice.json in pack source")
                    rel_ref = mdata.get("reference_audio_path")
                    if rel_ref is not None:
                        if not isinstance(rel_ref, str):
                            raise PackError("voice.json reference_audio_path must be a string")
                        ref_src = safe_resolve_under(mpath.parent, rel_ref, must_exist=True)
                else:
                    ref_src = _find_single_file_by_ext(work_root, AUDIO_EXTS, "voice reference audio")

            if ref_src is not None:
                if ref_src.suffix.lower() not in AUDIO_EXTS:
                    raise PackError(
                        f"Unsupported voice reference audio extension: {ref_src.suffix.lower()!r}"
                    )
                audio_meta = validate_audio_file(
                    ref_src,
                    max_bytes=MAX_AUDIO_BYTES,
                    min_duration_sec=MIN_VOICE_REF_DURATION_SEC,
                    max_duration_sec=MAX_VOICE_REF_DURATION_SEC,
                )
                sample_rate_hz = int(audio_meta["sample_rate_hz"])
                ref_filename = ref_src.name
                staged_ref = safe_resolve_under(staged_pack_dir, ref_filename, must_exist=False)
                shutil.copyfile(ref_src, staged_ref)
                ref_sha256 = sha256_file(staged_ref)

        pack = VoicePack(
            id=voice_id,
            name=name,
            provider=provider,
            voice_name=voice_name,
            style_prompt=style_prompt,
            reference_audio_path=ref_filename,
            reference_audio_sha256=ref_sha256,
            sample_rate_hz=sample_rate_hz,
            consent=consent,
            provider_config=dict(provider_config or {}),
        )
        manifest_out = staged_pack_dir / "voice.json"
        manifest_out.write_text(
            json.dumps(pack.model_dump(), indent=2) + "\n", encoding="utf-8"
        )

        voices_root = packs_root / "voices"
        voices_root.mkdir(parents=True, exist_ok=True)
        enforce_owner_only_permissions(packs_root, is_dir=True)
        enforce_owner_only_permissions(voices_root, is_dir=True)
        same_fs_stage = Path(
            tempfile.mkdtemp(prefix=f".stage-{voice_id}-", dir=str(voices_root))
        )
        try:
            shutil.copytree(staged_pack_dir, same_fs_stage, dirs_exist_ok=True)
            _enforce_pack_tree_permissions(same_fs_stage)
            _atomic_install_pack_dir(same_fs_stage, dest_dir, overwrite=overwrite)
            _enforce_pack_tree_permissions(dest_dir)
        except Exception:
            shutil.rmtree(same_fs_stage, ignore_errors=True)
            raise

    return pack


def resolve_avatar_pack(
    avatar_id: str,
    *,
    packs_dir: Path | str | None = None,
) -> ResolvedAvatarPack:
    """Load an avatar pack, verify no symlinks, and re-verify asset SHA-256."""
    _validate_pack_id(avatar_id)
    packs_root = resolve_packs_dir(packs_dir)
    avatars_root = packs_root / "avatars"
    if not avatars_root.exists():
        raise PackNotFoundError(f"Avatar pack {avatar_id!r} not found (no avatars directory)")

    try:
        pack_dir = safe_resolve_under(avatars_root, avatar_id, must_exist=True)
    except SecurityError as exc:
        if not os.path.lexists(avatars_root / avatar_id):
            raise PackNotFoundError(f"Avatar pack {avatar_id!r} not found") from exc
        raise PackError(str(exc)) from exc

    manifest_path = safe_resolve_under(pack_dir, "avatar.json", must_exist=True)
    data = _read_pack_manifest_json(manifest_path, f"avatar.json for {avatar_id!r}")

    try:
        pack = AvatarPack.model_validate(data)
    except ValidationError as exc:
        raise PackError(f"Invalid avatar.json schema for {avatar_id!r}: {exc}") from exc
    if pack.id != avatar_id:
        raise PackError(f"Avatar pack directory {avatar_id!r} does not match manifest id {pack.id!r}")

    asset_path = safe_resolve_under(pack_dir, pack.asset_path, must_exist=True)
    actual_sha = sha256_file(asset_path)
    if actual_sha != pack.asset_sha256:
        raise PackError(
            f"SHA-256 mismatch for avatar pack {avatar_id!r}: expected {pack.asset_sha256}, got {actual_sha}"
        )
    return ResolvedAvatarPack(pack=pack, pack_dir=pack_dir, asset_path=asset_path)


def resolve_voice_pack(
    voice_id: str,
    *,
    packs_dir: Path | str | None = None,
) -> ResolvedVoicePack:
    """Load a voice pack, verify no symlinks, and re-verify reference audio SHA-256 if present."""
    _validate_pack_id(voice_id)
    packs_root = resolve_packs_dir(packs_dir)
    voices_root = packs_root / "voices"
    if not voices_root.exists():
        raise PackNotFoundError(f"Voice pack {voice_id!r} not found (no voices directory)")

    try:
        pack_dir = safe_resolve_under(voices_root, voice_id, must_exist=True)
    except SecurityError as exc:
        if not os.path.lexists(voices_root / voice_id):
            raise PackNotFoundError(f"Voice pack {voice_id!r} not found") from exc
        raise PackError(str(exc)) from exc

    manifest_path = safe_resolve_under(pack_dir, "voice.json", must_exist=True)
    data = _read_pack_manifest_json(manifest_path, f"voice.json for {voice_id!r}")

    try:
        pack = VoicePack.model_validate(data)
    except ValidationError as exc:
        raise PackError(f"Invalid voice.json schema for {voice_id!r}: {exc}") from exc
    if pack.id != voice_id:
        raise PackError(f"Voice pack directory {voice_id!r} does not match manifest id {pack.id!r}")

    ref_path: Path | None = None
    if pack.reference_audio_path is not None:
        ref_path = safe_resolve_under(pack_dir, pack.reference_audio_path, must_exist=True)
        actual_sha = sha256_file(ref_path)
        if actual_sha != pack.reference_audio_sha256:
            raise PackError(
                f"SHA-256 mismatch for voice pack {voice_id!r}: expected {pack.reference_audio_sha256}, got {actual_sha}"
            )
    return ResolvedVoicePack(pack=pack, pack_dir=pack_dir, reference_audio_path=ref_path)


def list_packs(
    kind: Literal["all", "avatar", "voice"] = "all",
    *,
    packs_dir: Path | str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """List installed avatar and/or voice packs with verified metadata."""
    packs_root = resolve_packs_dir(packs_dir)
    result: dict[str, list[dict[str, Any]]] = {"avatars": [], "voices": []}

    if kind in {"all", "avatar"}:
        avatars_dir = packs_root / "avatars"
        if avatars_dir.exists():
            for entry in sorted(avatars_dir.iterdir()):
                if entry.name.startswith("."):
                    continue
                if os.path.islink(entry):
                    raise PackError(f"Symlink pack entry refused: {entry}")
                if entry.is_dir():
                    resolved = resolve_avatar_pack(entry.name, packs_dir=packs_root)
                    result["avatars"].append(
                        {
                            "id": resolved.pack.id,
                            "name": resolved.pack.name,
                            "provider": resolved.pack.provider,
                            "media_type": resolved.pack.media_type,
                            "asset_sha256": resolved.pack.asset_sha256,
                            "consent": resolved.pack.consent.model_dump(),
                            "pack_dir": str(resolved.pack_dir),
                        }
                    )

    if kind in {"all", "voice"}:
        voices_dir = packs_root / "voices"
        if voices_dir.exists():
            for entry in sorted(voices_dir.iterdir()):
                if entry.name.startswith("."):
                    continue
                if os.path.islink(entry):
                    raise PackError(f"Symlink pack entry refused: {entry}")
                if entry.is_dir():
                    resolved = resolve_voice_pack(entry.name, packs_dir=packs_root)
                    result["voices"].append(
                        {
                            "id": resolved.pack.id,
                            "name": resolved.pack.name,
                            "provider": resolved.pack.provider,
                            "voice_name": resolved.pack.voice_name,
                            "reference_audio_sha256": resolved.pack.reference_audio_sha256,
                            "consent": resolved.pack.consent.model_dump(),
                            "pack_dir": str(resolved.pack_dir),
                        }
                    )

    return result


def delete_pack(
    kind: Literal["avatar", "voice"],
    pack_id: str,
    *,
    packs_dir: Path | str | None = None,
) -> Path:
    """Safely delete a confined pack directory after validating its manifest marker."""
    _validate_pack_id(pack_id)
    packs_root = resolve_packs_dir(packs_dir)
    sub_name = "avatars" if kind == "avatar" else "voices"
    base = packs_root / sub_name
    if not base.exists():
        raise PackNotFoundError(f"{kind} pack {pack_id!r} not found")

    try:
        pack_dir = safe_resolve_under(base, pack_id, must_exist=True)
    except SecurityError as exc:
        if not os.path.lexists(base / pack_id):
            raise PackNotFoundError(f"{kind} pack {pack_id!r} not found") from exc
        raise PackError(str(exc)) from exc

    if not pack_dir.is_dir():
        raise PackError(f"Pack path is not a directory: {pack_dir}")

    _assert_tree_no_symlinks_and_size(
        pack_dir, max(MAX_AVATAR_PACK_TOTAL_BYTES, MAX_VOICE_PACK_TOTAL_BYTES)
    )

    manifest_name = "avatar.json" if kind == "avatar" else "voice.json"
    try:
        manifest_path = safe_resolve_under(pack_dir, manifest_name, must_exist=True)
    except SecurityError as exc:
        raise PackError(
            f"Refusing to delete {pack_dir}: missing valid {manifest_name} marker"
        ) from exc

    data = _read_pack_manifest_json(manifest_path, manifest_name)
    try:
        pack: AvatarPack | VoicePack
        if kind == "avatar":
            pack = AvatarPack.model_validate(data)
        else:
            pack = VoicePack.model_validate(data)
    except ValidationError as exc:
        raise PackError(
            f"Refusing to delete {pack_dir}: invalid {manifest_name} schema: {exc}"
        ) from exc
    if pack.id != pack_id:
        raise PackError(
            f"Refusing to delete {pack_dir}: manifest id {pack.id!r} does not match {pack_id!r}"
        )

    shutil.rmtree(pack_dir)
    return pack_dir
