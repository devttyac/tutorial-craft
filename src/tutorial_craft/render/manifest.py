"""Manifest builder and validator for rendered tutorial artifacts."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from tutorial_craft.models import (
    ManifestChapter,
    ManifestScenePresenter,
    ManifestTutorial,
    PresenterRef,
    Timeline,
    TutorialsManifest,
)
from tutorial_craft.security import (
    SecurityError,
    probe_media,
    safe_resolve_under,
    sha256_file,
    validate_image_file,
)


class ManifestError(RuntimeError):
    """Raised when tutorial output verification or manifest publishing fails."""


def _validate_mp4_streams(mp4_path: Path) -> None:
    try:
        probe = probe_media(mp4_path)
    except SecurityError as exc:
        raise ManifestError(f"ffprobe failed on {mp4_path.name}: {exc}") from exc

    streams = probe.get("streams") or []
    has_video = any(s.get("codec_type") == "video" for s in streams)
    has_audio = any(s.get("codec_type") == "audio" for s in streams)
    if not has_video or not has_audio:
        raise ManifestError(
            f"Tutorial MP4 {mp4_path.name} must contain both video and audio streams "
            f"(video={has_video}, audio={has_audio})"
        )


def _validate_vtt_file(vtt_path: Path) -> None:
    try:
        content = vtt_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ManifestError(f"Failed to read WebVTT {vtt_path.name}: {exc}") from exc
    if not content.lstrip("\ufeff").startswith("WEBVTT"):
        raise ManifestError(f"Invalid WebVTT header in {vtt_path.name}")


def publish_manifest(
    out_dir: Path | str,
    manifest_path: Path | str | None = None,
) -> TutorialsManifest:
    """Discover *.timeline.json in out_dir, verify artifacts + SHA-256s, and write tutorials-manifest.json."""
    out_root = Path(out_dir)
    if os.path.islink(out_root) or not out_root.is_dir():
        raise ManifestError(f"Output directory must be an existing non-symlink directory: {out_root}")

    if manifest_path is None:
        target_manifest = safe_resolve_under(out_root, "tutorials-manifest.json", must_exist=False)
    else:
        target_manifest = Path(manifest_path)
        if os.path.islink(target_manifest):
            raise ManifestError(f"Manifest path must not be a symlink: {target_manifest}")
        target_manifest.parent.mkdir(parents=True, exist_ok=True)

    timeline_files = sorted(
        p
        for p in out_root.iterdir()
        if p.name.endswith(".timeline.json") and not p.is_symlink() and p.is_file()
    )
    if not timeline_files:
        raise ManifestError(f"No *.timeline.json files found in {out_root}")

    tutorials: list[ManifestTutorial] = []
    seen_slugs: set[str] = set()

    for tl_path in timeline_files:
        safe_tl = safe_resolve_under(out_root, tl_path.name, must_exist=True)
        try:
            tl_data = json.loads(safe_tl.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ManifestError(f"Invalid timeline JSON {safe_tl.name}: {exc}") from exc

        timeline = Timeline.model_validate(tl_data)
        if timeline.slug in seen_slugs:
            raise ManifestError(f"Duplicate tutorial slug {timeline.slug!r} in {out_root}")
        seen_slugs.add(timeline.slug)

        mp4_name = f"{timeline.slug}.mp4"
        vtt_name = f"{timeline.slug}.vtt"
        poster_name = f"{timeline.slug}.poster.jpg"

        try:
            mp4_path = safe_resolve_under(out_root, mp4_name, must_exist=True)
            vtt_path = safe_resolve_under(out_root, vtt_name, must_exist=True)
            poster_path = safe_resolve_under(out_root, poster_name, must_exist=True)
        except SecurityError as exc:
            raise ManifestError(f"Missing or unsafe artifact for {timeline.slug!r}: {exc}") from exc

        _validate_mp4_streams(mp4_path)
        _validate_vtt_file(vtt_path)
        try:
            validate_image_file(poster_path)
        except SecurityError as exc:
            raise ManifestError(f"Invalid poster image {poster_path.name}: {exc}") from exc

        default_presenter = timeline.default_presenter
        if default_presenter is None:
            if not timeline.scenes:
                raise ManifestError(f"Timeline {timeline.slug!r} has no scenes and no default_presenter")
            first_p = timeline.scenes[0].presenter
            default_presenter = PresenterRef(
                avatar_id=first_p.avatar_id,
                voice_id=first_p.voice_id,
            )

        scene_presenters = [
            ManifestScenePresenter(
                scene_id=s.id,
                avatar_id=s.presenter.avatar_id,
                voice_id=s.presenter.voice_id,
                avatar_subject_type=s.presenter.avatar_subject_type,
                voice_subject_type=s.presenter.voice_subject_type,
                avatar_provider=s.presenter.avatar_provider,
                voice_provider=s.presenter.voice_provider,
            )
            for s in timeline.scenes
        ]
        subject_types = sorted(
            {
                st
                for sp in scene_presenters
                for st in (sp.avatar_subject_type, sp.voice_subject_type)
            }
        )
        synthetic_media_disclosure = ("synthetic" in subject_types) or any(
            sp.avatar_provider != "bubble" or sp.voice_provider != "mock"
            for sp in scene_presenters
        )
        chapters = [
            ManifestChapter(
                scene_id=c.scene_id,
                title=c.title,
                start_sec=c.start_sec,
                end_sec=c.end_sec,
            )
            for c in timeline.chapters
        ]

        tutorials.append(
            ManifestTutorial(
                slug=timeline.slug,
                title=timeline.title,
                mp4_path=mp4_name,
                mp4_sha256=sha256_file(mp4_path),
                vtt_path=vtt_name,
                vtt_sha256=sha256_file(vtt_path),
                poster_path=poster_name,
                poster_sha256=sha256_file(poster_path),
                timeline_path=safe_tl.name,
                timeline_sha256=sha256_file(safe_tl),
                duration_sec=timeline.total_duration_sec,
                width=timeline.width,
                height=timeline.height,
                fps=timeline.fps,
                renderer=timeline.renderer,
                default_presenter=default_presenter,
                scene_presenters=scene_presenters,
                chapters=chapters,
                synthetic_media_disclosure=synthetic_media_disclosure,
                subject_types=subject_types,
            )
        )

    manifest = TutorialsManifest(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        tutorials=tutorials,
    )

    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=".tutorials-manifest-", suffix=".tmp", dir=str(target_manifest.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(manifest.model_dump(), indent=2) + "\n")
        os.replace(tmp_path, target_manifest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return manifest
