"""Tests for hardened avatar/voice pack import, zip safety, media checks, and SHA-256 pinning."""

from __future__ import annotations

import json
import os
import stat
import zipfile
from pathlib import Path

import pytest
from PIL import Image, PngImagePlugin
from pydantic import ValidationError

from tests.conftest import make_clean_png, make_mp4, make_pcm_wav
from tutorial_craft.packs.registry import (
    PackError,
    PackExistsError,
    PackNotFoundError,
    delete_pack,
    import_avatar_pack,
    import_voice_pack,
    list_packs,
    resolve_avatar_pack,
    resolve_voice_pack,
)
from tutorial_craft.security import (
    MAX_CONFIG_FILE_BYTES,
    MAX_ZIP_ENTRIES,
    SecurityError,
    inspect_image_metadata,
    safe_extract_zip,
    sha256_file,
)


def test_refuses_symlinks_in_source_file_and_dir(tmp_path: Path, packs_dir: Path) -> None:
    real_png = make_clean_png(tmp_path / "real.png")
    link_png = tmp_path / "link.png"
    os.symlink(real_png, link_png)

    with pytest.raises(PackError, match="Symlink"):
        import_avatar_pack(
            link_png,
            avatar_id="avatar-link",
            name="Link",
            consent_attested=True,
            subject_type="synthetic",
            source_note="Synthetic portrait",
            packs_dir=packs_dir,
        )

    src_dir = tmp_path / "av_dir"
    src_dir.mkdir()
    os.symlink(real_png, src_dir / "portrait.png")
    with pytest.raises(PackError, match="Symlink"):
        import_avatar_pack(
            src_dir,
            avatar_id="avatar-dirlink",
            name="DirLink",
            consent_attested=True,
            subject_type="synthetic",
            source_note="Synthetic portrait",
            packs_dir=packs_dir,
        )

    # Directory containing a symlinked subdirectory
    sub_real = tmp_path / "sub_real"
    sub_real.mkdir()
    make_clean_png(sub_real / "portrait.png")
    parent_dir = tmp_path / "parent_dir"
    parent_dir.mkdir()
    os.symlink(sub_real, parent_dir / "nested")
    with pytest.raises(PackError, match="Symlink"):
        import_avatar_pack(
            parent_dir,
            avatar_id="avatar-subdirlink",
            name="SubDirLink",
            consent_attested=True,
            subject_type="synthetic",
            source_note="Synthetic portrait",
            packs_dir=packs_dir,
        )


def test_zip_hardening_slip_backslash_encrypted_mode_dup_and_bombs(
    tmp_path: Path, packs_dir: Path
) -> None:
    png = make_clean_png(tmp_path / "portrait.png")
    png_bytes = png.read_bytes()

    # 1. Zip-slip (../)
    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../escape.png", png_bytes)
    with pytest.raises(SecurityError, match="Zip-slip"):
        import_avatar_pack(
            slip_zip,
            avatar_id="avatar-slip",
            name="Slip",
            consent_attested=True,
            subject_type="synthetic",
            source_note="Test",
            packs_dir=packs_dir,
        )

    # 2. Backslash & drive letter
    bs_zip = tmp_path / "backslash.zip"
    with zipfile.ZipFile(bs_zip, "w") as zf:
        zf.writestr("sub\\portrait.png", png_bytes)
    with pytest.raises(SecurityError, match="Unsafe characters"):
        safe_extract_zip(bs_zip, tmp_path / "out_bs")

    drive_zip = tmp_path / "drive.zip"
    with zipfile.ZipFile(drive_zip, "w") as zf:
        zf.writestr("C:portrait.png", png_bytes)
    with pytest.raises(SecurityError, match="Unsafe characters"):
        safe_extract_zip(drive_zip, tmp_path / "out_drive")

    # 3. Encrypted zip flag_bits (set encryption bit in local & central directory headers)
    enc_zip = tmp_path / "encrypted.zip"
    with zipfile.ZipFile(enc_zip, "w") as zf:
        zf.writestr("portrait.png", png_bytes)
    raw_zip = bytearray(enc_zip.read_bytes())
    lh_idx = raw_zip.find(b"PK\x03\x04")
    cd_idx = raw_zip.find(b"PK\x01\x02")
    assert lh_idx != -1 and cd_idx != -1
    raw_zip[lh_idx + 6] |= 0x01
    raw_zip[cd_idx + 8] |= 0x01
    enc_zip.write_bytes(bytes(raw_zip))
    with pytest.raises(SecurityError, match="Encrypted"):
        safe_extract_zip(enc_zip, tmp_path / "out_enc")

    # 4. Symlink / non-regular Unix mode inside zip
    fifo_zip = tmp_path / "fifo.zip"
    with zipfile.ZipFile(fifo_zip, "w") as zf:
        info = zipfile.ZipInfo("portrait.png")
        info.external_attr = (stat.S_IFIFO | 0o600) << 16
        zf.writestr(info, png_bytes)
    with pytest.raises(SecurityError, match="Non-regular"):
        safe_extract_zip(fifo_zip, tmp_path / "out_fifo")

    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        info = zipfile.ZipInfo("portrait.png")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(SecurityError, match="Symlink"):
        safe_extract_zip(sym_zip, tmp_path / "out_sym")

    # 5. Duplicate member
    dup_zip = tmp_path / "dup.zip"
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("portrait.png", png_bytes)
        zf.writestr("portrait.png", png_bytes)
    with pytest.raises(SecurityError, match="Duplicate"):
        safe_extract_zip(dup_zip, tmp_path / "out_dup")

    # 6. Entry count cap
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        for i in range(MAX_ZIP_ENTRIES + 1):
            zf.writestr(f"f{i}.txt", b"x")
    with pytest.raises(SecurityError, match="entry count"):
        safe_extract_zip(many_zip, tmp_path / "out_many")

    # 7. Compression ratio bomb (>25:1)
    ratio_zip = tmp_path / "ratio.zip"
    with zipfile.ZipFile(ratio_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    with pytest.raises(SecurityError, match="ratio"):
        safe_extract_zip(ratio_zip, tmp_path / "out_ratio")

    # 8. Uncompressed size cap
    cap_zip = tmp_path / "cap.zip"
    with zipfile.ZipFile(cap_zip, "w") as zf:
        zf.writestr("a.bin", b"a" * 2048)
    with pytest.raises(SecurityError, match="uncompressed size"):
        safe_extract_zip(cap_zip, tmp_path / "out_cap", max_uncompressed_bytes=1024)


def test_consent_and_subject_type_validation(tmp_path: Path, packs_dir: Path) -> None:
    png = make_clean_png(tmp_path / "portrait.png")

    with pytest.raises(ValidationError):
        import_avatar_pack(
            png,
            avatar_id="avatar-noconsent",
            name="NoConsent",
            consent_attested=False,
            subject_type="synthetic",
            source_note="Synthetic",
            packs_dir=packs_dir,
        )

    with pytest.raises(ValidationError):
        import_voice_pack(
            voice_id="voice-badsub",
            name="BadSub",
            voice_name="Aoede",
            consent_attested=True,
            subject_type="public_figure",  # type: ignore[arg-type]
            source_note="Invalid subject",
            packs_dir=packs_dir,
        )


def test_magic_byte_and_ffprobe_container_validation(tmp_path: Path, packs_dir: Path) -> None:
    # Fake .mp4 containing plain text / M3U8 playlist
    fake_mp4 = tmp_path / "fake.mp4"
    fake_mp4.write_text("#EXTM3U\n#EXT-X-VERSION:3\nhttp://169.254.169.254/a.ts\n", encoding="utf-8")
    with pytest.raises(SecurityError):
        import_avatar_pack(
            fake_mp4,
            avatar_id="avatar-fakemp4",
            name="FakeMP4",
            consent_attested=True,
            subject_type="synthetic",
            source_note="Fake video",
            packs_dir=packs_dir,
        )

    # Fake .wav containing text
    fake_wav = tmp_path / "fake.wav"
    fake_wav.write_text("not a wav", encoding="utf-8")
    with pytest.raises(SecurityError):
        import_voice_pack(
            source_path=fake_wav,
            voice_id="voice-fakewav",
            name="FakeWAV",
            voice_name="alloy",
            consent_attested=True,
            subject_type="self",
            source_note="Fake wav",
            provider="local",
            packs_dir=packs_dir,
        )

    # Too-short reference clip (<5s) rejected; 6s clip accepted
    short_wav = make_pcm_wav(tmp_path / "short.wav", duration_sec=2.0)
    with pytest.raises(SecurityError, match="below minimum"):
        import_voice_pack(
            source_path=short_wav,
            voice_id="voice-short",
            name="Short",
            voice_name="kokoro-1",
            consent_attested=True,
            subject_type="self",
            source_note="Short clip",
            provider="local",
            packs_dir=packs_dir,
        )

    good_wav = make_pcm_wav(tmp_path / "ref_6s.wav", duration_sec=6.0)
    voice_pack = import_voice_pack(
        source_path=good_wav,
        voice_id="voice-cloned",
        name="Cloned",
        voice_name="kokoro-1",
        consent_attested=True,
        subject_type="self",
        source_note="Self recorded 6s sample",
        provider="local",
        packs_dir=packs_dir,
    )
    assert voice_pack.reference_audio_sha256 is not None

    # Valid video avatar pack via zip
    clip = make_mp4(tmp_path / "idle.mp4", duration_sec=1.5)
    av_zip = tmp_path / "avatar_vid.zip"
    with zipfile.ZipFile(av_zip, "w") as zf:
        zf.write(clip, arcname="idle.mp4")
    av_pack = import_avatar_pack(
        av_zip,
        avatar_id="avatar-vid",
        name="Vid",
        consent_attested=True,
        subject_type="licensed",
        source_note="Licensed idle loop",
        packs_dir=packs_dir,
    )
    assert av_pack.media_type == "video"


def test_sha256_tamper_detection_overwrite_list_and_delete(
    tmp_path: Path, packs_dir: Path
) -> None:
    png1 = make_clean_png(tmp_path / "p1.png", color=(20, 40, 80))
    png2 = make_clean_png(tmp_path / "p2.png", color=(90, 10, 40))

    p = import_avatar_pack(
        png1,
        avatar_id="avatar-one",
        name="One",
        consent_attested=True,
        subject_type="synthetic",
        source_note="First portrait",
        packs_dir=packs_dir,
    )

    with pytest.raises(PackExistsError):
        import_avatar_pack(
            png2,
            avatar_id="avatar-one",
            name="OneUpdated",
            consent_attested=True,
            subject_type="synthetic",
            source_note="Updated portrait",
            overwrite=False,
            packs_dir=packs_dir,
        )

    updated = import_avatar_pack(
        png2,
        avatar_id="avatar-one",
        name="OneUpdated",
        consent_attested=True,
        subject_type="synthetic",
        source_note="Updated portrait",
        overwrite=True,
        packs_dir=packs_dir,
    )
    assert updated.asset_sha256 != p.asset_sha256

    listing = list_packs("all", packs_dir=packs_dir)
    assert len(listing["avatars"]) == 1
    assert listing["avatars"][0]["id"] == "avatar-one"

    # Tamper with asset bytes -> resolve_avatar_pack must fail closed
    resolved = resolve_avatar_pack("avatar-one", packs_dir=packs_dir)
    resolved.asset_path.write_bytes(b"corrupted")
    with pytest.raises(PackError, match="SHA-256 mismatch"):
        resolve_avatar_pack("avatar-one", packs_dir=packs_dir)

    # Voice tamper check
    ref = make_pcm_wav(tmp_path / "ref.wav", duration_sec=6.0)
    import_voice_pack(
        source_path=ref,
        voice_id="voice-one",
        name="VoiceOne",
        voice_name="kokoro",
        consent_attested=True,
        subject_type="self",
        source_note="Ref voice",
        provider="local",
        packs_dir=packs_dir,
    )
    r_voice = resolve_voice_pack("voice-one", packs_dir=packs_dir)
    assert r_voice.reference_audio_path is not None
    r_voice.reference_audio_path.write_bytes(b"tampered")
    with pytest.raises(PackError, match="SHA-256 mismatch"):
        resolve_voice_pack("voice-one", packs_dir=packs_dir)

    delete_pack("avatar", "avatar-one", packs_dir=packs_dir)
    delete_pack("voice", "voice-one", packs_dir=packs_dir)
    with pytest.raises(PackNotFoundError):
        delete_pack("avatar", "avatar-one", packs_dir=packs_dir)


def test_import_avatar_pack_strips_exif_and_png_text_and_pins_sha256(
    tmp_path: Path, packs_dir: Path
) -> None:
    # PNG with tEXt metadata chunk
    dirty_png = tmp_path / "dirty.png"
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Software", "meta-tool")
    Image.new("RGB", (64, 64), (10, 20, 30)).save(dirty_png, format="PNG", pnginfo=meta)
    assert inspect_image_metadata(dirty_png)

    pack_png = import_avatar_pack(
        dirty_png,
        avatar_id="avatar-clean-png",
        name="Clean PNG",
        consent_attested=True,
        subject_type="synthetic",
        source_note="Metadata strip PNG test",
        packs_dir=packs_dir,
    )
    resolved_png = resolve_avatar_pack("avatar-clean-png", packs_dir=packs_dir)
    assert inspect_image_metadata(resolved_png.asset_path) == []
    assert pack_png.asset_sha256 == sha256_file(resolved_png.asset_path)

    # JPEG with EXIF tag
    dirty_jpg = tmp_path / "dirty.jpg"
    img = Image.new("RGB", (64, 64), (40, 50, 60))
    exif = img.getexif()
    exif[0x010E] = "Camera EXIF note"
    img.save(dirty_jpg, format="JPEG", exif=exif)
    assert inspect_image_metadata(dirty_jpg)

    pack_jpg = import_avatar_pack(
        dirty_jpg,
        avatar_id="avatar-clean-jpg",
        name="Clean JPG",
        consent_attested=True,
        subject_type="synthetic",
        source_note="Metadata strip JPG test",
        packs_dir=packs_dir,
    )
    resolved_jpg = resolve_avatar_pack("avatar-clean-jpg", packs_dir=packs_dir)
    assert inspect_image_metadata(resolved_jpg.asset_path) == []
    assert pack_jpg.asset_sha256 == sha256_file(resolved_jpg.asset_path)


def test_delete_pack_requires_valid_manifest_marker(
    tmp_path: Path, packs_dir: Path
) -> None:
    no_marker_dir = packs_dir / "avatars" / "avatar-nomarker"
    no_marker_dir.mkdir(parents=True)
    important = no_marker_dir / "keep.txt"
    important.write_text("do not delete", encoding="utf-8")

    with pytest.raises(PackError, match="avatar.json"):
        delete_pack("avatar", "avatar-nomarker", packs_dir=packs_dir)
    assert important.is_file()

    # Mismatched manifest id also refused
    mismatch_dir = packs_dir / "avatars" / "avatar-mismatch"
    mismatch_dir.mkdir(parents=True)
    png = make_clean_png(mismatch_dir / "portrait.png")
    (mismatch_dir / "avatar.json").write_text(
        json.dumps(
            {
                "id": "avatar-other",
                "name": "Other",
                "provider": "bubble",
                "asset_path": "portrait.png",
                "asset_sha256": sha256_file(png),
                "media_type": "image",
                "consent": {
                    "consent_attested": True,
                    "subject_type": "synthetic",
                    "source_note": "Mismatch test",
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackError, match="does not match"):
        delete_pack("avatar", "avatar-mismatch", packs_dir=packs_dir)
    assert mismatch_dir.is_dir()


def test_installed_pack_permissions_owner_only(tmp_path: Path, packs_dir: Path) -> None:
    png = make_clean_png(tmp_path / "p.png")
    wav = make_pcm_wav(tmp_path / "ref.wav", duration_sec=6.0)

    import_avatar_pack(
        png,
        avatar_id="avatar-perms",
        name="Perms",
        consent_attested=True,
        subject_type="synthetic",
        source_note="Permissions test",
        packs_dir=packs_dir,
    )
    import_voice_pack(
        source_path=wav,
        voice_id="voice-perms",
        name="Perms Voice",
        voice_name="kokoro",
        consent_attested=True,
        subject_type="self",
        source_note="Permissions voice test",
        provider="local",
        packs_dir=packs_dir,
    )

    assert stat.S_IMODE(packs_dir.stat().st_mode) == 0o700
    av_dir = packs_dir / "avatars" / "avatar-perms"
    vo_dir = packs_dir / "voices" / "voice-perms"
    assert stat.S_IMODE(av_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(vo_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((av_dir / "avatar.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((av_dir / "p.png").stat().st_mode) == 0o600
    assert stat.S_IMODE((vo_dir / "voice.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((vo_dir / "ref.wav").stat().st_mode) == 0o600


def test_oversized_pack_manifest_rejected(packs_dir: Path) -> None:
    big_dir = packs_dir / "avatars" / "avatar-bigjson"
    big_dir.mkdir(parents=True)
    (big_dir / "avatar.json").write_text(
        '{"pad":"' + ("x" * (MAX_CONFIG_FILE_BYTES + 100)) + '"}',
        encoding="utf-8",
    )
    with pytest.raises(PackError, match="max manifest size"):
        resolve_avatar_pack("avatar-bigjson", packs_dir=packs_dir)
