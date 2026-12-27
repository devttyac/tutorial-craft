"""Tests for WebVTT captions, Remotion typecheck, staging HTTP server, FFmpeg fallback, and manifest."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from tests.conftest import REMOTION_DIR, make_clean_png, make_mp4, make_pcm_wav
from tutorial_craft.models import (
    AvatarPack,
    CaptionCue,
    ConsentAttestation,
    FocusBBox,
    PresenterRef,
    Theme,
    Timeline,
    TimelineChapter,
    TimelineIntro,
    TimelineOutro,
    TimelinePresenter,
    TimelineScene,
)
from tutorial_craft.packs.registry import import_avatar_pack, import_voice_pack
from tutorial_craft.providers.avatar_bubble import BubbleAvatarProvider
from tutorial_craft.render.captions import format_vtt_timestamp, generate_caption_cues, write_webvtt
from tutorial_craft.render.manifest import ManifestError, publish_manifest
from tutorial_craft.render.pipeline import preview_scene
from tutorial_craft.render.remotion_bridge import (
    RenderError,
    _StagingHTTPServer,
    _browser_allowed_roots,
    _resolve_timeline_asset,
    extract_poster,
    render_timeline,
)
from tutorial_craft.security import probe_media, sha256_file


def test_captions_webvtt_formatting(tmp_path: Path) -> None:
    assert format_vtt_timestamp(0.0) == "00:00:00.000"
    assert format_vtt_timestamp(65.432) == "00:01:05.432"

    cues = generate_caption_cues(
        "Welcome to the dashboard. Inspect metrics and save rules cleanly.",
        4.0,
        max_words_per_cue=6,
    )
    assert len(cues) >= 2
    assert cues[0].start_sec == 0.0
    assert cues[-1].end_sec == pytest.approx(4.0, abs=0.01)

    tl = Timeline(
        title="Cap Test",
        slug="cap-test",
        width=1280,
        height=720,
        fps=30,
        renderer="ffmpeg",
        total_duration_sec=5.0,
        theme=Theme(),
        intro=TimelineIntro(enabled=False, title="Cap Test", subtitle="", duration_sec=0.0),
        outro=TimelineOutro(enabled=False, headline="", cta="", duration_sec=0.0),
        scenes=[
            TimelineScene(
                id="s1",
                title="Scene 1",
                start_sec=1.0,
                duration_sec=4.0,
                clip_path="clips/s1.mp4",
                audio_path="audio/s1.wav",
                audio_duration_sec=3.5,
                amplitude_envelope=[0.5] * 120,
                presenter=TimelinePresenter(
                    avatar_id="avatar-maya",
                    avatar_name="Maya",
                    avatar_media_type="image",
                    avatar_asset_path="avatars/portrait.png",
                    voice_id="voice-warm",
                    accent_color="#2563eb",
                    bubble_style="circle",
                ),
                caption_cues=[CaptionCue(start_sec=0.0, end_sec=3.5, text="Hello --> world")],
            )
        ],
        chapters=[TimelineChapter(scene_id="s1", title="Scene 1", start_sec=1.0, end_sec=5.0)],
    )
    vtt_path = write_webvtt(tl, tmp_path / "out.vtt")
    text = vtt_path.read_text(encoding="utf-8")
    assert text.startswith("WEBVTT")
    assert "00:00:01.000 --> 00:00:04.500" in text
    assert "Hello -> world" in text


def test_remotion_typecheck() -> None:
    npm_bin = shutil.which("npm")
    assert npm_bin is not None
    proc = subprocess.run(
        [npm_bin, "--prefix", str(REMOTION_DIR), "run", "typecheck"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"Remotion tsc failed:\n{proc.stdout}\n{proc.stderr}"


def test_staging_http_server_get_head_range_and_token_isolation(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    sample = staging / "clips" / "data.bin"
    sample.parent.mkdir()
    sample.write_bytes(b"0123456789ABCDEF")

    outside = tmp_path / "secret.txt"
    outside.write_text("nope", encoding="utf-8")

    token = "secret-token-123"
    httpd = _StagingHTTPServer(("127.0.0.1", 0), staging, token)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        base = f"http://127.0.0.1:{port}/{token}"

        # GET
        with urllib.request.urlopen(f"{base}/clips/data.bin", timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert resp.read() == b"0123456789ABCDEF"

        # Invalid Host header -> 403
        req_bad_host = urllib.request.Request(
            f"{base}/clips/data.bin",
            headers={"Host": "evil.example.com:80"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_bad_host:
            urllib.request.urlopen(req_bad_host, timeout=5)
        assert exc_bad_host.value.code == 403

        # HEAD
        req_head = urllib.request.Request(f"{base}/clips/data.bin", method="HEAD")
        with urllib.request.urlopen(req_head, timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers.get("Content-Length") == "16"

        # Range 206 Partial Content
        req_range = urllib.request.Request(
            f"{base}/clips/data.bin",
            headers={"Range": "bytes=4-9"},
        )
        with urllib.request.urlopen(req_range, timeout=5) as resp:
            assert resp.status == 206
            assert resp.headers.get("Content-Range") == "bytes 4-9/16"
            assert resp.read() == b"456789"

        # Wrong token -> 403
        with pytest.raises(urllib.error.HTTPError) as exc_403:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/wrong-token/clips/data.bin", timeout=5)
        assert exc_403.value.code == 403

        # Traversal -> 404
        with pytest.raises(urllib.error.HTTPError) as exc_404:
            urllib.request.urlopen(f"{base}/../secret.txt", timeout=5)
        assert exc_404.value.code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_ffmpeg_fallback_9_16_disabled_outro_and_manifest_verification(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    out_dir = tmp_path / "out"
    staging.mkdir()
    out_dir.mkdir()

    clip = make_mp4(staging / "clips" / "s1.mp4", duration_sec=2.0, width=720, height=1280)
    wav = make_pcm_wav(staging / "audio" / "s1.wav", duration_sec=1.6, sample_rate_hz=24000)
    portrait = make_clean_png(staging / "avatars" / "maya.png")

    timeline = Timeline(
        title="Vertical Demo",
        slug="vertical-demo",
        width=720,
        height=1280,
        fps=30,
        renderer="ffmpeg",
        total_duration_sec=2.0,
        theme=Theme(bubble_style="pill"),
        intro=TimelineIntro(enabled=False, title="Vertical Demo", subtitle="", duration_sec=0.0),
        outro=TimelineOutro(enabled=False, headline="Done", cta="", duration_sec=0.0),
        default_presenter=PresenterRef(avatar_id="avatar-maya", voice_id="voice-warm"),
        scenes=[
            TimelineScene(
                id="s1",
                title="Vertical Scene",
                start_sec=0.0,
                duration_sec=2.0,
                clip_path="clips/s1.mp4",
                audio_path="audio/s1.wav",
                audio_duration_sec=1.6,
                amplitude_envelope=[0.5] * 60,
                focus_bboxes=[FocusBBox(t_sec=0.0, x=80.0, y=200.0, w=300.0, h=180.0)],
                zoom_scale=1.2,
                callout="Vertical callout",
                dock="bottom-left",
                presenter=TimelinePresenter(
                    avatar_id="avatar-maya",
                    avatar_name="Maya",
                    avatar_media_type="image",
                    avatar_asset_path="avatars/maya.png",
                    voice_id="voice-warm",
                    accent_color="#2563eb",
                    bubble_style="pill",
                ),
                caption_cues=[CaptionCue(start_sec=0.0, end_sec=1.6, text="Vertical test cue.")],
            )
        ],
        chapters=[TimelineChapter(scene_id="s1", title="Vertical Scene", start_sec=0.0, end_sec=2.0)],
    )

    mp4_path = out_dir / "vertical-demo.mp4"
    vtt_path = out_dir / "vertical-demo.vtt"
    poster_path = out_dir / "vertical-demo.poster.jpg"
    tl_path = out_dir / "vertical-demo.timeline.json"

    rendered, renderer_used = render_timeline(timeline, mp4_path, staging, renderer="ffmpeg")
    assert renderer_used == "ffmpeg"
    assert rendered.is_file()

    probe = probe_media(rendered)
    v_streams = [s for s in probe["streams"] if s.get("codec_type") == "video"]
    a_streams = [s for s in probe["streams"] if s.get("codec_type") == "audio"]
    assert v_streams and a_streams
    assert int(v_streams[0]["width"]) == 720
    assert int(v_streams[0]["height"]) == 1280

    write_webvtt(timeline, vtt_path)
    extract_poster(rendered, poster_path, timeline.total_duration_sec)
    tl_path.write_text(json.dumps(timeline.model_dump(), indent=2), encoding="utf-8")

    manifest = publish_manifest(out_dir)
    assert len(manifest.tutorials) == 1
    item = manifest.tutorials[0]
    assert item.slug == "vertical-demo"
    assert item.renderer == "ffmpeg"
    assert item.width == 720 and item.height == 1280

    # Tamper / missing artifact detection on publish_manifest
    vtt_path.write_text("NOT WEBVTT", encoding="utf-8")
    with pytest.raises(ManifestError, match="WebVTT"):
        publish_manifest(out_dir)

    vtt_path.unlink()
    with pytest.raises(ManifestError, match="Missing"):
        publish_manifest(out_dir)


def test_resolve_timeline_asset_rejects_absolute_paths(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    outside = make_clean_png(tmp_path / "outside.png")
    with pytest.raises(RenderError, match="Absolute"):
        _resolve_timeline_asset(str(outside.resolve()), staging)


def test_browser_allowed_roots_includes_playwright_browsers_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_dir = tmp_path / "pw_browsers"
    custom_dir.mkdir()
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(custom_dir))
    assert custom_dir.resolve() in _browser_allowed_roots()

    sym_dir = tmp_path / "pw_sym"
    os.symlink(custom_dir, sym_dir)
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(sym_dir))
    assert sym_dir not in _browser_allowed_roots()


def test_pipeline_cleans_staging_keep_staging_and_manifest_provenance(
    tmp_path: Path, workspace_root: Path, packs_dir: Path
) -> None:
    png = make_clean_png(workspace_root / "portrait.png")
    clip = make_mp4(workspace_root / "clip.mp4", duration_sec=1.5)
    import_avatar_pack(
        png,
        avatar_id="avatar-prov",
        name="Prov",
        consent_attested=True,
        subject_type="licensed",
        source_note="Licensed portrait",
        packs_dir=packs_dir,
    )
    import_voice_pack(
        voice_id="voice-prov",
        name="ProvVoice",
        voice_name="Aoede",
        consent_attested=True,
        subject_type="synthetic",
        source_note="Synthetic voice",
        provider="mock",
        packs_dir=packs_dir,
    )
    assert clip.is_file()

    sb_path = workspace_root / "sb.yaml"
    sb_path.write_text(
        "\n".join(
            [
                'title: "Provenance Demo"',
                'slug: "provenance-demo"',
                "presenter:",
                '  avatar_id: "avatar-prov"',
                '  voice_id: "voice-prov"',
                "intro:",
                "  enabled: false",
                "outro:",
                "  enabled: false",
                "scenes:",
                '  - id: "s1"',
                '    title: "S1"',
                '    narration: "Provenance and staging cleanup test."',
                '    source_video: "clip.mp4"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    out_clean = workspace_root / "out_clean"
    preview_scene(
        sb_path,
        "s1",
        out_clean,
        voice_provider="mock",
        avatar_provider="bubble",
        renderer="ffmpeg",
        packs_dir=packs_dir,
        workspace_root=workspace_root,
    )
    assert not (out_clean / ".staging").exists()

    out_keep = workspace_root / "out_keep"
    preview_scene(
        sb_path,
        "s1",
        out_keep,
        voice_provider="mock",
        avatar_provider="bubble",
        renderer="ffmpeg",
        packs_dir=packs_dir,
        workspace_root=workspace_root,
        keep_staging=True,
    )
    staging_slug_dir = out_keep / ".staging" / "provenance-demo-s1-preview"
    assert staging_slug_dir.is_dir()
    assert stat.S_IMODE((out_keep / ".staging").stat().st_mode) == 0o700
    assert stat.S_IMODE(staging_slug_dir.stat().st_mode) == 0o700

    # Full render + manifest provenance fields
    from tutorial_craft.render.pipeline import render_tutorial

    out_full = workspace_root / "out_full"
    render_tutorial(
        sb_path,
        out_full,
        voice_provider="mock",
        avatar_provider="bubble",
        renderer="ffmpeg",
        packs_dir=packs_dir,
        workspace_root=workspace_root,
    )
    assert not (out_full / ".staging").exists()
    manifest_data = json.loads((out_full / "tutorials-manifest.json").read_text(encoding="utf-8"))
    tut = manifest_data["tutorials"][0]
    assert tut["synthetic_media_disclosure"] is True
    assert tut["subject_types"] == ["licensed", "synthetic"]
    sp = tut["scene_presenters"][0]
    assert sp["avatar_subject_type"] == "licensed"
    assert sp["voice_subject_type"] == "synthetic"
    assert sp["avatar_provider"] == "bubble"
    assert sp["voice_provider"] == "mock"


def test_bubble_avatar_video_duration_populated(tmp_path: Path) -> None:
    pack_dir = tmp_path / "av_vid"
    pack_dir.mkdir()
    vid = make_mp4(pack_dir / "idle.mp4", duration_sec=2.0)
    wav = make_pcm_wav(tmp_path / "speech.wav", duration_sec=4.0)
    pack = AvatarPack(
        id="avatar-idle",
        name="Idle",
        provider="bubble",
        asset_path="idle.mp4",
        asset_sha256=sha256_file(vid),
        media_type="video",
        consent=ConsentAttestation(
            consent_attested=True,
            subject_type="synthetic",
            source_note="Idle loop video",
        ),
    )
    res = BubbleAvatarProvider().prepare_presenter(
        pack, wav, tmp_path / "out", duration_sec=4.0, pack_dir=pack_dir
    )
    assert res.media_type == "video"
    assert res.duration_sec is not None
    assert 1.5 <= res.duration_sec <= 2.5
