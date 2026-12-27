"""Real end-to-end render verification with Playwright, Remotion, FFmpeg, and starter packs."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from tests.conftest import REMOTION_DIR, STARTER_PACKS_DIR, STORYBOARDS_DIR
from tutorial_craft.packs.registry import import_avatar_pack, import_voice_pack
from tutorial_craft.render.manifest import publish_manifest
from tutorial_craft.render.pipeline import render_tutorial
from tutorial_craft.security import probe_media, sha256_file


def _rewrite_storyboard_urls(src_yaml: Path, dst_yaml: Path, demo_url: str) -> Path:
    data = yaml.safe_load(src_yaml.read_text(encoding="utf-8"))
    for scene in data["scenes"]:
        scene["url"] = demo_url
    dst_yaml.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return dst_yaml


def test_e2e_render_two_starter_presenters_and_mid_video_swap(
    demo_app_url: str,
    workspace_root: Path,
    packs_dir: Path,
) -> None:
    # 1. Import both starter avatar packs and both starter voice packs
    for avatar_id, name in (("avatar-maya", "Maya"), ("avatar-liam", "Liam")):
        import_avatar_pack(
            STARTER_PACKS_DIR / avatar_id,
            avatar_id=avatar_id,
            name=name,
            consent_attested=True,
            subject_type="synthetic",
            source_note=f"Starter synthetic portrait for {name}",
            packs_dir=packs_dir,
        )

    import_voice_pack(
        voice_id="voice-warm-guide",
        name="Warm Guide",
        voice_name="Aoede",
        consent_attested=True,
        subject_type="synthetic",
        source_note="Starter warm guide voice profile",
        provider="gemini",
        style_prompt="Warm, approachable product educator pacing",
        packs_dir=packs_dir,
    )
    import_voice_pack(
        voice_id="voice-crisp-analyst",
        name="Crisp Analyst",
        voice_name="Charon",
        consent_attested=True,
        subject_type="synthetic",
        source_note="Starter crisp analyst voice profile",
        provider="gemini",
        style_prompt="Crisp technical walkthrough tone",
        packs_dir=packs_dir,
    )

    # 2. Rewrite scene URLs to ephemeral 127.0.0.1:<port>/index.html demo-app server
    sb_dir = workspace_root / "storyboards"
    sb_dir.mkdir(parents=True, exist_ok=True)
    sb_maya = _rewrite_storyboard_urls(
        STORYBOARDS_DIR / "demo-walkthrough-maya.yaml",
        sb_dir / "demo-walkthrough-maya.yaml",
        demo_app_url,
    )
    sb_liam = _rewrite_storyboard_urls(
        STORYBOARDS_DIR / "demo-walkthrough-liam.yaml",
        sb_dir / "demo-walkthrough-liam.yaml",
        demo_app_url,
    )

    out_dir = workspace_root / "dist"

    # 3. Run real Remotion + Playwright + MockVoice + BubbleAvatar render for BOTH storyboards
    res_maya = render_tutorial(
        sb_maya,
        out_dir,
        voice_provider="mock",
        avatar_provider="bubble",
        renderer="remotion",
        packs_dir=packs_dir,
        workspace_root=workspace_root,
        remotion_dir=REMOTION_DIR,
        auto_publish=False,
    )
    res_liam = render_tutorial(
        sb_liam,
        out_dir,
        voice_provider="mock",
        avatar_provider="bubble",
        renderer="remotion",
        packs_dir=packs_dir,
        workspace_root=workspace_root,
        remotion_dir=REMOTION_DIR,
        auto_publish=False,
    )

    manifest = publish_manifest(out_dir)

    assert res_maya["renderer"] == "remotion"
    assert res_liam["renderer"] == "remotion"

    # 4. Verify output files and ffprobe A/V streams on BOTH MP4s
    for slug in ("demo-walkthrough-maya", "demo-walkthrough-liam"):
        mp4 = out_dir / f"{slug}.mp4"
        vtt = out_dir / f"{slug}.vtt"
        poster = out_dir / f"{slug}.poster.jpg"
        tl = out_dir / f"{slug}.timeline.json"

        assert mp4.is_file() and mp4.stat().st_size > 0
        assert vtt.is_file() and vtt.read_text(encoding="utf-8").startswith("WEBVTT")
        assert poster.is_file() and poster.stat().st_size > 0
        assert tl.is_file()

        tl_data = json.loads(tl.read_text(encoding="utf-8"))
        assert tl_data["renderer"] == "remotion"

        probe = probe_media(mp4)
        v_streams = [s for s in probe["streams"] if s.get("codec_type") == "video"]
        a_streams = [s for s in probe["streams"] if s.get("codec_type") == "audio"]
        assert v_streams, f"No video stream in {mp4}"
        assert a_streams, f"No audio stream in {mp4}"
        assert int(v_streams[0]["width"]) == 1280
        assert int(v_streams[0]["height"]) == 720
        assert float(probe["format"]["duration"]) > 0.0

    # Verify .staging is cleaned up automatically after render
    assert not (out_dir / ".staging").exists()

    # 5. Verify tutorials-manifest.json checksums, chapters, provenance, and per-video / per-scene presenter swaps
    manifest_file = out_dir / "tutorials-manifest.json"
    assert manifest_file.is_file()
    by_slug = {t.slug: t for t in manifest.tutorials}
    assert set(by_slug.keys()) == {"demo-walkthrough-maya", "demo-walkthrough-liam"}

    maya_entry = by_slug["demo-walkthrough-maya"]
    liam_entry = by_slug["demo-walkthrough-liam"]

    for entry in (maya_entry, liam_entry):
        assert len(entry.chapters) == 3
        assert entry.renderer == "remotion"
        assert entry.synthetic_media_disclosure is True
        assert entry.subject_types == ["synthetic"]
        for sp in entry.scene_presenters:
            assert sp.avatar_subject_type == "synthetic"
            assert sp.voice_subject_type == "synthetic"
            assert sp.avatar_provider == "bubble"
            assert sp.voice_provider == "mock"
        assert entry.mp4_sha256 == sha256_file(out_dir / entry.mp4_path)
        assert entry.vtt_sha256 == sha256_file(out_dir / entry.vtt_path)
        assert entry.poster_sha256 == sha256_file(out_dir / entry.poster_path)
        assert entry.timeline_sha256 == sha256_file(out_dir / entry.timeline_path)

    # Per-video default presenter difference
    assert (maya_entry.default_presenter.avatar_id, maya_entry.default_presenter.voice_id) == (
        "avatar-maya",
        "voice-warm-guide",
    )
    assert (liam_entry.default_presenter.avatar_id, liam_entry.default_presenter.voice_id) == (
        "avatar-liam",
        "voice-crisp-analyst",
    )

    # Per-scene mid-video presenter swap inside demo-walkthrough-maya
    maya_scenes = {sp.scene_id: (sp.avatar_id, sp.voice_id) for sp in maya_entry.scene_presenters}
    assert maya_scenes["overview"] == ("avatar-maya", "voice-warm-guide")
    assert maya_scenes["create-rule"] == ("avatar-maya", "voice-warm-guide")
    assert maya_scenes["settings-handoff"] == ("avatar-liam", "voice-crisp-analyst")

    liam_scenes = {sp.scene_id: (sp.avatar_id, sp.voice_id) for sp in liam_entry.scene_presenters}
    assert all(pair == ("avatar-liam", "voice-crisp-analyst") for pair in liam_scenes.values())
