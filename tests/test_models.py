"""Tests for Pydantic v2 models, storyboard invariants, and pack schemas."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from tests.conftest import REPO_ROOT
from tutorial_craft.models import (
    AvatarPack,
    ConsentAttestation,
    Scene,
    Storyboard,
    TimelinePresenter,
    VoicePack,
    aspect_ratio_dimensions,
    effective_intro_duration,
    effective_outro_duration,
    export_json_schemas,
    load_storyboard,
    resolve_scene_presenter,
)
from tutorial_craft.security import MAX_CONFIG_FILE_BYTES, MAX_PROVIDER_CONFIG_KEYS, SecurityError


def _base_storyboard_dict() -> dict:
    return {
        "title": "Demo Walkthrough",
        "slug": "demo-walkthrough",
        "presenter": {"avatar_id": "avatar-maya", "voice_id": "voice-warm"},
        "aspect_ratio": "16:9",
        "fps": 30,
        "scenes": [
            {
                "id": "intro-scene",
                "title": "Overview",
                "narration": "Welcome to the app.",
                "url": "http://127.0.0.1:4173/index.html",
            }
        ],
    }


def test_aspect_ratio_dimensions() -> None:
    assert aspect_ratio_dimensions("16:9") == (1280, 720)
    assert aspect_ratio_dimensions("9:16") == (720, 1280)
    assert aspect_ratio_dimensions("1:1") == (1080, 1080)
    with pytest.raises(ValueError):
        aspect_ratio_dimensions("4:3")  # type: ignore[arg-type]


def test_disabled_intro_and_outro_effective_duration_is_zero() -> None:
    data = _base_storyboard_dict()
    data["intro"] = {"enabled": False, "subtitle": "Ignored", "duration_sec": 4.0}
    data["outro"] = {"enabled": False, "headline": "Done", "duration_sec": 5.0}
    sb = Storyboard.model_validate(data)
    assert effective_intro_duration(sb) == 0.0
    assert effective_outro_duration(sb) == 0.0
    assert sb.effective_intro_duration() == 0.0
    assert sb.effective_outro_duration() == 0.0


def test_partial_scene_presenter_inheritance() -> None:
    data = _base_storyboard_dict()
    data["scenes"] = [
        {
            "id": "s1",
            "title": "Swap Avatar Only",
            "narration": "Avatar swaps while voice inherits.",
            "url": "http://127.0.0.1:4173/index.html",
            "presenter": {"avatar_id": "avatar-liam"},
        },
        {
            "id": "s2",
            "title": "Swap Voice Only",
            "narration": "Voice swaps while avatar inherits.",
            "url": "http://127.0.0.1:4173/index.html",
            "presenter": {"voice_id": "voice-crisp"},
        },
        {
            "id": "s3",
            "title": "Inherit Both",
            "narration": "Both inherit from storyboard.",
            "url": "http://127.0.0.1:4173/index.html",
        },
    ]
    sb = Storyboard.model_validate(data)
    p1 = resolve_scene_presenter(sb, sb.scenes[0])
    p2 = resolve_scene_presenter(sb, sb.scenes[1])
    p3 = resolve_scene_presenter(sb, sb.scenes[2])

    assert (p1.avatar_id, p1.voice_id) == ("avatar-liam", "voice-warm")
    assert (p2.avatar_id, p2.voice_id) == ("avatar-maya", "voice-crisp")
    assert (p3.avatar_id, p3.voice_id) == ("avatar-maya", "voice-warm")


def test_scene_url_and_source_video_are_mutually_exclusive() -> None:
    with pytest.raises(ValidationError):
        Scene(
            id="both-set",
            title="Bad",
            narration="Cannot set both",
            url="http://127.0.0.1:4173/index.html",
            source_video="clip.mp4",
        )
    with pytest.raises(ValidationError):
        Scene(
            id="neither-set",
            title="Bad",
            narration="Cannot omit both",
        )

    ok_video = Scene(
        id="local-clip",
        title="Video",
        narration="Uses pre-recorded clip.",
        source_video="clips/demo.mp4",
    )
    assert ok_video.source_video == "clips/demo.mp4"


def test_duplicate_scene_ids_and_secrets_rejected() -> None:
    dup_data = _base_storyboard_dict()
    dup_data["scenes"].append(
        {
            "id": "intro-scene",
            "title": "Duplicate",
            "narration": "Duplicate ID",
            "url": "http://127.0.0.1:4173/index.html",
        }
    )
    with pytest.raises(ValidationError):
        Storyboard.model_validate(dup_data)

    secret_data = _base_storyboard_dict()
    secret_token = "sk-" + "liveSecretToken1234567890"
    secret_data["scenes"][0]["narration"] = f"Use token {secret_token}"
    with pytest.raises((ValidationError, SecurityError)):
        Storyboard.model_validate(secret_data)


def test_pack_schemas_and_consent_rules() -> None:
    with pytest.raises(ValidationError):
        ConsentAttestation(
            consent_attested=False,
            subject_type="synthetic",
            source_note="Not attested",
        )
    with pytest.raises(ValidationError):
        ConsentAttestation(
            consent_attested=True,
            subject_type="unknown",  # type: ignore[arg-type]
            source_note="Invalid subject",
        )

    valid_consent = ConsentAttestation(
        consent_attested=True,
        subject_type="synthetic",
        source_note="Synthetic studio portrait",
    )
    digest = "a" * 64

    with pytest.raises(ValidationError):
        AvatarPack(
            id="avatar-cloud",
            name="Cloud",
            provider="cloud",
            asset_path="portrait.png",
            asset_sha256=digest,
            media_type="image",
            consent=valid_consent,
            provider_config={"vendor": "unknown"},
        )

    # Unsupported direct vendor provider name must fail schema validation
    with pytest.raises(ValidationError):
        VoicePack(
            id="voice-bad",
            name="Bad Voice",
            provider="openai",  # type: ignore[arg-type]
            voice_name="alloy",
            consent=valid_consent,
        )

    # Secrets inside provider_config must be rejected
    with pytest.raises((ValidationError, SecurityError)):
        VoicePack(
            id="voice-secret",
            name="Secret Voice",
            provider="cloud",
            voice_name="alloy",
            consent=valid_consent,
            provider_config={"vendor": "openai", "api_key": "should-fail"},
        )

    av = AvatarPack(
        id="avatar-ok",
        name="Maya",
        provider="bubble",
        asset_path="portrait.png",
        asset_sha256=digest,
        media_type="image",
        consent=valid_consent,
    )
    assert av.provider == "bubble"


def test_load_storyboard_json_and_export_json_schemas(tmp_path: Path) -> None:
    sb_json = tmp_path / "sb.json"
    sb_json.write_text(
        '{"title":"JSON SB","slug":"json-sb","presenter":{"avatar_id":"avatar-maya","voice_id":"voice-warm"},'
        '"scenes":[{"id":"s1","title":"One","narration":"Hi there.","url":"http://127.0.0.1:8080/"}]}',
        encoding="utf-8",
    )
    loaded = load_storyboard(sb_json)
    assert loaded.slug == "json-sb"
    schemas = export_json_schemas()
    assert set(schemas.keys()) == {
        "storyboard",
        "avatar_pack",
        "voice_pack",
        "timeline",
        "tutorials_manifest",
    }


def test_provider_config_bounds_and_scalar_enforcement() -> None:
    consent = ConsentAttestation(
        consent_attested=True,
        subject_type="synthetic",
        source_note="Synthetic provider config test",
    )
    digest = "a" * 64

    # Too many keys
    too_many = {f"k{i}": "v" for i in range(MAX_PROVIDER_CONFIG_KEYS + 1)}
    with pytest.raises(ValidationError, match="max key count"):
        AvatarPack(
            id="avatar-many",
            name="Many",
            provider="bubble",
            asset_path="portrait.png",
            asset_sha256=digest,
            media_type="image",
            consent=consent,
            provider_config=too_many,
        )

    # Nested dict/list rejected
    for nested_val in ({"inner": "x"}, ["a", "b"]):
        with pytest.raises(ValidationError, match="scalar"):
            VoicePack(
                id="voice-nested",
                name="Nested",
                provider="mock",
                voice_name="Aoede",
                consent=consent,
                provider_config={"bad": nested_val},
            )

    # Oversized string value rejected
    with pytest.raises(ValidationError, match="exceeds"):
        VoicePack(
            id="voice-longval",
            name="LongVal",
            provider="mock",
            voice_name="Aoede",
            consent=consent,
            provider_config={"note": "x" * 260},
        )

    # Total serialized size > 4096 bytes rejected (16 keys * 255 chars > 4096)
    huge_cfg = {f"key_{i:02d}": "a" * 250 for i in range(MAX_PROVIDER_CONFIG_KEYS)}
    with pytest.raises(ValidationError, match="serialized size"):
        AvatarPack(
            id="avatar-huge",
            name="Huge",
            provider="bubble",
            asset_path="portrait.png",
            asset_sha256=digest,
            media_type="image",
            consent=consent,
            provider_config=huge_cfg,
        )


def test_load_storyboard_size_cap_and_yaml_alias_rejection(tmp_path: Path) -> None:
    # Oversized storyboard file (>256 KiB)
    big_sb = tmp_path / "big.yaml"
    big_sb.write_text("title: 'x'\n# " + ("a" * (MAX_CONFIG_FILE_BYTES + 100)), encoding="utf-8")
    with pytest.raises(SecurityError, match="max size"):
        load_storyboard(big_sb)

    # YAML anchor / alias entity expansion rejected
    alias_sb = tmp_path / "alias.yaml"
    alias_sb.write_text(
        "\n".join(
            [
                'title: &t "Demo"',
                'slug: "alias-demo"',
                "presenter:",
                '  avatar_id: "avatar-maya"',
                '  voice_id: "voice-warm"',
                "scenes:",
                '  - id: "s1"',
                "    title: *t",
                '    narration: "Hello"',
                '    url: "http://127.0.0.1:4173/index.html"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="YAML"):
        load_storyboard(alias_sb)


def test_timeline_presenter_accent_color_rejects_css_injection() -> None:
    with pytest.raises(ValidationError, match="accent_color"):
        TimelinePresenter(
            avatar_id="avatar-maya",
            avatar_name="Maya",
            avatar_media_type="image",
            avatar_asset_path="avatars/maya.png",
            voice_id="voice-warm",
            accent_color="red; background:url(http://evil.example)",
            bubble_style="circle",
        )


def test_voice_pack_style_prompt_strips_control_bidi_and_tag_chars() -> None:
    consent = ConsentAttestation(
        consent_attested=True,
        subject_type="synthetic",
        source_note="Synthetic style prompt test",
    )
    vp = VoicePack(
        id="voice-clean-style",
        name="Clean Style",
        provider="mock",
        voice_name="Aoede",
        style_prompt="warm\u202e\U000e0041\u200b\x07 guide",
        consent=consent,
    )
    assert vp.style_prompt == "warm guide"


def test_supply_chain_pyproject_requirements_lock_and_ci_pins() -> None:
    import importlib.metadata as importlib_metadata
    import yaml

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "jsonschema" not in pyproject_text

    lock_path = REPO_ROOT / "requirements-lock.txt"
    assert lock_path.is_file()
    lock_lines = [
        line.strip()
        for line in lock_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(lock_lines) >= 10
    locked_pkgs: dict[str, str] = {}
    for line in lock_lines:
        assert "==" in line, f"Unpinned dependency in requirements-lock.txt: {line!r}"
        pkg_raw, ver = line.split("==", 1)
        norm_pkg = re.sub(r"[-_.]+", "-", pkg_raw.strip()).lower()
        locked_pkgs[norm_pkg] = ver.strip()

    assert "jsonschema" in locked_pkgs
    assert "rpds-py" in locked_pkgs

    # Walk active runtime + dev dependency closure of tutorial-craft and pytest in .venv
    from packaging.requirements import Requirement

    closure: set[str] = set()
    queue = ["tutorial-craft", "pytest"]
    while queue:
        dist_name = queue.pop(0)
        norm = re.sub(r"[-_.]+", "-", dist_name).lower()
        if norm in closure:
            continue
        closure.add(norm)
        try:
            reqs = importlib_metadata.requires(dist_name) or []
        except importlib_metadata.PackageNotFoundError:
            continue
        for req_str in reqs:
            req = Requirement(req_str)
            if req.marker is not None and not req.marker.evaluate():
                continue
            dep = re.sub(r"[-_.]+", "-", req.name).lower()
            if dep and dep not in closure:
                queue.append(dep)

    closure.discard("tutorial-craft")
    missing_from_lock = sorted(dep for dep in closure if dep not in locked_pkgs)
    assert missing_from_lock == [], f"Transitive deps missing from requirements-lock.txt: {missing_from_lock}"

    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    ci_text = ci_path.read_text(encoding="utf-8")
    ci_data = yaml.safe_load(ci_text)
    steps = ci_data["jobs"]["test"]["steps"]
    uses_refs = [step["uses"] for step in steps if "uses" in step]
    assert len(uses_refs) >= 3
    for ref in uses_refs:
        assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref), f"Action not SHA-pinned: {ref!r}"

    run_blocks = "\n".join(str(step.get("run", "")) for step in steps)
    assert "playwright install" in run_blocks
    assert "pip-audit" in run_blocks
    assert "npm --prefix remotion audit" in run_blocks
    assert "cyclonedx-py" in run_blocks
    assert "npm --prefix remotion sbom" in run_blocks
