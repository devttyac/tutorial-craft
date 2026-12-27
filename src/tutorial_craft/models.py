"""Pydantic v2 data models and schema helpers for storyboards, packs, timelines, and manifests."""

from __future__ import annotations

import json
import math
import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

from tutorial_craft.security import (
    MAX_CONFIG_FILE_BYTES,
    MAX_PROVIDER_CONFIG_BYTES,
    MAX_PROVIDER_CONFIG_KEY_LEN,
    MAX_PROVIDER_CONFIG_KEYS,
    MAX_PROVIDER_CONFIG_VAL_LEN,
    SecurityError,
    sanitize_untrusted_text,
    scan_no_secrets,
)

SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
PACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$")
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

AspectRatio = Literal["16:9", "9:16", "1:1"]
BubbleStyle = Literal["circle", "pill"]
DockPosition = Literal["bottom-right", "bottom-left", "top-right", "top-left", "hidden"]
ActionType = Literal["click", "fill", "hover", "scroll", "wait", "press", "navigate"]
SubjectType = Literal["self", "licensed", "synthetic"]
AvatarProviderKind = Literal["bubble", "cloud", "http_worker"]
VoiceProviderKind = Literal["gemini", "local", "cloud", "mock"]
RendererKind = Literal["remotion", "ffmpeg"]

ASPECT_RATIO_DIMENSIONS: dict[str, tuple[int, int]] = {
    "16:9": (1280, 720),
    "9:16": (720, 1280),
    "1:1": (1080, 1080),
}


def aspect_ratio_dimensions(aspect_ratio: AspectRatio) -> tuple[int, int]:
    """Return canonical (width, height) pixel dimensions for a storyboard aspect ratio."""
    try:
        return ASPECT_RATIO_DIMENSIONS[aspect_ratio]
    except KeyError as exc:
        raise ValueError(f"Unsupported aspect ratio: {aspect_ratio!r}") from exc


def _validate_single_filename(value: str, field_name: str) -> str:
    if (
        not value
        or "/" in value
        or "\\" in value
        or ":" in value
        or ".." in value
        or value.startswith(".")
        or any(ord(ch) < 32 for ch in value)
    ):
        raise ValueError(f"{field_name} must be a plain relative filename inside the pack directory")
    return value


def _validate_provider_config(value: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("provider_config must be a mapping")
    if len(value) > MAX_PROVIDER_CONFIG_KEYS:
        raise ValueError(
            f"provider_config exceeds max key count ({len(value)} > {MAX_PROVIDER_CONFIG_KEYS})"
        )
    cleaned: dict[str, Any] = {}
    for key, val in value.items():
        if not isinstance(key, str) or not (1 <= len(key) <= MAX_PROVIDER_CONFIG_KEY_LEN):
            raise ValueError(
                f"provider_config keys must be 1..{MAX_PROVIDER_CONFIG_KEY_LEN} character strings"
            )
        if sanitize_untrusted_text(key) != key:
            raise ValueError("provider_config keys must not contain control or bidi characters")
        if val is None or isinstance(val, (bool, int)):
            cleaned[key] = val
        elif isinstance(val, float):
            if math.isnan(val) or math.isinf(val):
                raise ValueError(f"provider_config float value for {key!r} must be finite")
            cleaned[key] = val
        elif isinstance(val, str):
            if len(val) > MAX_PROVIDER_CONFIG_VAL_LEN:
                raise ValueError(
                    f"provider_config string value for {key!r} exceeds {MAX_PROVIDER_CONFIG_VAL_LEN} characters"
                )
            cleaned[key] = sanitize_untrusted_text(val, max_len=MAX_PROVIDER_CONFIG_VAL_LEN)
        else:
            raise ValueError(
                f"provider_config value for {key!r} must be a scalar (str, int, float, bool, or None)"
            )

    encoded_len = len(json.dumps(cleaned, ensure_ascii=True).encode("utf-8"))
    if encoded_len > MAX_PROVIDER_CONFIG_BYTES:
        raise ValueError(
            f"provider_config serialized size ({encoded_len} bytes) exceeds max ({MAX_PROVIDER_CONFIG_BYTES})"
        )
    return cleaned


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ConsentAttestation(StrictModel):
    consent_attested: StrictBool
    subject_type: SubjectType
    source_note: str = Field(..., min_length=3, max_length=500)

    @field_validator("consent_attested")
    @classmethod
    def _require_true_consent(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("consent_attested must be literal boolean true")
        return value

    @field_validator("source_note")
    @classmethod
    def _clean_source_note(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("source_note must contain at least 3 non-whitespace characters")
        return cleaned


class PresenterRef(StrictModel):
    avatar_id: str
    voice_id: str

    @field_validator("avatar_id", "voice_id")
    @classmethod
    def _check_pack_id(cls, value: str) -> str:
        if not PACK_ID_RE.fullmatch(value):
            raise ValueError(
                f"Invalid pack identifier {value!r}: must match {PACK_ID_RE.pattern}"
            )
        return value


class ScenePresenterOverride(StrictModel):
    avatar_id: str | None = None
    voice_id: str | None = None

    @field_validator("avatar_id", "voice_id")
    @classmethod
    def _check_optional_pack_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not PACK_ID_RE.fullmatch(value):
            raise ValueError(
                f"Invalid pack identifier {value!r}: must match {PACK_ID_RE.pattern}"
            )
        return value


class Theme(StrictModel):
    accent_color: str = "#2563eb"
    background_color: str = "#0f172a"
    surface_color: str = "#1e293b"
    text_color: str = "#f8fafc"
    bubble_style: BubbleStyle = "circle"

    @field_validator("accent_color", "background_color", "surface_color", "text_color")
    @classmethod
    def _check_hex_color(cls, value: str) -> str:
        if not HEX_COLOR_RE.fullmatch(value):
            raise ValueError(f"Invalid hex color {value!r}: expected #RRGGBB")
        return value


class IntroConfig(StrictModel):
    enabled: bool = True
    subtitle: str = Field(default="", max_length=200)
    duration_sec: float = Field(default=2.5, ge=0.5, le=10.0)

    @property
    def effective_duration_sec(self) -> float:
        return self.duration_sec if self.enabled else 0.0


class OutroConfig(StrictModel):
    enabled: bool = True
    headline: str = Field(default="Try it today", max_length=160)
    cta: str = Field(default="", max_length=200)
    duration_sec: float = Field(default=2.5, ge=0.5, le=10.0)

    @property
    def effective_duration_sec(self) -> float:
        return self.duration_sec if self.enabled else 0.0


class Action(StrictModel):
    type: ActionType
    selector: str | None = Field(default=None, max_length=300)
    value: str | None = Field(default=None, max_length=500)
    ms: int = Field(default=400, ge=0, le=30000)


class Scene(StrictModel):
    id: str = Field(..., max_length=64)
    title: str = Field(..., min_length=1, max_length=120)
    narration: str = Field(..., min_length=1, max_length=2000)
    url: str | None = Field(default=None, max_length=2048)
    source_video: str | None = Field(default=None, max_length=1024)
    actions: list[Action] = Field(default_factory=list, max_length=32)
    focus_selector: str | None = Field(default=None, max_length=300)
    focus_bbox: tuple[float, float, float, float] | None = None
    zoom_scale: float = Field(default=1.0, ge=1.0, le=2.5)
    callout: str | None = Field(default=None, max_length=80)
    dock: DockPosition = "bottom-right"
    presenter: ScenePresenterOverride | None = None
    duration_sec: float | None = Field(default=None, ge=0.5, le=300.0)

    @field_validator("id")
    @classmethod
    def _check_scene_id(cls, value: str) -> str:
        if not SLUG_RE.fullmatch(value):
            raise ValueError(f"Invalid scene id {value!r}: must match {SLUG_RE.pattern}")
        return value

    @field_validator("narration", "title")
    @classmethod
    def _require_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must not be blank")
        return cleaned

    @field_validator("focus_bbox")
    @classmethod
    def _check_bbox(
        cls, value: tuple[float, float, float, float] | None
    ) -> tuple[float, float, float, float] | None:
        if value is None:
            return None
        x, y, w, h = value
        if x < 0 or y < 0 or w <= 0 or h <= 0:
            raise ValueError("focus_bbox must have x>=0, y>=0, w>0, h>0")
        return value

    @model_validator(mode="after")
    def _check_url_xor_source_video(self) -> Scene:
        has_url = self.url is not None and bool(self.url.strip())
        has_video = self.source_video is not None and bool(self.source_video.strip())
        if has_url == has_video:
            raise ValueError(
                f"Scene {self.id!r} must specify exactly one of 'url' or 'source_video'"
            )
        return self


class Storyboard(StrictModel):
    title: str = Field(..., min_length=1, max_length=160)
    slug: str = Field(..., max_length=64)
    presenter: PresenterRef
    aspect_ratio: AspectRatio = "16:9"
    fps: int = Field(default=30, ge=24, le=60)
    theme: Theme = Field(default_factory=Theme)
    intro: IntroConfig = Field(default_factory=IntroConfig)
    outro: OutroConfig = Field(default_factory=OutroConfig)
    scenes: list[Scene] = Field(..., min_length=1, max_length=30)

    @field_validator("slug")
    @classmethod
    def _check_slug(cls, value: str) -> str:
        if not SLUG_RE.fullmatch(value):
            raise ValueError(f"Invalid storyboard slug {value!r}: must match {SLUG_RE.pattern}")
        return value

    @field_validator("title")
    @classmethod
    def _check_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("title must not be blank")
        return cleaned

    @model_validator(mode="after")
    def _validate_storyboard_invariants(self) -> Storyboard:
        seen_ids: set[str] = set()
        for scene in self.scenes:
            if scene.id in seen_ids:
                raise ValueError(f"Duplicate scene id in storyboard: {scene.id!r}")
            seen_ids.add(scene.id)
        scan_no_secrets(self.model_dump(), field_path="storyboard")
        return self

    @property
    def dimensions(self) -> tuple[int, int]:
        return aspect_ratio_dimensions(self.aspect_ratio)

    def effective_intro_duration(self) -> float:
        return self.intro.effective_duration_sec

    def effective_outro_duration(self) -> float:
        return self.outro.effective_duration_sec

    def resolve_presenter(self, scene: Scene) -> PresenterRef:
        return resolve_scene_presenter(self, scene)


def resolve_scene_presenter(storyboard: Storyboard, scene: Scene) -> PresenterRef:
    """Resolve effective avatar_id and voice_id for a scene, inheriting omitted fields."""
    if scene.presenter is None:
        return storyboard.presenter
    return PresenterRef(
        avatar_id=scene.presenter.avatar_id or storyboard.presenter.avatar_id,
        voice_id=scene.presenter.voice_id or storyboard.presenter.voice_id,
    )


def effective_intro_duration(storyboard: Storyboard) -> float:
    """Return 0.0 when intro is disabled, otherwise intro.duration_sec."""
    return storyboard.intro.effective_duration_sec


def effective_outro_duration(storyboard: Storyboard) -> float:
    """Return 0.0 when outro is disabled, otherwise outro.duration_sec."""
    return storyboard.outro.effective_duration_sec


class AvatarPack(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    id: str
    name: str = Field(..., min_length=1, max_length=80)
    provider: AvatarProviderKind = "bubble"
    asset_path: str
    asset_sha256: str
    media_type: Literal["image", "video"]
    accent_color: str | None = None
    bubble_shape: BubbleStyle = "circle"
    consent: ConsentAttestation
    provider_config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        if not PACK_ID_RE.fullmatch(value):
            raise ValueError(f"Invalid avatar pack id {value!r}")
        return value

    @field_validator("asset_path")
    @classmethod
    def _check_asset_path(cls, value: str) -> str:
        return _validate_single_filename(value, "asset_path")

    @field_validator("asset_sha256")
    @classmethod
    def _check_sha256(cls, value: str) -> str:
        if not SHA256_HEX_RE.fullmatch(value):
            raise ValueError("asset_sha256 must be a 64-character lowercase SHA-256 hex digest")
        return value

    @field_validator("accent_color")
    @classmethod
    def _check_accent(cls, value: str | None) -> str | None:
        if value is not None and not HEX_COLOR_RE.fullmatch(value):
            raise ValueError(f"Invalid accent_color {value!r}: expected #RRGGBB")
        return value

    @field_validator("provider_config")
    @classmethod
    def _check_provider_config(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_provider_config(value)

    @model_validator(mode="after")
    def _validate_pack(self) -> AvatarPack:
        if self.provider == "cloud":
            vendor = self.provider_config.get("vendor")
            if vendor not in {"hedra", "heygen"}:
                raise ValueError(
                    "Cloud avatar pack requires provider_config.vendor in {'hedra', 'heygen'}"
                )
        scan_no_secrets(self.model_dump(), field_path="avatar_pack")
        return self


class VoicePack(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    id: str
    name: str = Field(..., min_length=1, max_length=80)
    provider: VoiceProviderKind = "mock"
    voice_name: str = Field(..., min_length=1, max_length=120)
    style_prompt: str | None = Field(default=None, max_length=240)
    reference_audio_path: str | None = None
    reference_audio_sha256: str | None = None
    sample_rate_hz: int = Field(default=24000, ge=8000, le=96000)
    consent: ConsentAttestation
    provider_config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        if not PACK_ID_RE.fullmatch(value):
            raise ValueError(f"Invalid voice pack id {value!r}")
        return value

    @field_validator("reference_audio_path")
    @classmethod
    def _check_ref_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_single_filename(value, "reference_audio_path")

    @field_validator("style_prompt")
    @classmethod
    def _clean_style_prompt(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return sanitize_untrusted_text(value, max_len=240)

    @field_validator("provider_config")
    @classmethod
    def _check_provider_config(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_provider_config(value)

    @field_validator("reference_audio_sha256")
    @classmethod
    def _check_ref_sha(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not SHA256_HEX_RE.fullmatch(value):
            raise ValueError("reference_audio_sha256 must be a 64-character lowercase SHA-256 hex digest")
        return value

    @model_validator(mode="after")
    def _validate_pack(self) -> VoicePack:
        if bool(self.reference_audio_path) != bool(self.reference_audio_sha256):
            raise ValueError(
                "reference_audio_path and reference_audio_sha256 must both be set or both omitted"
            )
        if self.provider == "cloud":
            vendor = self.provider_config.get("vendor")
            if vendor not in {"elevenlabs", "openai"}:
                raise ValueError(
                    "Cloud voice pack requires provider_config.vendor in {'elevenlabs', 'openai'}"
                )
        scan_no_secrets(self.model_dump(), field_path="voice_pack")
        return self


class FocusBBox(StrictModel):
    t_sec: float = Field(ge=0.0)
    x: float = Field(ge=0.0)
    y: float = Field(ge=0.0)
    w: float = Field(gt=0.0)
    h: float = Field(gt=0.0)


class CaptionCue(StrictModel):
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)
    text: str


class TimelinePresenter(StrictModel):
    avatar_id: str
    avatar_name: str
    avatar_media_type: Literal["image", "video"]
    avatar_asset_path: str
    avatar_video_path: str | None = None
    voice_id: str
    accent_color: str
    bubble_style: BubbleStyle
    avatar_subject_type: SubjectType = "synthetic"
    voice_subject_type: SubjectType = "synthetic"
    avatar_provider: str = "bubble"
    voice_provider: str = "mock"
    avatar_video_duration_sec: float | None = Field(default=None, gt=0.0)

    @field_validator("accent_color")
    @classmethod
    def _check_accent_color(cls, value: str) -> str:
        if not HEX_COLOR_RE.fullmatch(value):
            raise ValueError(f"Invalid accent_color {value!r}: expected #RRGGBB")
        return value


class TimelineScene(StrictModel):
    id: str
    title: str
    start_sec: float = Field(ge=0.0)
    duration_sec: float = Field(gt=0.0)
    clip_path: str
    audio_path: str
    audio_duration_sec: float = Field(gt=0.0)
    amplitude_envelope: list[float]
    focus_bboxes: list[FocusBBox] = Field(default_factory=list)
    zoom_scale: float = Field(default=1.0, ge=1.0, le=2.5)
    callout: str | None = None
    dock: DockPosition = "bottom-right"
    presenter: TimelinePresenter
    caption_cues: list[CaptionCue] = Field(default_factory=list)


class TimelineChapter(StrictModel):
    scene_id: str | None = None
    title: str
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)


class TimelineIntro(StrictModel):
    enabled: bool
    title: str
    subtitle: str = ""
    duration_sec: float = Field(ge=0.0)


class TimelineOutro(StrictModel):
    enabled: bool
    headline: str
    cta: str = ""
    duration_sec: float = Field(ge=0.0)


class Timeline(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    title: str
    slug: str
    width: int = Field(gt=0)
    height: int = Field(gt=0)
    fps: int = Field(ge=24, le=60)
    renderer: RendererKind = "remotion"
    total_duration_sec: float = Field(gt=0.0)
    theme: Theme
    intro: TimelineIntro
    outro: TimelineOutro
    default_presenter: PresenterRef | None = None
    scenes: list[TimelineScene]
    chapters: list[TimelineChapter]


class ManifestScenePresenter(StrictModel):
    scene_id: str
    avatar_id: str
    voice_id: str
    avatar_subject_type: SubjectType = "synthetic"
    voice_subject_type: SubjectType = "synthetic"
    avatar_provider: str = "bubble"
    voice_provider: str = "mock"


class ManifestChapter(StrictModel):
    scene_id: str | None = None
    title: str
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)


class ManifestTutorial(StrictModel):
    slug: str
    title: str
    mp4_path: str
    mp4_sha256: str
    vtt_path: str
    vtt_sha256: str
    poster_path: str
    poster_sha256: str
    timeline_path: str
    timeline_sha256: str
    duration_sec: float = Field(gt=0.0)
    width: int = Field(gt=0)
    height: int = Field(gt=0)
    fps: int = Field(ge=24, le=60)
    renderer: RendererKind
    default_presenter: PresenterRef
    scene_presenters: list[ManifestScenePresenter]
    chapters: list[ManifestChapter]
    synthetic_media_disclosure: bool = True
    subject_types: list[SubjectType] = Field(default_factory=lambda: ["synthetic"])


class TutorialsManifest(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    generated_at: str
    tutorials: list[ManifestTutorial]


class _NoAliasSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects anchors and aliases to prevent entity expansion."""

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are forbidden in storyboards")
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise ValueError("YAML anchors are forbidden in storyboards")
        return super().compose_node(parent, index)

    def fetch_alias(self) -> None:
        raise ValueError("YAML aliases are forbidden in storyboards")


def load_storyboard(path: Path) -> Storyboard:
    """Load and validate a YAML or JSON storyboard file."""
    if os.path.islink(path) or not path.is_file():
        raise SecurityError(f"Storyboard path must be a regular non-symlink file: {path}")
    size = path.stat().st_size
    if size > MAX_CONFIG_FILE_BYTES:
        raise SecurityError(
            f"Storyboard file exceeds max size ({size} > {MAX_CONFIG_FILE_BYTES} bytes)"
        )

    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
    else:
        data = yaml.load(raw, Loader=_NoAliasSafeLoader)
    if not isinstance(data, dict):
        raise ValueError(f"Storyboard root in {path} must be a YAML/JSON mapping")
    return Storyboard.model_validate(data)


def export_json_schemas() -> dict[str, dict[str, Any]]:
    """Return JSON Schemas for core tutorial-craft models."""
    return {
        "storyboard": Storyboard.model_json_schema(),
        "avatar_pack": AvatarPack.model_json_schema(),
        "voice_pack": VoicePack.model_json_schema(),
        "timeline": Timeline.model_json_schema(),
        "tutorials_manifest": TutorialsManifest.model_json_schema(),
    }
