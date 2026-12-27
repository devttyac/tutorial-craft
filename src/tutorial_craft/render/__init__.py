"""Rendering, captioning, timeline orchestration, and manifest publishing."""

from __future__ import annotations

from tutorial_craft.render.captions import (
    format_vtt_timestamp,
    generate_caption_cues,
    write_webvtt,
)
from tutorial_craft.render.manifest import ManifestError, publish_manifest
from tutorial_craft.render.pipeline import (
    preview_scene,
    render_tutorial,
    validate_storyboard_file,
)
from tutorial_craft.render.remotion_bridge import (
    RenderError,
    extract_poster,
    get_remotion_dir,
    render_timeline,
    render_with_ffmpeg,
    render_with_remotion,
)

__all__ = [
    "ManifestError",
    "RenderError",
    "extract_poster",
    "format_vtt_timestamp",
    "generate_caption_cues",
    "get_remotion_dir",
    "preview_scene",
    "publish_manifest",
    "render_timeline",
    "render_tutorial",
    "render_with_ffmpeg",
    "render_with_remotion",
    "validate_storyboard_file",
    "write_webvtt",
]
