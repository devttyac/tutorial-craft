"""Local stdio MCP server for tutorial-craft exposing 9 strictly validated tools."""

from __future__ import annotations

import argparse
import html
import inspect
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Sequence

import anyio
import mcp.types as types
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server
from pydantic import Field, StrictBool, ValidationError

from tutorial_craft.capture.ui_inspector import inspect_ui_targets as run_inspect_ui_targets
from tutorial_craft.models import (
    AvatarProviderKind,
    BubbleStyle,
    StrictModel,
    SubjectType,
    VoiceProviderKind,
)
from tutorial_craft.packs.registry import (
    delete_pack as run_delete_pack,
    import_avatar_pack as run_import_avatar_pack,
    import_voice_pack as run_import_voice_pack,
    list_packs as run_list_packs,
    resolve_packs_dir,
)
from tutorial_craft.render.manifest import publish_manifest as run_publish_manifest
from tutorial_craft.render.pipeline import (
    preview_scene as run_preview_scene,
    render_tutorial as run_render_tutorial,
    validate_storyboard_file as run_validate_storyboard,
)
from tutorial_craft.security import (
    SecurityError,
    _parse_origin_entry,
    assert_no_user_symlinks_in_ancestors,
    emit_audit_event,
    frame_manifest_payload,
    frame_pack_payload,
    frame_storyboard_payload,
    safe_resolve_under,
    sanitize_exception_message,
    sanitize_untrusted_text,
    validate_storage_state,
    wrap_untrusted_data,
)

_FRAMED_ENVELOPE_RE = re.compile(
    r'^<untrusted_(?P<label>[a-z0-9_]+) nonce="(?P<nonce>[0-9a-f]{32})">\n(?P<body>[^<>]*)\n</untrusted_(?P=label)>$',
    re.DOTALL,
)


class InspectUiTargetsInput(StrictModel):
    url: str = Field(..., min_length=1, max_length=2048)
    storage_state: str | None = Field(default=None, max_length=1024)
    auth_hook: str | None = Field(default=None, max_length=256)
    max_elements: int = Field(default=50, ge=1, le=200)
    viewport_width: int = Field(default=1280, ge=320, le=3840)
    viewport_height: int = Field(default=720, ge=320, le=2160)
    timeout_ms: int = Field(default=15000, ge=1000, le=60000)


class ImportAvatarPackInput(StrictModel):
    source_path: str = Field(..., min_length=1, max_length=1024)
    avatar_id: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=1, max_length=80)
    consent_attested: StrictBool
    subject_type: SubjectType
    source_note: str = Field(..., min_length=3, max_length=500)
    provider: AvatarProviderKind = "bubble"
    provider_config: dict[str, Any] | None = None
    accent_color: str | None = None
    bubble_shape: BubbleStyle = "circle"
    overwrite: StrictBool = False
    packs_dir: str | None = Field(default=None, max_length=1024)


class ImportVoicePackInput(StrictModel):
    voice_id: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=1, max_length=80)
    voice_name: str = Field(..., min_length=1, max_length=120)
    consent_attested: StrictBool
    subject_type: SubjectType
    source_note: str = Field(..., min_length=3, max_length=500)
    source_path: str | None = Field(default=None, max_length=1024)
    provider: VoiceProviderKind = "mock"
    provider_config: dict[str, Any] | None = None
    style_prompt: str | None = Field(default=None, max_length=240)
    sample_rate_hz: int = Field(default=24000, ge=8000, le=96000)
    overwrite: StrictBool = False
    packs_dir: str | None = Field(default=None, max_length=1024)


class ListPacksInput(StrictModel):
    kind: Literal["all", "avatar", "voice"] = "all"
    packs_dir: str | None = Field(default=None, max_length=1024)


class DeletePackInput(StrictModel):
    kind: Literal["avatar", "voice"]
    pack_id: str = Field(..., min_length=2, max_length=64)
    packs_dir: str | None = Field(default=None, max_length=1024)


class ValidateStoryboardInput(StrictModel):
    storyboard_path: str = Field(..., min_length=1, max_length=1024)
    packs_dir: str | None = Field(default=None, max_length=1024)
    storage_state: str | None = Field(default=None, max_length=1024)


class PreviewSceneInput(StrictModel):
    storyboard_path: str = Field(..., min_length=1, max_length=1024)
    scene_id: str = Field(..., min_length=1, max_length=64)
    out_dir: str = Field(..., min_length=1, max_length=1024)
    voice_provider: str = Field(default="auto", max_length=32)
    avatar_provider: str = Field(default="auto", max_length=32)
    renderer: Literal["auto", "remotion", "ffmpeg"] = "auto"
    packs_dir: str | None = Field(default=None, max_length=1024)
    storage_state: str | None = Field(default=None, max_length=1024)
    auth_hook: str | None = Field(default=None, max_length=256)
    use_macos_say: StrictBool = False


class RenderTutorialInput(StrictModel):
    storyboard_path: str = Field(..., min_length=1, max_length=1024)
    out_dir: str = Field(..., min_length=1, max_length=1024)
    voice_provider: str = Field(default="auto", max_length=32)
    avatar_provider: str = Field(default="auto", max_length=32)
    renderer: Literal["auto", "remotion", "ffmpeg"] = "auto"
    packs_dir: str | None = Field(default=None, max_length=1024)
    storage_state: str | None = Field(default=None, max_length=1024)
    auth_hook: str | None = Field(default=None, max_length=256)
    use_macos_say: StrictBool = False


class PublishManifestInput(StrictModel):
    out_dir: str = Field(..., min_length=1, max_length=1024)
    manifest_path: str | None = Field(default=None, max_length=1024)


TOOL_SPECS: list[tuple[str, str, type[StrictModel], types.ToolAnnotations]] = [
    (
        "inspect_ui_targets",
        "Inspect interactive UI selectors and bounding boxes on a loopback or allowlisted URL.",
        InspectUiTargetsInput,
        types.ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
    ),
    (
        "import_avatar_pack",
        "Validate, hash, and import a consented avatar pack from a file, directory, or zip.",
        ImportAvatarPackInput,
        types.ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=False,
        ),
    ),
    (
        "import_voice_pack",
        "Validate and import a consented voice preset or zero-shot cloning voice pack.",
        ImportVoicePackInput,
        types.ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=False,
        ),
    ),
    (
        "list_packs",
        "List installed avatar and voice packs with SHA-256 and consent metadata.",
        ListPacksInput,
        types.ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    ),
    (
        "delete_pack",
        "Delete an installed avatar or voice pack from the confined packs registry.",
        DeletePackInput,
        types.ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=False,
        ),
    ),
    (
        "validate_storyboard",
        "Validate a storyboard YAML/JSON file, referenced packs (SHA-256), and capture URLs.",
        ValidateStoryboardInput,
        types.ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    ),
    (
        "preview_scene",
        "Render a single scene preview MP4 and poster JPG without intro or outro.",
        PreviewSceneInput,
        types.ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
    ),
    (
        "render_tutorial",
        "Run the full tutorial-craft pipeline to emit MP4, WebVTT, poster JPG, timeline, and manifest.",
        RenderTutorialInput,
        types.ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
    ),
    (
        "publish_manifest",
        "Verify tutorial artifacts with ffprobe/SHA-256 and write tutorials-manifest.json.",
        PublishManifestInput,
        types.ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    ),
]

TOOL_MODEL_MAP: dict[str, type[StrictModel]] = {
    name: model for name, _, model, _ in TOOL_SPECS
}


def _normalize_origin_entry(raw: str) -> str:
    scheme, hostname, port = _parse_origin_entry(raw)
    host_fmt = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 80 if scheme == "http" else 443
    if port == default_port:
        return f"{scheme}://{host_fmt}"
    return f"{scheme}://{host_fmt}:{port}"


@dataclass(frozen=True)
class MCPServerContext:
    workspace_root: Path
    packs_dir: Path
    allowed_auth_hooks: tuple[str, ...] = ()
    allowed_origins: tuple[str, ...] = ()

    @classmethod
    def from_args(
        cls,
        *,
        workspace_root: Path | str | None = None,
        packs_dir: Path | str | None = None,
        allow_auth_hooks: Sequence[str] | None = None,
        allowed_origins: Sequence[str] | None = None,
    ) -> MCPServerContext:
        raw_ws = (
            workspace_root
            if workspace_root is not None
            else (os.environ.get("TUTORIAL_CRAFT_WORKSPACE_ROOT", "").strip() or Path.cwd())
        )
        ws_path = Path(raw_ws).expanduser()
        assert_no_user_symlinks_in_ancestors(ws_path)
        if os.path.lexists(ws_path) and os.path.islink(ws_path):
            raise SecurityError("Workspace root must not be a symlink")
        ws_resolved = ws_path.resolve()
        home_resolved = Path.home().resolve()
        fs_root = Path(ws_resolved.anchor) if ws_resolved.anchor else Path("/")
        if ws_resolved == fs_root or ws_resolved == Path("/") or ws_resolved == home_resolved:
            raise SecurityError(
                "Workspace root must not be the filesystem root or user home directory; "
                "specify an explicit project directory via --workspace-root or TUTORIAL_CRAFT_WORKSPACE_ROOT"
            )

        packs_resolved = resolve_packs_dir(packs_dir).resolve()

        hooks: list[str] = []
        env_hooks = os.environ.get("TUTORIAL_CRAFT_ALLOWED_AUTH_HOOKS", "").strip()
        if env_hooks:
            for item in env_hooks.split(","):
                cleaned = item.strip()
                if cleaned and cleaned not in hooks:
                    hooks.append(cleaned)
        for item in allow_auth_hooks or ():
            cleaned = item.strip()
            if cleaned and cleaned not in hooks:
                hooks.append(cleaned)

        origins: list[str] = []
        env_origins = os.environ.get("TUTORIAL_CRAFT_ALLOWED_ORIGINS", "").strip()
        if env_origins:
            for item in env_origins.split(","):
                cleaned = item.strip()
                if cleaned:
                    normalized = _normalize_origin_entry(cleaned)
                    if normalized not in origins:
                        origins.append(normalized)
        for item in allowed_origins or ():
            normalized = _normalize_origin_entry(item)
            if normalized not in origins:
                origins.append(normalized)

        return cls(
            workspace_root=ws_resolved,
            packs_dir=packs_resolved,
            allowed_auth_hooks=tuple(hooks),
            allowed_origins=tuple(origins),
        )


def _confine_packs_dir(raw_packs_dir: str | None, context: MCPServerContext) -> Path:
    if raw_packs_dir is None:
        return context.packs_dir
    cand = Path(raw_packs_dir).expanduser()
    try:
        return safe_resolve_under(context.packs_dir, cand, must_exist=False)
    except SecurityError as exc:
        raise SecurityError(
            "Tool argument 'packs_dir' must stay within the configured packs_dir"
        ) from exc


def _confine_workspace(
    path_str: str,
    context: MCPServerContext,
    *,
    must_exist: bool,
) -> Path:
    return safe_resolve_under(context.workspace_root, Path(path_str), must_exist=must_exist)


def _is_valid_framed_envelope(
    value: Any,
    accepted_labels: Sequence[str],
    *,
    max_len: int | None = None,
) -> bool:
    if not isinstance(value, str):
        return False
    match = _FRAMED_ENVELOPE_RE.fullmatch(value)
    if match is None or match.group("label") not in accepted_labels:
        return False
    body = match.group("body")
    if sanitize_untrusted_text(body) != body:
        return False
    if max_len is not None and len(html.unescape(body)) > max_len:
        return False
    return True


def _wrap_if_unframed(
    label: str,
    value: Any,
    *,
    accepted_labels: Sequence[str] | None = None,
    max_len: int | None = None,
) -> str:
    labels = accepted_labels if accepted_labels is not None else (label,)
    if _is_valid_framed_envelope(value, labels, max_len=max_len):
        return str(value)
    return wrap_untrusted_data(label, value, max_len=max_len)


def _frame_inspect_result(raw: dict[str, Any]) -> dict[str, Any]:
    framed = dict(raw)
    if "url" in framed and framed["url"] is not None:
        framed["url"] = _wrap_if_unframed("dom_url", framed["url"])
    if "title" in framed and framed["title"] is not None:
        framed["title"] = _wrap_if_unframed(
            "page_title",
            framed["title"],
            accepted_labels=("page_title", "dom_title"),
            max_len=256,
        )
    elements = framed.get("elements")
    if isinstance(elements, list):
        safe_elements: list[dict[str, Any]] = []
        for elem in elements:
            if not isinstance(elem, dict):
                continue
            item = dict(elem)
            if "selector" in item and item["selector"] is not None:
                item["selector"] = _wrap_if_unframed(
                    "dom_selector", item["selector"], max_len=256
                )
            if "tag" in item and item["tag"] is not None:
                item["tag"] = _wrap_if_unframed("dom_tag", item["tag"], max_len=64)
            if "role" in item and item["role"] is not None:
                item["role"] = _wrap_if_unframed("dom_role", item["role"], max_len=64)
            if "label" in item and item["label"] is not None:
                item["label"] = _wrap_if_unframed("dom_label", item["label"])
            for text_key in ("text", "aria_label", "placeholder"):
                val = item.get(text_key)
                if val is not None:
                    item[text_key] = _wrap_if_unframed("dom", val)
            safe_elements.append(item)
        framed["elements"] = safe_elements
    return framed


def list_tool_definitions() -> list[types.Tool]:
    """Return MCP Tool definitions for all 9 tutorial-craft tools."""
    return [
        types.Tool(
            name=name,
            description=description,
            inputSchema=model.model_json_schema(),
            annotations=annotations,
        )
        for name, description, model, annotations in TOOL_SPECS
    ]


def _audit_metadata(name: str, parsed: StrictModel, context: MCPServerContext) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "tool": name,
        "allowed_origins_count": len(context.allowed_origins),
    }
    if isinstance(parsed, InspectUiTargetsInput):
        meta["has_storage_state"] = parsed.storage_state is not None
        meta["has_auth_hook"] = parsed.auth_hook is not None
    elif isinstance(parsed, ImportAvatarPackInput):
        meta["pack_id"] = parsed.avatar_id
        meta["subject_type"] = parsed.subject_type
        meta["provider"] = parsed.provider
        meta["overwrite"] = parsed.overwrite
    elif isinstance(parsed, ImportVoicePackInput):
        meta["pack_id"] = parsed.voice_id
        meta["subject_type"] = parsed.subject_type
        meta["provider"] = parsed.provider
        meta["overwrite"] = parsed.overwrite
    elif isinstance(parsed, ListPacksInput):
        meta["kind"] = parsed.kind
    elif isinstance(parsed, DeletePackInput):
        meta["kind"] = parsed.kind
        meta["pack_id"] = parsed.pack_id
    elif isinstance(parsed, ValidateStoryboardInput):
        meta["has_storage_state"] = parsed.storage_state is not None
    elif isinstance(parsed, PreviewSceneInput):
        meta["scene_id"] = parsed.scene_id
        meta["voice_provider"] = parsed.voice_provider
        meta["avatar_provider"] = parsed.avatar_provider
        meta["renderer"] = parsed.renderer
    elif isinstance(parsed, RenderTutorialInput):
        meta["voice_provider"] = parsed.voice_provider
        meta["avatar_provider"] = parsed.avatar_provider
        meta["renderer"] = parsed.renderer
    return meta


def dispatch_tool(
    name: str,
    arguments: dict[str, Any] | None,
    context: MCPServerContext,
) -> dict[str, Any]:
    """Validate and execute one of the 9 MCP tools with dual-root path confinement."""
    model_cls = TOOL_MODEL_MAP.get(name)
    if model_cls is None:
        emit_audit_event("mcp.tool_call", tool=name, status="error", reason="unknown_tool")
        raise ValueError(f"Unknown MCP tool: {name!r}")

    args_dict = dict(arguments or {})
    try:
        parsed = model_cls.model_validate(args_dict)
    except ValidationError as exc:
        emit_audit_event(
            "mcp.tool_call",
            tool=name,
            status="error",
            reason="validation_error",
            error=exc,
        )
        raise ValueError(
            f"Invalid arguments for tool {name!r}: {sanitize_exception_message(exc)}"
        ) from exc

    effective_origins = list(context.allowed_origins) if context.allowed_origins else None
    audit_meta = _audit_metadata(name, parsed, context)

    try:
        if name == "inspect_ui_targets":
            assert isinstance(parsed, InspectUiTargetsInput)
            storage_path: Path | None = None
            if parsed.storage_state is not None:
                storage_path = validate_storage_state(
                    parsed.storage_state,
                    [context.workspace_root],
                    allowed_origins=effective_origins,
                )
            inspect_kwargs: dict[str, Any] = {
                "allowed_origins": effective_origins,
                "allow_file_roots": None,
                "storage_state": storage_path,
                "auth_hook": parsed.auth_hook,
                "allowed_auth_hooks": context.allowed_auth_hooks,
                "max_elements": parsed.max_elements,
                "viewport_width": parsed.viewport_width,
                "viewport_height": parsed.viewport_height,
                "timeout_ms": parsed.timeout_ms,
                "workspace_root": context.workspace_root,
            }
            if "frame_output" in inspect.signature(run_inspect_ui_targets).parameters:
                inspect_kwargs["frame_output"] = False
            raw_res = run_inspect_ui_targets(parsed.url, **inspect_kwargs)
            result = _frame_inspect_result(raw_res)

        elif name == "import_avatar_pack":
            assert isinstance(parsed, ImportAvatarPackInput)
            src_path = _confine_workspace(parsed.source_path, context, must_exist=True)
            packs_dir = _confine_packs_dir(parsed.packs_dir, context)
            pack = run_import_avatar_pack(
                src_path,
                avatar_id=parsed.avatar_id,
                name=parsed.name,
                consent_attested=parsed.consent_attested,
                subject_type=parsed.subject_type,
                source_note=parsed.source_note,
                provider=parsed.provider,
                provider_config=parsed.provider_config,
                accent_color=parsed.accent_color,
                bubble_shape=parsed.bubble_shape,
                overwrite=parsed.overwrite,
                packs_dir=packs_dir,
            )
            result = {
                "ok": True,
                "pack": frame_pack_payload(pack.model_dump()),
                "packs_dir": str(packs_dir),
            }

        elif name == "import_voice_pack":
            assert isinstance(parsed, ImportVoicePackInput)
            src_path = (
                _confine_workspace(parsed.source_path, context, must_exist=True)
                if parsed.source_path is not None
                else None
            )
            packs_dir = _confine_packs_dir(parsed.packs_dir, context)
            pack = run_import_voice_pack(
                source_path=src_path,
                voice_id=parsed.voice_id,
                name=parsed.name,
                voice_name=parsed.voice_name,
                consent_attested=parsed.consent_attested,
                subject_type=parsed.subject_type,
                source_note=parsed.source_note,
                provider=parsed.provider,
                provider_config=parsed.provider_config,
                style_prompt=parsed.style_prompt,
                sample_rate_hz=parsed.sample_rate_hz,
                overwrite=parsed.overwrite,
                packs_dir=packs_dir,
            )
            result = {
                "ok": True,
                "pack": frame_pack_payload(pack.model_dump()),
                "packs_dir": str(packs_dir),
            }

        elif name == "list_packs":
            assert isinstance(parsed, ListPacksInput)
            packs_dir = _confine_packs_dir(parsed.packs_dir, context)
            listing = run_list_packs(parsed.kind, packs_dir=packs_dir)
            result = {
                "ok": True,
                "packs_dir": str(packs_dir),
                "avatars": [frame_pack_payload(item) for item in listing.get("avatars", [])],
                "voices": [frame_pack_payload(item) for item in listing.get("voices", [])],
            }

        elif name == "delete_pack":
            assert isinstance(parsed, DeletePackInput)
            packs_dir = _confine_packs_dir(parsed.packs_dir, context)
            removed = run_delete_pack(parsed.kind, parsed.pack_id, packs_dir=packs_dir)
            result = {
                "ok": True,
                "deleted": str(removed),
                "kind": parsed.kind,
                "pack_id": parsed.pack_id,
            }

        elif name == "validate_storyboard":
            assert isinstance(parsed, ValidateStoryboardInput)
            packs_dir = _confine_packs_dir(parsed.packs_dir, context)
            sb_path = _confine_workspace(parsed.storyboard_path, context, must_exist=True)
            val_res = run_validate_storyboard(
                sb_path,
                packs_dir=packs_dir,
                allowed_origins=effective_origins,
                workspace_root=context.workspace_root,
                allow_file_roots=None,
                storage_state=parsed.storage_state,
            )
            result = frame_storyboard_payload(val_res)

        elif name == "preview_scene":
            assert isinstance(parsed, PreviewSceneInput)
            packs_dir = _confine_packs_dir(parsed.packs_dir, context)
            sb_path = _confine_workspace(parsed.storyboard_path, context, must_exist=True)
            out_dir = _confine_workspace(parsed.out_dir, context, must_exist=False)
            prev_res = run_preview_scene(
                sb_path,
                parsed.scene_id,
                out_dir,
                voice_provider=parsed.voice_provider,
                avatar_provider=parsed.avatar_provider,
                renderer=parsed.renderer,
                packs_dir=packs_dir,
                allowed_origins=effective_origins,
                storage_state=parsed.storage_state,
                auth_hook=parsed.auth_hook,
                allowed_auth_hooks=context.allowed_auth_hooks,
                workspace_root=context.workspace_root,
                allow_file_roots=None,
                use_macos_say=parsed.use_macos_say,
            )
            result = frame_storyboard_payload(prev_res)

        elif name == "render_tutorial":
            assert isinstance(parsed, RenderTutorialInput)
            packs_dir = _confine_packs_dir(parsed.packs_dir, context)
            sb_path = _confine_workspace(parsed.storyboard_path, context, must_exist=True)
            out_dir = _confine_workspace(parsed.out_dir, context, must_exist=False)
            ren_res = run_render_tutorial(
                sb_path,
                out_dir,
                voice_provider=parsed.voice_provider,
                avatar_provider=parsed.avatar_provider,
                renderer=parsed.renderer,
                packs_dir=packs_dir,
                allowed_origins=effective_origins,
                storage_state=parsed.storage_state,
                auth_hook=parsed.auth_hook,
                allowed_auth_hooks=context.allowed_auth_hooks,
                workspace_root=context.workspace_root,
                allow_file_roots=None,
                use_macos_say=parsed.use_macos_say,
            )
            result = frame_storyboard_payload(ren_res)

        elif name == "publish_manifest":
            assert isinstance(parsed, PublishManifestInput)
            out_dir = _confine_workspace(parsed.out_dir, context, must_exist=True)
            manifest_path = (
                _confine_workspace(parsed.manifest_path, context, must_exist=False)
                if parsed.manifest_path is not None
                else None
            )
            manifest = run_publish_manifest(out_dir, manifest_path=manifest_path)
            result = {"ok": True, "manifest": frame_manifest_payload(manifest.model_dump())}

        else:
            raise ValueError(f"Unhandled tool: {name!r}")
    except Exception as exc:
        emit_audit_event("mcp.tool_call", status="error", error=exc, **audit_meta)
        raise

    emit_audit_event("mcp.tool_call", status="ok", **audit_meta)
    return result


def handle_jsonrpc_message(
    message: dict[str, Any],
    context: MCPServerContext,
) -> dict[str, Any] | None:
    """Deterministic JSON-RPC 2.0 dispatcher for unit/contract testing without stdio transport."""
    req_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "tutorial-craft", "version": "0.1.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        tools_payload = [
            tool.model_dump(by_alias=True, exclude_none=True)
            for tool in list_tool_definitions()
        ]
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": tools_payload},
        }

    if method == "tools/call":
        tool_name = params.get("name") if isinstance(params, dict) else None
        tool_args = params.get("arguments") if isinstance(params, dict) else None
        if not isinstance(tool_name, str) or not tool_name:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing tool name"},
            }
        try:
            payload = dispatch_tool(tool_name, tool_args, context)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "structuredContent": payload,
                    "isError": False,
                },
            }
        except Exception as exc:
            err_payload = {"ok": False, "error": sanitize_exception_message(exc)}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, indent=2)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32601,
            "message": sanitize_exception_message(f"Method not found: {method!r}"),
        },
    }


def create_mcp_server(context: MCPServerContext) -> Server[Any]:
    """Create a configured mcp.server.lowlevel.server.Server bound to context."""
    tools = list_tool_definitions()

    async def _on_list_tools(
        _ctx: Any,
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tools)

    async def _on_call_tool(
        _ctx: Any,
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        try:
            payload = await anyio.to_thread.run_sync(
                dispatch_tool, params.name, params.arguments, context
            )
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(payload, indent=2))],
                structuredContent=payload,
                isError=False,
            )
        except Exception as exc:
            err_payload = {"ok": False, "error": sanitize_exception_message(exc)}
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(err_payload, indent=2))],
                structuredContent=err_payload,
                isError=True,
            )

    return Server(
        "tutorial-craft",
        version="0.1.0",
        description="Local stdio MCP server for tutorial-craft UI walkthrough generation.",
        on_list_tools=_on_list_tools,
        on_call_tool=_on_call_tool,
    )


async def _serve_stdio(context: MCPServerContext) -> None:
    server = create_mcp_server(context)
    init_options = server.create_initialization_options()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, init_options)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tutorial-craft-mcp",
        description="Run the tutorial-craft local stdio MCP server.",
    )
    parser.add_argument(
        "--workspace-root",
        default=None,
        help="Root directory confining storyboards, source media, and render outputs (default: cwd or TUTORIAL_CRAFT_WORKSPACE_ROOT).",
    )
    parser.add_argument(
        "--packs-dir",
        default=None,
        help="Pack registry directory confining avatar and voice packs (default: TUTORIAL_CRAFT_PACKS_DIR or ~/.tutorial-craft/packs).",
    )
    parser.add_argument(
        "--allow-auth-hook",
        action="append",
        default=None,
        help="Allowlist a Python auth hook (module:callable). Repeatable; disabled by default.",
    )
    parser.add_argument(
        "--allowed-origin",
        action="append",
        default=None,
        help="Allowlist a capture origin (http(s)://host[:port]). Repeatable; loopback-only by default.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    context = MCPServerContext.from_args(
        workspace_root=args.workspace_root,
        packs_dir=args.packs_dir,
        allow_auth_hooks=args.allow_auth_hook,
        allowed_origins=args.allowed_origin,
    )
    anyio.run(_serve_stdio, context)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
