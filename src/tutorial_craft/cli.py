"""Command-line interface for tutorial-craft."""

from __future__ import annotations

import argparse
import html
import inspect
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Sequence

from tutorial_craft.capture.ui_inspector import inspect_ui_targets
from tutorial_craft.packs.registry import (
    delete_pack,
    import_avatar_pack,
    import_voice_pack,
    list_packs,
    resolve_packs_dir,
)
from tutorial_craft.render.manifest import publish_manifest
from tutorial_craft.render.pipeline import (
    preview_scene,
    render_tutorial,
    validate_storyboard_file,
)
from tutorial_craft.security import (
    SecurityError,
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


def _parse_bool_flag(raw: str | bool) -> bool:
    if isinstance(raw, bool):
        return raw
    norm = raw.strip().lower()
    if norm in {"1", "true", "yes", "y"}:
        return True
    if norm in {"0", "false", "no", "n"}:
        return False
    raise argparse.ArgumentTypeError(f"Invalid boolean value: {raw!r}")


def _resolve_workspace_root(raw: str | None) -> Path | None:
    val = raw or os.environ.get("TUTORIAL_CRAFT_WORKSPACE_ROOT", "").strip() or None
    if val is None:
        return None
    root = Path(val).expanduser()
    if os.path.islink(root):
        raise SecurityError(f"Workspace root must not be a symlink: {root}")
    return root.resolve()


def _resolve_allowed_auth_hooks(cli_hooks: Sequence[str] | None) -> tuple[str, ...]:
    hooks: list[str] = []
    env_raw = os.environ.get("TUTORIAL_CRAFT_ALLOWED_AUTH_HOOKS", "").strip()
    if env_raw:
        for item in env_raw.split(","):
            cleaned = item.strip()
            if cleaned and cleaned not in hooks:
                hooks.append(cleaned)
    for item in cli_hooks or ():
        cleaned = item.strip()
        if cleaned and cleaned not in hooks:
            hooks.append(cleaned)
    return tuple(hooks)


def _confine_if_workspace(
    path_str: str,
    workspace_root: Path | None,
    *,
    must_exist: bool,
) -> Path:
    raw = Path(path_str).expanduser()
    if workspace_root is not None:
        return safe_resolve_under(workspace_root, raw, must_exist=must_exist)
    if os.path.islink(raw):
        raise SecurityError(f"Symlink path refused: {raw}")
    if must_exist and not raw.exists():
        raise FileNotFoundError(f"Path does not exist: {raw}")
    return raw.resolve()


def _pick_first(*values: str | None, field: str) -> str:
    for val in values:
        if val is not None and val.strip():
            return val.strip()
    raise ValueError(f"Missing required argument: {field}")


def _make_common_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--packs-dir",
        default=argparse.SUPPRESS,
        help="Override pack registry directory (default: TUTORIAL_CRAFT_PACKS_DIR or ~/.tutorial-craft/packs)",
    )
    common.add_argument(
        "--workspace-root",
        default=argparse.SUPPRESS,
        help="Confine workspace inputs/outputs under this root directory",
    )
    common.add_argument(
        "--allow-auth-hook",
        action="append",
        default=argparse.SUPPRESS,
        help="Allowlist a startup auth hook (module:callable). Repeatable.",
    )
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit JSON output",
    )
    return common


def build_parser() -> argparse.ArgumentParser:
    common = _make_common_parser()
    parser = argparse.ArgumentParser(
        prog="tutorial-craft",
        description="Clean-room UI walkthrough video generator with swappable Google-Live presenters.",
    )
    parser.add_argument(
        "--packs-dir",
        default=None,
        help="Override pack registry directory",
    )
    parser.add_argument(
        "--workspace-root",
        default=None,
        help="Confine workspace inputs/outputs under this root directory",
    )
    parser.add_argument(
        "--allow-auth-hook",
        action="append",
        default=None,
        help="Allowlist a startup auth hook (module:callable). Repeatable.",
    )
    parser.add_argument("--json", action="store_true", default=True, help="Emit JSON output")

    sub = parser.add_subparsers(dest="command", required=True)

    # inspect
    p_inspect = sub.add_parser(
        "inspect",
        parents=[common],
        help="Inspect interactive UI targets on a loopback/allowlisted URL",
    )
    p_inspect.add_argument("url_pos", nargs="?", help="Target URL to inspect")
    p_inspect.add_argument("--url", dest="url_opt", default=None, help="Target URL to inspect")
    p_inspect.add_argument("--allowed-origin", action="append", default=None)
    p_inspect.add_argument("--storage-state", default=None)
    p_inspect.add_argument("--auth-hook", default=None)
    p_inspect.add_argument("--max-elements", type=int, default=50)
    p_inspect.add_argument("--width", type=int, default=1280)
    p_inspect.add_argument("--height", type=int, default=720)
    p_inspect.add_argument("--timeout-ms", type=int, default=15000)

    # pack group
    p_pack = sub.add_parser("pack", parents=[common], help="Manage avatar and voice packs")
    pack_sub = p_pack.add_subparsers(dest="pack_command", required=True)

    p_imp_av = pack_sub.add_parser(
        "import-avatar", parents=[common], help="Import and validate an avatar pack"
    )
    p_imp_av.add_argument("source_pos", nargs="?", help="Source file, directory, or .zip")
    p_imp_av.add_argument("--source", "--source-path", dest="source_opt", default=None)
    p_imp_av.add_argument("--avatar-id", "--id", dest="avatar_id", required=True)
    p_imp_av.add_argument("--name", required=True)
    p_imp_av.add_argument(
        "--consent-attested",
        nargs="?",
        const="true",
        default="false",
        type=_parse_bool_flag,
        help="Explicit consent attestation (must be true)",
    )
    p_imp_av.add_argument(
        "--subject-type",
        required=True,
        choices=["self", "licensed", "synthetic"],
    )
    p_imp_av.add_argument("--source-note", required=True)
    p_imp_av.add_argument(
        "--provider",
        default="bubble",
        choices=["bubble", "cloud", "http_worker"],
    )
    p_imp_av.add_argument("--provider-config", default=None, help="JSON object string")
    p_imp_av.add_argument("--accent-color", default=None)
    p_imp_av.add_argument("--bubble-shape", default="circle", choices=["circle", "pill"])
    p_imp_av.add_argument("--overwrite", action="store_true")

    p_imp_vo = pack_sub.add_parser(
        "import-voice", parents=[common], help="Import and validate a voice pack"
    )
    p_imp_vo.add_argument(
        "source_pos", nargs="?", help="Optional source clip/dir/zip for cloning"
    )
    p_imp_vo.add_argument("--source", "--source-path", dest="source_opt", default=None)
    p_imp_vo.add_argument("--voice-id", "--id", dest="voice_id", required=True)
    p_imp_vo.add_argument("--name", required=True)
    p_imp_vo.add_argument("--voice-name", required=True)
    p_imp_vo.add_argument(
        "--consent-attested",
        nargs="?",
        const="true",
        default="false",
        type=_parse_bool_flag,
        help="Explicit consent attestation (must be true)",
    )
    p_imp_vo.add_argument(
        "--subject-type",
        required=True,
        choices=["self", "licensed", "synthetic"],
    )
    p_imp_vo.add_argument("--source-note", required=True)
    p_imp_vo.add_argument(
        "--provider",
        default="mock",
        choices=["gemini", "local", "cloud", "mock"],
    )
    p_imp_vo.add_argument("--provider-config", default=None, help="JSON object string")
    p_imp_vo.add_argument("--style-prompt", default=None)
    p_imp_vo.add_argument("--sample-rate-hz", type=int, default=24000)
    p_imp_vo.add_argument("--overwrite", action="store_true")

    p_list = pack_sub.add_parser("list", parents=[common], help="List installed packs")
    p_list.add_argument("--kind", default="all", choices=["all", "avatar", "voice"])

    p_del = pack_sub.add_parser("delete", parents=[common], help="Delete an installed pack")
    p_del.add_argument("kind_pos", nargs="?", choices=["avatar", "voice"])
    p_del.add_argument("id_pos", nargs="?")
    p_del.add_argument("--kind", dest="kind_opt", choices=["avatar", "voice"], default=None)
    p_del.add_argument("--pack-id", "--id", dest="id_opt", default=None)

    # validate
    p_val = sub.add_parser(
        "validate", parents=[common], help="Validate a storyboard and its packs"
    )
    p_val.add_argument("storyboard_pos", nargs="?")
    p_val.add_argument("--storyboard", "--storyboard-path", dest="storyboard_opt", default=None)
    p_val.add_argument("--allowed-origin", action="append", default=None)
    p_val.add_argument("--storage-state", default=None)

    # preview
    p_prev = sub.add_parser("preview", parents=[common], help="Render a single scene preview")
    p_prev.add_argument("storyboard_pos", nargs="?")
    p_prev.add_argument("--storyboard", "--storyboard-path", dest="storyboard_opt", default=None)
    p_prev.add_argument("--scene-id", required=True)
    p_prev.add_argument("--out-dir", required=True)
    p_prev.add_argument("--voice-provider", default="auto")
    p_prev.add_argument("--avatar-provider", default="auto")
    p_prev.add_argument(
        "--renderer", default="auto", choices=["auto", "remotion", "ffmpeg"]
    )
    p_prev.add_argument("--allowed-origin", action="append", default=None)
    p_prev.add_argument("--storage-state", default=None)
    p_prev.add_argument("--auth-hook", default=None)
    p_prev.add_argument("--use-macos-say", action="store_true")
    p_prev.add_argument(
        "--keep-staging",
        action="store_true",
        help="Retain ephemeral .staging/<slug>/ artifacts after preview completes",
    )

    # render
    p_ren = sub.add_parser("render", parents=[common], help="Render a full tutorial walkthrough")
    p_ren.add_argument("storyboard_pos", nargs="?")
    p_ren.add_argument("--storyboard", "--storyboard-path", dest="storyboard_opt", default=None)
    p_ren.add_argument("--out-dir", required=True)
    p_ren.add_argument("--voice-provider", default="auto")
    p_ren.add_argument("--avatar-provider", default="auto")
    p_ren.add_argument(
        "--renderer", default="auto", choices=["auto", "remotion", "ffmpeg"]
    )
    p_ren.add_argument("--allowed-origin", action="append", default=None)
    p_ren.add_argument("--storage-state", default=None)
    p_ren.add_argument("--auth-hook", default=None)
    p_ren.add_argument("--use-macos-say", action="store_true")
    p_ren.add_argument(
        "--keep-staging",
        action="store_true",
        help="Retain ephemeral .staging/<slug>/ artifacts after render completes",
    )

    # publish
    p_pub = sub.add_parser(
        "publish", parents=[common], help="Verify outputs and publish tutorials-manifest.json"
    )
    p_pub.add_argument("out_dir_pos", nargs="?")
    p_pub.add_argument("--out-dir", dest="out_dir_opt", default=None)
    p_pub.add_argument("--manifest-path", default=None)

    return parser


def _run_command(args: argparse.Namespace) -> dict[str, Any]:
    workspace_root = _resolve_workspace_root(getattr(args, "workspace_root", None))
    packs_dir = resolve_packs_dir(getattr(args, "packs_dir", None))
    allowed_auth_hooks = _resolve_allowed_auth_hooks(getattr(args, "allow_auth_hook", None))

    if args.command == "inspect":
        url = _pick_first(args.url_pos, args.url_opt, field="url")
        storage_path: Path | None = None
        if args.storage_state:
            roots = [workspace_root] if workspace_root is not None else [Path.cwd().resolve()]
            storage_path = validate_storage_state(
                args.storage_state,
                roots,
                allowed_origins=args.allowed_origin,
            )
        inspect_kwargs: dict[str, Any] = {
            "allowed_origins": args.allowed_origin,
            "storage_state": storage_path,
            "auth_hook": args.auth_hook,
            "allowed_auth_hooks": allowed_auth_hooks,
            "max_elements": args.max_elements,
            "viewport_width": args.width,
            "viewport_height": args.height,
            "timeout_ms": args.timeout_ms,
            "workspace_root": workspace_root,
        }
        if "frame_output" in inspect.signature(inspect_ui_targets).parameters:
            inspect_kwargs["frame_output"] = False
        raw_res = inspect_ui_targets(url, **inspect_kwargs)
        return _frame_inspect_result(raw_res)

    if args.command == "pack":
        if args.pack_command == "import-avatar":
            src_raw = _pick_first(args.source_pos, args.source_opt, field="source_path")
            src_path = _confine_if_workspace(src_raw, workspace_root, must_exist=True)
            cfg = json.loads(args.provider_config) if args.provider_config else None
            pack = import_avatar_pack(
                src_path,
                avatar_id=args.avatar_id,
                name=args.name,
                consent_attested=args.consent_attested,
                subject_type=args.subject_type,
                source_note=args.source_note,
                provider=args.provider,
                provider_config=cfg,
                accent_color=args.accent_color,
                bubble_shape=args.bubble_shape,
                overwrite=args.overwrite,
                packs_dir=packs_dir,
            )
            emit_audit_event(
                "cli.pack_import_avatar",
                status="ok",
                pack_id=args.avatar_id,
                subject_type=args.subject_type,
                provider=args.provider,
                overwrite=args.overwrite,
            )
            return {
                "ok": True,
                "pack": frame_pack_payload(pack.model_dump()),
                "packs_dir": str(packs_dir),
            }

        if args.pack_command == "import-voice":
            src_raw = args.source_pos or args.source_opt
            src_path = (
                _confine_if_workspace(src_raw, workspace_root, must_exist=True)
                if src_raw
                else None
            )
            cfg = json.loads(args.provider_config) if args.provider_config else None
            pack = import_voice_pack(
                source_path=src_path,
                voice_id=args.voice_id,
                name=args.name,
                voice_name=args.voice_name,
                consent_attested=args.consent_attested,
                subject_type=args.subject_type,
                source_note=args.source_note,
                provider=args.provider,
                provider_config=cfg,
                style_prompt=args.style_prompt,
                sample_rate_hz=args.sample_rate_hz,
                overwrite=args.overwrite,
                packs_dir=packs_dir,
            )
            emit_audit_event(
                "cli.pack_import_voice",
                status="ok",
                pack_id=args.voice_id,
                subject_type=args.subject_type,
                provider=args.provider,
                overwrite=args.overwrite,
            )
            return {
                "ok": True,
                "pack": frame_pack_payload(pack.model_dump()),
                "packs_dir": str(packs_dir),
            }

        if args.pack_command == "list":
            listing = list_packs(args.kind, packs_dir=packs_dir)
            return {
                "ok": True,
                "packs_dir": str(packs_dir),
                "avatars": [frame_pack_payload(item) for item in listing.get("avatars", [])],
                "voices": [frame_pack_payload(item) for item in listing.get("voices", [])],
            }

        if args.pack_command == "delete":
            kind = _pick_first(args.kind_pos, args.kind_opt, field="kind")
            pack_id = _pick_first(args.id_pos, args.id_opt, field="pack_id")
            removed = delete_pack(kind, pack_id, packs_dir=packs_dir)  # type: ignore[arg-type]
            emit_audit_event(
                "cli.pack_delete",
                status="ok",
                kind=kind,
                pack_id=pack_id,
            )
            return {"ok": True, "deleted": str(removed), "kind": kind, "pack_id": pack_id}

    if args.command == "validate":
        sb_raw = _pick_first(args.storyboard_pos, args.storyboard_opt, field="storyboard_path")
        res = validate_storyboard_file(
            sb_raw,
            packs_dir=packs_dir,
            allowed_origins=args.allowed_origin,
            workspace_root=workspace_root,
            storage_state=args.storage_state,
        )
        return frame_storyboard_payload(res)

    if args.command == "preview":
        sb_raw = _pick_first(args.storyboard_pos, args.storyboard_opt, field="storyboard_path")
        res = preview_scene(
            sb_raw,
            args.scene_id,
            args.out_dir,
            voice_provider=args.voice_provider,
            avatar_provider=args.avatar_provider,
            renderer=args.renderer,
            packs_dir=packs_dir,
            allowed_origins=args.allowed_origin,
            storage_state=args.storage_state,
            auth_hook=args.auth_hook,
            allowed_auth_hooks=allowed_auth_hooks,
            workspace_root=workspace_root,
            use_macos_say=args.use_macos_say,
            keep_staging=args.keep_staging,
        )
        emit_audit_event(
            "cli.preview_scene",
            status="ok",
            scene_id=args.scene_id,
            voice_provider=args.voice_provider,
            avatar_provider=args.avatar_provider,
            renderer=args.renderer,
            keep_staging=args.keep_staging,
        )
        return frame_storyboard_payload(res)

    if args.command == "render":
        sb_raw = _pick_first(args.storyboard_pos, args.storyboard_opt, field="storyboard_path")
        res = render_tutorial(
            sb_raw,
            args.out_dir,
            voice_provider=args.voice_provider,
            avatar_provider=args.avatar_provider,
            renderer=args.renderer,
            packs_dir=packs_dir,
            allowed_origins=args.allowed_origin,
            storage_state=args.storage_state,
            auth_hook=args.auth_hook,
            allowed_auth_hooks=allowed_auth_hooks,
            workspace_root=workspace_root,
            use_macos_say=args.use_macos_say,
            keep_staging=args.keep_staging,
        )
        emit_audit_event(
            "cli.render_tutorial",
            status="ok",
            voice_provider=args.voice_provider,
            avatar_provider=args.avatar_provider,
            renderer=args.renderer,
            keep_staging=args.keep_staging,
        )
        return frame_storyboard_payload(res)

    if args.command == "publish":
        out_raw = _pick_first(args.out_dir_pos, args.out_dir_opt, field="out_dir")
        out_resolved = _confine_if_workspace(out_raw, workspace_root, must_exist=True)
        manifest_resolved = (
            _confine_if_workspace(args.manifest_path, workspace_root, must_exist=False)
            if args.manifest_path
            else None
        )
        manifest = publish_manifest(out_resolved, manifest_path=manifest_resolved)
        emit_audit_event("cli.publish_manifest", status="ok")
        return {"ok": True, "manifest": frame_manifest_payload(manifest.model_dump())}

    raise ValueError(f"Unsupported command: {args.command!r}")


def _audit_command_name(args: argparse.Namespace) -> str | None:
    if args.command == "pack":
        sub = getattr(args, "pack_command", None)
        if sub in {"import-avatar", "import-voice", "delete"}:
            return f"cli.pack_{sub.replace('-', '_')}"
        return None
    if args.command in {"preview", "render", "publish"}:
        mapping = {
            "preview": "cli.preview_scene",
            "render": "cli.render_tutorial",
            "publish": "cli.publish_manifest",
        }
        return mapping[args.command]
    return None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = _run_command(args)
    except Exception as exc:
        audit_name = _audit_command_name(args)
        if audit_name is not None:
            try:
                emit_audit_event(audit_name, status="error", error=exc)
            except Exception:
                pass
        print(
            json.dumps({"ok": False, "error": sanitize_exception_message(exc)}, indent=2),
            file=sys.stderr,
        )
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
