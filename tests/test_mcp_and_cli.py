"""Tests for all 9 MCP tool contracts, stdio JSON-RPC server, dual-root confinement, and CLI."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from tests.conftest import make_clean_png, make_mp4, make_pcm_wav
from tutorial_craft.cli import main as cli_main
from tutorial_craft.mcp_server import (
    MCPServerContext,
    dispatch_tool,
    handle_jsonrpc_message,
    list_tool_definitions,
)
from tutorial_craft.security import SecurityError

EXPECTED_TOOLS = {
    "inspect_ui_targets",
    "import_avatar_pack",
    "import_voice_pack",
    "list_packs",
    "delete_pack",
    "validate_storyboard",
    "preview_scene",
    "render_tutorial",
    "publish_manifest",
}


def test_mcp_tool_definitions_and_jsonrpc_contract(
    tmp_path: Path, workspace_root: Path, packs_dir: Path, demo_app_url: str
) -> None:
    tools = list_tool_definitions()
    assert {t.name for t in tools} == EXPECTED_TOOLS
    by_name = {t.name: t for t in tools}
    for tool in tools:
        assert isinstance(tool.inputSchema, dict) if hasattr(tool, "inputSchema") else isinstance(tool.input_schema, dict)
        schema = tool.model_dump(by_alias=True)["inputSchema"]
        assert schema.get("type") == "object"
        assert tool.annotations is not None
        ann_dump = tool.model_dump(by_alias=True)["annotations"]
        assert "readOnlyHint" in ann_dump
    for ro_name in ("list_packs", "validate_storyboard", "inspect_ui_targets"):
        ann = by_name[ro_name].annotations
        assert ann is not None
        assert ann.read_only_hint is True
        assert ann.destructive_hint is False
    for dest_name in ("delete_pack", "import_avatar_pack", "import_voice_pack"):
        ann = by_name[dest_name].annotations
        assert ann is not None
        assert ann.destructive_hint is True
        assert ann.read_only_hint is False

    ctx = MCPServerContext.from_args(workspace_root=workspace_root, packs_dir=packs_dir)

    # initialize & tools/list
    init_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, ctx)
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "tutorial-craft"

    list_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, ctx)
    assert list_resp is not None
    assert {t["name"] for t in list_resp["result"]["tools"]} == EXPECTED_TOOLS

    # Prepare workspace assets
    src_png = make_clean_png(workspace_root / "assets" / "maya.png")
    src_wav = make_pcm_wav(workspace_root / "assets" / "ref.wav", duration_sec=6.0)
    clip_mp4 = make_mp4(workspace_root / "clips" / "clip.mp4", duration_sec=1.5)
    assert clip_mp4.is_file()

    # 1. inspect_ui_targets
    r1 = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "inspect_ui_targets", "arguments": {"url": demo_app_url}},
        },
        ctx,
    )
    assert r1 is not None and r1["result"]["isError"] is False
    assert r1["result"]["structuredContent"]["title"].startswith("<untrusted_")

    # 2. import_avatar_pack
    r2 = dispatch_tool(
        "import_avatar_pack",
        {
            "source_path": "assets/maya.png",
            "avatar_id": "avatar-mcp",
            "name": "Maya MCP",
            "consent_attested": True,
            "subject_type": "synthetic",
            "source_note": "Synthetic portrait for MCP test",
        },
        ctx,
    )
    assert r2["ok"] is True
    assert r2["pack"]["name"].startswith("<untrusted_pack_name ")
    assert r2["pack"]["consent"]["source_note"].startswith("<untrusted_source_note ")

    # 3. import_voice_pack
    r3 = dispatch_tool(
        "import_voice_pack",
        {
            "source_path": "assets/ref.wav",
            "voice_id": "voice-mcp",
            "name": "Warm MCP",
            "voice_name": "Aoede",
            "style_prompt": "Warm guide",
            "consent_attested": True,
            "subject_type": "synthetic",
            "source_note": "Synthetic 6s voice clip",
            "provider": "mock",
            "provider_config": {"tone": "friendly"},
        },
        ctx,
    )
    assert r3["ok"] is True
    assert r3["pack"]["name"].startswith("<untrusted_pack_name ")
    assert r3["pack"]["voice_name"].startswith("<untrusted_voice_name ")
    assert r3["pack"]["style_prompt"].startswith("<untrusted_style_prompt ")
    assert r3["pack"]["provider_config"]["tone"].startswith("<untrusted_provider_config ")

    # 4. list_packs
    r4 = dispatch_tool("list_packs", {"kind": "all"}, ctx)
    assert len(r4["avatars"]) == 1
    assert len(r4["voices"]) == 1
    assert r4["avatars"][0]["name"].startswith("<untrusted_pack_name ")
    assert r4["avatars"][0]["consent"]["source_note"].startswith("<untrusted_source_note ")
    assert r4["voices"][0]["voice_name"].startswith("<untrusted_voice_name ")

    # Write storyboard under workspace_root using source_video for fast deterministic MCP preview/render
    sb_path = workspace_root / "sb.yaml"
    sb_path.write_text(
        "\n".join(
            [
                'title: "MCP Walkthrough"',
                'slug: "mcp-walkthrough"',
                "presenter:",
                '  avatar_id: "avatar-mcp"',
                '  voice_id: "voice-mcp"',
                "intro:",
                "  enabled: false",
                "outro:",
                "  enabled: false",
                "scenes:",
                '  - id: "scene-one"',
                '    title: "Scene One"',
                '    narration: "Quick MCP verification clip."',
                '    source_video: "clips/clip.mp4"',
                '    dock: "bottom-right"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 5. validate_storyboard
    r5 = dispatch_tool("validate_storyboard", {"storyboard_path": "sb.yaml"}, ctx)
    assert r5["valid"] is True
    assert r5["slug"] == "mcp-walkthrough"
    assert r5["title"].startswith("<untrusted_storyboard_title ")
    assert r5["scenes"][0]["title"].startswith("<untrusted_scene_title ")

    # 6. preview_scene (ffmpeg for fast tool-contract check)
    r6 = dispatch_tool(
        "preview_scene",
        {
            "storyboard_path": "sb.yaml",
            "scene_id": "scene-one",
            "out_dir": "out_preview",
            "voice_provider": "mock",
            "avatar_provider": "bubble",
            "renderer": "ffmpeg",
        },
        ctx,
    )
    assert Path(r6["mp4_path"]).is_file()

    # 7. render_tutorial
    r7 = dispatch_tool(
        "render_tutorial",
        {
            "storyboard_path": "sb.yaml",
            "out_dir": "out_render",
            "voice_provider": "mock",
            "avatar_provider": "bubble",
            "renderer": "ffmpeg",
        },
        ctx,
    )
    assert Path(r7["mp4_path"]).is_file()
    assert r7["slug"] == "mcp-walkthrough"
    assert r7["title"].startswith("<untrusted_storyboard_title ")
    assert r7["chapters"][0]["title"].startswith("<untrusted_chapter_title ")

    # 8. publish_manifest
    r8 = dispatch_tool("publish_manifest", {"out_dir": "out_render"}, ctx)
    assert r8["ok"] is True
    assert r8["manifest"]["tutorials"][0]["slug"] == "mcp-walkthrough"
    assert r8["manifest"]["tutorials"][0]["title"].startswith("<untrusted_tutorial_title ")
    assert r8["manifest"]["tutorials"][0]["chapters"][0]["title"].startswith("<untrusted_chapter_title ")

    # 9. delete_pack
    r9 = dispatch_tool("delete_pack", {"kind": "avatar", "pack_id": "avatar-mcp"}, ctx)
    assert r9["ok"] is True
    assert len(dispatch_tool("list_packs", {"kind": "avatar"}, ctx)["avatars"]) == 0


def test_mcp_dual_root_confinement_blocks_escapes(
    tmp_path: Path, workspace_root: Path, packs_dir: Path
) -> None:
    outside = tmp_path / "outside.png"
    make_clean_png(outside)
    other_packs = tmp_path / "other_packs"
    other_packs.mkdir()

    ctx = MCPServerContext.from_args(workspace_root=workspace_root, packs_dir=packs_dir)

    with pytest.raises(SecurityError):
        dispatch_tool(
            "import_avatar_pack",
            {
                "source_path": str(outside),
                "avatar_id": "avatar-esc",
                "name": "Escape",
                "consent_attested": True,
                "subject_type": "synthetic",
                "source_note": "Escape test",
            },
            ctx,
        )

    with pytest.raises(SecurityError):
        dispatch_tool(
            "list_packs",
            {"kind": "all", "packs_dir": str(other_packs)},
            ctx,
        )


def test_mcp_stdio_subprocess_smoke(workspace_root: Path, packs_dir: Path) -> None:
    # Check --help works cleanly without reading stdin
    mcp_bin = Path(sys.executable).parent / "tutorial-craft-mcp"
    help_proc = subprocess.run(
        [str(mcp_bin), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "tutorial-craft-mcp" in help_proc.stdout

    # Real stdio MCP handshake (newline-delimited JSON-RPC per mcp>=1.0 stdio_server)
    init_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        }
    )
    notif_msg = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
    list_msg = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

    proc = subprocess.Popen(
        [
            str(mcp_bin),
            "--workspace-root",
            str(workspace_root),
            "--packs-dir",
            str(packs_dir),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(init_msg + "\n")
        proc.stdin.flush()
        line1 = proc.stdout.readline()
        assert line1.strip(), f"No initialize response; stderr={proc.stderr.read() if proc.stderr else ''}"

        proc.stdin.write(notif_msg + "\n")
        proc.stdin.write(list_msg + "\n")
        proc.stdin.flush()
        line2 = proc.stdout.readline()
        assert line2.strip(), f"No tools/list response; stderr={proc.stderr.read() if proc.stderr else ''}"
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=15)

    stderr_text = proc.stderr.read() if proc.stderr else ""
    assert proc.returncode == 0, f"stderr: {stderr_text}"
    responses = [json.loads(line1), json.loads(line2)]
    assert responses[0]["id"] == 1
    assert responses[1]["id"] == 2
    assert {t["name"] for t in responses[1]["result"]["tools"]} == EXPECTED_TOOLS


def test_cli_help_and_subcommands(
    tmp_path: Path, workspace_root: Path, packs_dir: Path
) -> None:
    cli_bin = Path(sys.executable).parent / "tutorial-craft"
    help_proc = subprocess.run(
        [str(cli_bin), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "tutorial-craft" in help_proc.stdout

    png = make_clean_png(workspace_root / "portrait.png")
    clip = make_mp4(workspace_root / "clip.mp4", duration_sec=1.5)
    assert clip.is_file()

    def run_cli(*args: str) -> dict:
        proc = subprocess.run(
            [
                str(cli_bin),
                "--workspace-root",
                str(workspace_root),
                "--packs-dir",
                str(packs_dir),
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"CLI failed ({args}):\n{proc.stdout}\n{proc.stderr}"
        return json.loads(proc.stdout)

    imp_av = run_cli(
        "pack",
        "import-avatar",
        "portrait.png",
        "--avatar-id",
        "avatar-cli",
        "--name",
        "CLI Avatar",
        "--consent-attested",
        "true",
        "--subject-type",
        "synthetic",
        "--source-note",
        "CLI synthetic portrait",
    )
    assert imp_av["ok"] is True

    imp_vo = run_cli(
        "pack",
        "import-voice",
        "--voice-id",
        "voice-cli",
        "--name",
        "CLI Voice",
        "--voice-name",
        "Aoede",
        "--consent-attested",
        "true",
        "--subject-type",
        "synthetic",
        "--source-note",
        "CLI preset voice",
    )
    assert imp_vo["ok"] is True

    listed = run_cli("pack", "list")
    assert len(listed["avatars"]) == 1
    assert len(listed["voices"]) == 1
    assert listed["avatars"][0]["name"].startswith("<untrusted_pack_name ")
    assert listed["voices"][0]["voice_name"].startswith("<untrusted_voice_name ")
    assert listed["voices"][0]["consent"]["source_note"].startswith("<untrusted_source_note ")

    sb = workspace_root / "cli_sb.yaml"
    sb.write_text(
        "\n".join(
            [
                'title: "CLI Demo"',
                'slug: "cli-demo"',
                "presenter:",
                '  avatar_id: "avatar-cli"',
                '  voice_id: "voice-cli"',
                "intro:",
                "  enabled: false",
                "outro:",
                "  enabled: false",
                "scenes:",
                '  - id: "s1"',
                '    title: "S1"',
                '    narration: "CLI render verification."',
                '    source_video: "clip.mp4"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    val = run_cli("validate", "cli_sb.yaml")
    assert val["valid"] is True
    assert val["slug"] == "cli-demo"
    assert val["title"].startswith("<untrusted_storyboard_title ")

    prev = run_cli(
        "preview",
        "cli_sb.yaml",
        "--scene-id",
        "s1",
        "--out-dir",
        "out_prev",
        "--voice-provider",
        "mock",
        "--avatar-provider",
        "bubble",
        "--renderer",
        "ffmpeg",
    )
    assert prev["scene_id"] == "s1"
    assert Path(prev["mp4_path"]).is_file()
    assert Path(prev["poster_path"]).is_file()

    ren = run_cli(
        "render",
        "cli_sb.yaml",
        "--out-dir",
        "out",
        "--voice-provider",
        "mock",
        "--avatar-provider",
        "bubble",
        "--renderer",
        "ffmpeg",
    )
    assert Path(ren["mp4_path"]).is_file()
    assert ren["slug"] == "cli-demo"
    assert ren["title"].startswith("<untrusted_storyboard_title ")

    pub = run_cli("publish", "out")
    assert pub["ok"] is True
    assert pub["manifest"]["tutorials"][0]["slug"] == "cli-demo"
    assert pub["manifest"]["tutorials"][0]["title"].startswith("<untrusted_tutorial_title ")

    deleted = run_cli("pack", "delete", "avatar", "avatar-cli")
    assert deleted["ok"] is True


def test_inspect_with_storage_state_when_cwd_differs_from_workspace_root(
    tmp_path: Path,
    workspace_root: Path,
    packs_dir: Path,
    demo_app_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from urllib.parse import urlsplit

    parsed = urlsplit(demo_app_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    storage_file = workspace_root / "storage.json"
    storage_file.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "session",
                        "value": "demo",
                        "domain": "127.0.0.1",
                        "path": "/",
                    }
                ],
                "origins": [{"origin": origin, "localStorage": []}],
            }
        ),
        encoding="utf-8",
    )

    other_cwd = tmp_path / "different_cwd"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    ctx = MCPServerContext.from_args(workspace_root=workspace_root, packs_dir=packs_dir)
    mcp_res = dispatch_tool(
        "inspect_ui_targets",
        {"url": demo_app_url, "storage_state": "storage.json"},
        ctx,
    )
    assert mcp_res["title"].startswith("<untrusted_")
    assert len(mcp_res["elements"]) > 0

    cli_bin = Path(sys.executable).parent / "tutorial-craft"
    proc = subprocess.run(
        [
            str(cli_bin),
            "--workspace-root",
            str(workspace_root),
            "--packs-dir",
            str(packs_dir),
            "inspect",
            demo_app_url,
            "--storage-state",
            "storage.json",
        ],
        cwd=str(other_cwd),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"CLI inspect failed:\n{proc.stdout}\n{proc.stderr}"
    cli_res = json.loads(proc.stdout)
    assert cli_res["url"].startswith('<untrusted_dom_url nonce="')
    assert demo_app_url in cli_res["url"]
    assert len(cli_res["elements"]) > 0


def test_mcp_stdio_subprocess_inspect_ui_targets_live(
    workspace_root: Path, packs_dir: Path, demo_app_url: str
) -> None:
    """Live stdio MCP subprocess tools/call for inspect_ui_targets runs without asyncio/Playwright conflict."""
    mcp_bin = Path(sys.executable).parent / "tutorial-craft-mcp"
    init_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest-live", "version": "1.0"},
            },
        }
    )
    notif_msg = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
    call_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "inspect_ui_targets",
                "arguments": {"url": demo_app_url, "max_elements": 10},
            },
        }
    )

    proc = subprocess.Popen(
        [
            str(mcp_bin),
            "--workspace-root",
            str(workspace_root),
            "--packs-dir",
            str(packs_dir),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(init_msg + "\n")
        proc.stdin.flush()
        line1 = proc.stdout.readline()
        assert line1.strip()

        proc.stdin.write(notif_msg + "\n")
        proc.stdin.write(call_msg + "\n")
        proc.stdin.flush()
        line2 = proc.stdout.readline()
        assert line2.strip(), f"No tools/call response; stderr={proc.stderr.read() if proc.stderr else ''}"
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=30)

    stderr_text = proc.stderr.read() if proc.stderr else ""
    assert proc.returncode == 0, f"stderr: {stderr_text}"
    call_resp = json.loads(line2)
    assert call_resp["id"] == 2
    res = call_resp["result"]
    assert res["isError"] is False
    sc = res["structuredContent"]
    assert sc["url"].startswith('<untrusted_dom_url nonce="')
    assert demo_app_url in sc["url"]
    assert sc["title"].startswith('<untrusted_page_title nonce="')
    assert len(sc["elements"]) > 0
    elem = sc["elements"][0]
    assert elem["selector"].startswith('<untrusted_dom_selector nonce="')
    assert elem["tag"].startswith('<untrusted_dom_tag nonce="')
    assert elem["role"].startswith('<untrusted_dom_role nonce="')
    assert elem["label"].startswith('<untrusted_dom_label nonce="')


def test_mcp_stdio_subprocess_inspect_astral_tag_block_surrogate_regression(
    workspace_root: Path, packs_dir: Path
) -> None:
    """Astral Tag-block chars crossing UTF-16 slice boundary 160 must not leave unpaired surrogates."""
    tag_block = "".join(chr(c) for c in range(0xE0001, 0xE0080))
    astral_label = f"Click{tag_block}!"
    html_doc = (
        "<html><head><title>Astral Test</title></head>"
        f'<body><button id="b1" aria-label="{astral_label}">Go</button></body></html>'
    ).encode("utf-8")

    class AstralHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_doc)))
            self.end_headers()
            self.wfile.write(html_doc)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), AstralHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    mcp_bin = Path(sys.executable).parent / "tutorial-craft-mcp"
    init_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest-astral", "version": "1.0"},
            },
        }
    )
    notif_msg = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
    call_msg = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "inspect_ui_targets",
                "arguments": {"url": f"http://127.0.0.1:{port}/", "max_elements": 10},
            },
        }
    )

    try:
        proc = subprocess.Popen(
            [
                str(mcp_bin),
                "--workspace-root",
                str(workspace_root),
                "--packs-dir",
                str(packs_dir),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            proc.stdin.write((init_msg + "\n").encode("utf-8"))
            proc.stdin.flush()
            line1_bytes = proc.stdout.readline()
            assert line1_bytes.strip()

            proc.stdin.write((notif_msg + "\n" + call_msg + "\n").encode("utf-8"))
            proc.stdin.flush()
            line2_bytes = proc.stdout.readline()
            assert line2_bytes.strip(), f"No tools/call response; stderr={proc.stderr.read().decode('utf-8', 'replace') if proc.stderr else ''}"
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=30)

        stderr_text = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
        assert proc.returncode == 0, f"stderr: {stderr_text}"
        line2 = line2_bytes.decode("utf-8", errors="strict")
        call_resp = json.loads(line2)
        res = call_resp["result"]
        assert res["isError"] is False
        sc = res["structuredContent"]
        assert len(sc["elements"]) == 1
        label = sc["elements"][0]["label"]
        assert label.startswith('<untrusted_dom_label nonce="')
        assert "Click" in label
        assert all(unicodedata.category(ch) != "Cs" for ch in label)
        assert all(not (0xE0000 <= ord(ch) <= 0xE007F) for ch in label)
    finally:
        srv.shutdown()
        srv.server_close()


def test_mcp_startup_allowed_origins_and_forbids_per_call_widening(
    workspace_root: Path, packs_dir: Path
) -> None:
    ctx = MCPServerContext.from_args(
        workspace_root=workspace_root,
        packs_dir=packs_dir,
        allowed_origins=["https://app.example.com"],
    )
    assert ctx.allowed_origins == ("https://app.example.com",)

    # Per-call allowed_origins must be rejected by schema (extra="forbid") on all 4 tools
    for tool_name, args in (
        ("inspect_ui_targets", {"url": "http://127.0.0.1:4173/", "allowed_origins": ["https://evil.example"]}),
        ("validate_storyboard", {"storyboard_path": "sb.yaml", "allowed_origins": ["https://evil.example"]}),
        ("preview_scene", {"storyboard_path": "sb.yaml", "scene_id": "s1", "out_dir": "out", "allowed_origins": ["https://evil.example"]}),
        ("render_tutorial", {"storyboard_path": "sb.yaml", "out_dir": "out", "allowed_origins": ["https://evil.example"]}),
    ):
        with pytest.raises(ValueError, match="Invalid arguments"):
            dispatch_tool(tool_name, args, ctx)

    # Disallowed non-loopback origin blocked by startup policy
    with pytest.raises(SecurityError):
        dispatch_tool("inspect_ui_targets", {"url": "https://other.example.com/"}, ctx)


def test_mcp_delete_pack_blocks_workspace_subdir_and_context_rejects_root_home(
    workspace_root: Path, packs_dir: Path
) -> None:
    ws_sub_packs = workspace_root / "rogue_packs"
    (ws_sub_packs / "avatars" / "avatar-rogue").mkdir(parents=True)
    ctx = MCPServerContext.from_args(workspace_root=workspace_root, packs_dir=packs_dir)

    with pytest.raises(SecurityError, match="packs_dir"):
        dispatch_tool(
            "delete_pack",
            {"kind": "avatar", "pack_id": "avatar-rogue", "packs_dir": str(ws_sub_packs)},
            ctx,
        )

    for bad_root in (Path("/"), Path.home()):
        with pytest.raises(SecurityError):
            MCPServerContext.from_args(workspace_root=bad_root, packs_dir=packs_dir)


def test_mcp_and_cli_error_sanitization_and_audit_log(
    tmp_path: Path,
    workspace_root: Path,
    packs_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    audit_path = tmp_path / "mcp_cli_audit.jsonl"
    monkeypatch.setenv("TUTORIAL_CRAFT_AUDIT_LOG", str(audit_path))

    ctx = MCPServerContext.from_args(workspace_root=workspace_root, packs_dir=packs_dir)
    secret = "sk-" + "LeakyTestSecretValue1234567"
    evil_url = f"https://evil.example.com/path?token={secret}"
    resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "inspect_ui_targets", "arguments": {"url": evil_url}},
        },
        ctx,
    )
    assert resp is not None and resp["result"]["isError"] is True
    err_msg = resp["result"]["structuredContent"]["error"]
    assert secret not in err_msg
    assert "evil.example.com" not in err_msg

    # CLI error path also sanitizes secrets/URLs/paths and writes audit record
    rc = cli_main(
        [
            "--workspace-root",
            str(workspace_root),
            "--packs-dir",
            str(packs_dir),
            "render",
            f"missing_{secret}.yaml",
            "--out-dir",
            "out",
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()
    err_json = json.loads(captured.err)
    assert err_json["ok"] is False
    assert secret not in err_json["error"]

    assert audit_path.is_file()
    assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 2
    for line in lines:
        assert secret not in line
        rec = json.loads(line)
        assert "event" in rec and "ts" in rec
