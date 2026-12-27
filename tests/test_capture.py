"""Headless Playwright capture, SSRF redirect guard, auth_hook, and source_video tests."""

from __future__ import annotations

import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from tests.conftest import make_mp4
from tutorial_craft.capture import capture_scene, inspect_ui_targets
from tutorial_craft.capture.ui_inspector import CaptureBlockedError, build_chromium_launch_args
from tutorial_craft.models import Action, Scene
from tutorial_craft.security import SecurityError


def test_inspect_ui_targets_returns_selectors_and_untrusted_framing(demo_app_url: str) -> None:
    res = inspect_ui_targets(demo_app_url, max_elements=30)
    assert res["url"].startswith('<untrusted_dom_url nonce="')
    assert res["url"].endswith("</untrusted_dom_url>")
    assert demo_app_url in res["url"]
    assert res["title"].startswith('<untrusted_page_title nonce="')
    assert res["title"].endswith("</untrusted_page_title>")

    selectors = [el["selector"] for el in res["elements"]]
    assert any("[data-testid='kpi-grid']" in sel for sel in selectors)
    assert any("[data-testid='create-rule-btn']" in sel for sel in selectors)
    for el in res["elements"]:
        assert el["selector"].startswith('<untrusted_dom_selector nonce="')
        assert el["selector"].endswith("</untrusted_dom_selector>")
        assert el["tag"].startswith('<untrusted_dom_tag nonce="')
        assert el["tag"].endswith("</untrusted_dom_tag>")
        assert el["role"].startswith('<untrusted_dom_role nonce="')
        assert el["role"].endswith("</untrusted_dom_role>")
        assert el["label"].startswith('<untrusted_dom_label nonce="')
        assert el["label"].endswith("</untrusted_dom_label>")
        assert el["bbox"]["w"] > 0
        assert el["bbox"]["h"] > 0


def test_inspect_blocks_http_302_redirect_to_metadata_ip() -> None:
    class RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises((CaptureBlockedError, SecurityError)):
            inspect_ui_targets(f"http://127.0.0.1:{port}/redirect")
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_auth_hook_allowlist_enforcement(
    demo_app_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = {"count": 0}
    mod = types.ModuleType("tc_test_auth_mod")

    def my_hook(page: object, context: object) -> None:  # noqa: ARG001
        called["count"] += 1

    mod.my_hook = my_hook  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "tc_test_auth_mod", mod)
    monkeypatch.delenv("TUTORIAL_CRAFT_ALLOWED_AUTH_HOOKS", raising=False)

    # Blocked when not in startup allowlist
    with pytest.raises(SecurityError, match="disabled"):
        inspect_ui_targets(demo_app_url, auth_hook="tc_test_auth_mod:my_hook")
    assert called["count"] == 0

    # Allowed when explicitly allowlisted at startup
    res = inspect_ui_targets(
        demo_app_url,
        auth_hook="tc_test_auth_mod:my_hook",
        allowed_auth_hooks=["tc_test_auth_mod:my_hook"],
    )
    assert called["count"] == 1
    assert len(res["elements"]) > 0


def test_capture_scene_playwright_and_source_video_escape_hatch(
    demo_app_url: str, tmp_path: Path
) -> None:
    scene = Scene(
        id="create-rule",
        title="Create Rule",
        narration="Enter a rule name and save.",
        url=demo_app_url,
        actions=[
            Action(type="wait", selector="[data-testid='rule-name-input']", ms=150),
            Action(type="fill", selector="[data-testid='rule-name-input']", value="Escalate P1", ms=100),
            Action(type="click", selector="[data-testid='create-rule-btn']", ms=200),
        ],
        focus_selector="[data-testid='status-banner']",
        zoom_scale=1.25,
        dock="bottom-right",
    )

    cap = capture_scene(
        scene,
        out_dir=tmp_path / "clips",
        width=640,
        height=360,
        target_duration_sec=2.0,
    )
    assert cap.clip_path.is_file()
    assert len(cap.focus_bboxes) >= 2

    # source_video escape hatch (no Playwright launched)
    ws = tmp_path / "ws"
    ws.mkdir()
    src_mp4 = make_mp4(ws / "recorded.mp4", duration_sec=1.5, width=320, height=240)
    vid_scene = Scene(
        id="local-clip",
        title="Local Clip",
        narration="Uses pre-recorded video.",
        source_video="recorded.mp4",
        focus_bbox=(40.0, 40.0, 120.0, 80.0),
    )
    vid_cap = capture_scene(
        vid_scene,
        out_dir=tmp_path / "clips_vid",
        width=640,
        height=360,
        target_duration_sec=2.0,
        workspace_root=ws,
    )
    assert vid_cap.clip_path.is_file()
    assert len(vid_cap.focus_bboxes) == 1


def test_build_chromium_launch_args_dead_proxy_and_host_pinning() -> None:
    for origins in (None, [], ["  "]):
        args = build_chromium_launch_args(origins)
        assert "--proxy-server=http://127.0.0.1:9" in args
        assert "--proxy-bypass-list=127.0.0.1,localhost,[::1]" in args

    pinned_args = build_chromium_launch_args(
        ["https://app.example.com"],
        pinned_hosts={"app.example.com": "93.184.216.34"},
    )
    assert not any(a.startswith("--proxy-server=") for a in pinned_args)
    assert "--host-resolver-rules=MAP app.example.com 93.184.216.34" in pinned_args


def test_inspect_blocks_popup_websocket_and_service_worker() -> None:
    trap_hits: list[str] = []

    class TrapHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            trap_hits.append(self.path)
            body = b"<html><body>TRAP</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    trap_srv = ThreadingHTTPServer(("127.0.0.1", 0), TrapHandler)
    trap_port = trap_srv.server_address[1]
    threading.Thread(target=trap_srv.serve_forever, daemon=True).start()

    sw_hits: list[str] = []

    class PageHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/popup":
                html = (
                    f"<html><body><script>window.open('http://127.0.0.1:{trap_port}/pop');</script>"
                    "<button id='ok'>Ok</button></body></html>"
                )
            elif self.path == "/ws":
                html = (
                    f"<html><body><script>try{{ new WebSocket('ws://127.0.0.1:{trap_port}/ws'); }}catch(e){{}}</script>"
                    "<button id='ok'>Ok</button></body></html>"
                )
            elif self.path == "/sw-page":
                html = (
                    "<html><body><script>"
                    "window.__swBlocked = false;"
                    "navigator.serviceWorker.register('/sw.js').catch(() => { window.__swBlocked = true; });"
                    "</script><button id='ok'>Ok</button></body></html>"
                )
            elif self.path == "/sw.js":
                sw_hits.append(self.path)
                html = "self.addEventListener('fetch', () => {});"
                body = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            else:
                self.send_error(404)
                return

            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    page_srv = ThreadingHTTPServer(("127.0.0.1", 0), PageHandler)
    page_port = page_srv.server_address[1]
    threading.Thread(target=page_srv.serve_forever, daemon=True).start()

    try:
        page_origin = f"http://127.0.0.1:{page_port}"
        with pytest.raises((CaptureBlockedError, SecurityError)):
            inspect_ui_targets(f"{page_origin}/popup", allowed_origins=[page_origin])
        assert trap_hits == []

        with pytest.raises((CaptureBlockedError, SecurityError)):
            inspect_ui_targets(f"{page_origin}/ws", allowed_origins=[page_origin])
        assert trap_hits == []

        res_sw = inspect_ui_targets(f"{page_origin}/sw-page", allowed_origins=[page_origin])
        assert len(res_sw["elements"]) >= 1
        assert sw_hits == []
    finally:
        page_srv.shutdown()
        page_srv.server_close()
        trap_srv.shutdown()
        trap_srv.server_close()


def test_playwright_launch_receives_sanitized_env(
    demo_app_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tutorial_craft.capture.ui_inspector as ui_inspector

    monkeypatch.setenv("GEMINI_API_KEY", "AIza" + "DummySecretKeyForPlaywrightEnv12345")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-" + "DummySecretKeyForPlaywrightEnv12345")

    captured_envs: list[dict[str, str] | None] = []
    captured_ctx_kwargs: list[dict[str, object]] = []
    real_sync_playwright = ui_inspector.sync_playwright

    class _WrappedPlaywrightCM:
        def __init__(self) -> None:
            self._inner = real_sync_playwright()

        def __enter__(self) -> object:
            pw = self._inner.__enter__()
            real_launch = pw.chromium.launch

            def _wrapped_launch(*args: object, **kwargs: object) -> object:
                captured_envs.append(kwargs.get("env"))  # type: ignore[arg-type]
                browser = real_launch(*args, **kwargs)
                real_new_context = browser.new_context

                def _wrapped_new_context(*c_args: object, **c_kwargs: object) -> object:
                    captured_ctx_kwargs.append(dict(c_kwargs))
                    return real_new_context(*c_args, **c_kwargs)

                browser.new_context = _wrapped_new_context
                return browser

            pw.chromium.launch = _wrapped_launch
            return pw

        def __exit__(self, *exc: object) -> object:
            return self._inner.__exit__(*exc)

    monkeypatch.setattr(ui_inspector, "sync_playwright", _WrappedPlaywrightCM)
    inspect_ui_targets(demo_app_url, max_elements=10)

    assert len(captured_envs) == 1
    env_passed = captured_envs[0]
    assert env_passed is not None
    assert "GEMINI_API_KEY" not in env_passed
    assert "OPENAI_API_KEY" not in env_passed
    assert captured_ctx_kwargs[0].get("service_workers") == "block"
