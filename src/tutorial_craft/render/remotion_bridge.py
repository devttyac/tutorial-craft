"""Remotion Studio bridge (with localhost-only ephemeral asset server) and CPU FFmpeg fallback."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import mimetypes
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from PIL import Image, ImageDraw, ImageFont

from tutorial_craft.models import DockPosition, FocusBBox, Timeline, TimelineScene
from tutorial_craft.security import (
    SecurityError,
    assert_no_user_symlinks_in_ancestors,
    build_sanitized_subprocess_env,
    enforce_owner_only_permissions,
    probe_media,
    safe_resolve_under,
)

COMPOSITOR_BINS = ("remotion", "ffmpeg", "ffprobe")
REMOTION_TIMEOUT_SEC = 300
FFMPEG_TIMEOUT_SEC = 300

_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")

_MIME_OVERRIDES = {
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".wav": "audio/wav",
    ".mp3": "audio/mpeg",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".json": "application/json",
    ".vtt": "text/vtt",
}


class RenderError(RuntimeError):
    """Raised when Remotion or FFmpeg rendering fails."""


def get_remotion_dir(remotion_dir: Path | str | None = None) -> Path:
    """Return the Remotion workspace directory after verifying ancestor symlinks."""
    if remotion_dir is not None:
        candidate = Path(remotion_dir).expanduser()
    else:
        env_dir = os.environ.get("TUTORIAL_CRAFT_REMOTION_DIR", "").strip()
        if env_dir:
            candidate = Path(env_dir).expanduser()
        else:
            repo_candidate = Path(__file__).resolve().parents[3] / "remotion"
            if repo_candidate.is_dir():
                candidate = repo_candidate
            else:
                candidate = Path.cwd() / "remotion"
    assert_no_user_symlinks_in_ancestors(candidate)
    if os.path.lexists(candidate) and os.path.islink(candidate):
        raise SecurityError(f"Remotion directory must not be a symlink: {candidate}")
    return candidate


def _browser_allowed_roots() -> tuple[Path, ...]:
    candidates = [
        Path.home() / "Library/Caches/ms-playwright",
        Path.home() / ".cache/ms-playwright",
        Path("/Applications"),
        Path("/opt/homebrew"),
        Path("/usr"),
        Path("/usr/local"),
    ]
    pw_browsers = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if pw_browsers:
        candidates.append(Path(pw_browsers).expanduser())
    roots: list[Path] = []
    for root in candidates:
        if root.exists() and not os.path.islink(root):
            try:
                assert_no_user_symlinks_in_ancestors(root)
            except SecurityError:
                continue
            roots.append(root.resolve())
    return tuple(roots)


def _validate_browser_path(candidate: Path, allowed_roots: tuple[Path, ...]) -> Path | None:
    if os.path.islink(candidate):
        return None
    for root in allowed_roots:
        try:
            resolved = safe_resolve_under(root, candidate, must_exist=True)
            if resolved.is_file():
                return resolved
        except SecurityError:
            continue
    return None


def _discover_browser_executable() -> Path | None:
    allowed_roots = _browser_allowed_roots()
    env_bin = os.environ.get("TUTORIAL_CRAFT_REMOTION_BROWSER", "").strip()
    if env_bin:
        return _validate_browser_path(Path(env_bin), allowed_roots)

    if importlib.util.find_spec("playwright") is not None:
        try:
            res = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "from playwright.sync_api import sync_playwright; "
                        "p = sync_playwright().start(); "
                        "print(p.chromium.executable_path); "
                        "p.stop()"
                    ),
                ],
                shell=False,
                stdin=subprocess.DEVNULL,
                env=build_sanitized_subprocess_env(),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                cand = Path(res.stdout.strip().splitlines()[0])
                found = _validate_browser_path(cand, allowed_roots)
                if found is not None:
                    return found
        except (OSError, subprocess.TimeoutExpired):
            pass

    cache_globs = [
        (
            Path.home() / "Library/Caches/ms-playwright",
            "chromium-*/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        ),
        (
            Path.home() / "Library/Caches/ms-playwright",
            "chromium-*/chrome-mac/Chromium.app/Contents/MacOS/Chromium",
        ),
        (
            Path.home() / ".cache/ms-playwright",
            "chromium-*/chrome-linux/chrome",
        ),
    ]
    for base, pattern in cache_globs:
        if base.is_dir():
            for match in reversed(sorted(base.glob(pattern))):
                found = _validate_browser_path(match, allowed_roots)
                if found is not None:
                    return found
    return None


def _ensure_compositor_exec_bits(remotion_dir: Path) -> list[str]:
    fixed: list[str] = []
    try:
        remotion_nm = safe_resolve_under(
            remotion_dir, "node_modules/@remotion", must_exist=True
        )
    except SecurityError:
        return fixed

    for comp_dir in sorted(remotion_nm.glob("compositor-*")):
        if os.path.islink(comp_dir) or not comp_dir.is_dir():
            continue
        for name in COMPOSITOR_BINS:
            try:
                target = safe_resolve_under(comp_dir, name, must_exist=True)
            except SecurityError:
                continue
            if target.is_file():
                mode = target.stat().st_mode
                if not (mode & stat.S_IXUSR):
                    target.chmod(mode | stat.S_IXUSR)
                    fixed.append(str(target))
    return fixed


def _is_remotion_available(remotion_dir: Path) -> bool:
    if os.path.islink(remotion_dir) or not remotion_dir.is_dir():
        return False
    lockfile = remotion_dir / "package-lock.json"
    remotion_pkg = remotion_dir / "node_modules" / "@remotion"
    if not lockfile.is_file() or os.path.islink(lockfile):
        return False
    if not remotion_pkg.is_dir() or os.path.islink(remotion_pkg):
        return False
    if shutil.which("npm") is None:
        return False
    return _discover_browser_executable() is not None


class _StagingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], staging_dir: Path, token: str) -> None:
        self.staging_dir = staging_dir.resolve()
        self.token = token
        super().__init__(server_address, _StagingRequestHandler)


class _StagingRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def _validate_host_header(self) -> bool:
        server: _StagingHTTPServer = self.server  # type: ignore[assignment]
        port = int(server.server_address[1])
        raw_host = self.headers.get("Host")
        if not raw_host:
            return False
        host = raw_host.strip().lower()
        return host in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _resolve_target(self) -> Path | None:
        if not self._validate_host_header():
            self.send_error(HTTPStatus.FORBIDDEN, "Forbidden host")
            return None

        server: _StagingHTTPServer = self.server  # type: ignore[assignment]
        raw_path = unquote(urlsplit(self.path).path)
        expected_prefix = f"/{server.token}/"
        if not raw_path.startswith(expected_prefix):
            self.send_error(HTTPStatus.FORBIDDEN, "Forbidden")
            return None

        rel_str = raw_path[len(expected_prefix) :]
        if not rel_str or "\\" in rel_str or "\x00" in rel_str:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid asset path")
            return None

        try:
            target = safe_resolve_under(server.staging_dir, rel_str, must_exist=True)
        except SecurityError:
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return None

        if not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Not a regular file")
            return None
        return target

    def _send_file(self, *, send_body: bool) -> None:
        target = self._resolve_target()
        if target is None:
            return

        file_size = target.stat().st_size
        ext = target.suffix.lower()
        content_type = _MIME_OVERRIDES.get(
            ext, mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        )

        range_header = self.headers.get("Range")
        if range_header:
            match = _RANGE_RE.fullmatch(range_header.strip())
            if not match:
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self.send_header("Content-Range", f"bytes */{file_size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            start_str, end_str = match.groups()
            if not start_str and not end_str:
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self.send_header("Content-Range", f"bytes */{file_size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if start_str:
                start = int(start_str)
                end = int(end_str) if end_str else max(0, file_size - 1)
            else:
                suffix_len = int(end_str)
                start = max(0, file_size - suffix_len)
                end = max(0, file_size - 1)

            if file_size == 0 or start >= file_size or end < start:
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self.send_header("Content-Range", f"bytes */{file_size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            end = min(end, file_size - 1)
            chunk_len = end - start + 1

            self.send_response(HTTPStatus.PARTIAL_CONTENT)
            self.send_header("Content-Type", content_type)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
            self.send_header("Content-Length", str(chunk_len))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if send_body:
                self._stream_range(target, start, chunk_len)
            return

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(file_size))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if send_body:
            self._stream_range(target, 0, file_size)

    def _stream_range(self, target: Path, start: int, length: int) -> None:
        remaining = length
        with open(target, "rb") as fh:
            fh.seek(start)
            while remaining > 0:
                chunk = fh.read(min(65536, remaining))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except BrokenPipeError:
                    break
                remaining -= len(chunk)

    def do_GET(self) -> None:  # noqa: N802
        self._send_file(send_body=True)

    def do_HEAD(self) -> None:  # noqa: N802
        self._send_file(send_body=False)


def _resolve_timeline_asset(raw_path: str, staging_dir: Path) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise RenderError(f"Invalid timeline asset path: {raw_path!r}")
    cand = Path(raw_path)
    if cand.is_absolute():
        raise RenderError(f"Absolute timeline asset path refused: {raw_path!r}")
    try:
        resolved = safe_resolve_under(staging_dir, cand, must_exist=True)
    except SecurityError as exc:
        raise RenderError(f"Invalid timeline asset path {raw_path!r}: {exc}") from exc
    if not resolved.is_file():
        raise RenderError(f"Timeline asset must be a regular file: {raw_path!r}")
    return resolved


def _stage_asset_for_http(raw_path: str, staging_dir: Path, cache_dir: Path) -> str:
    resolved = _resolve_timeline_asset(raw_path, staging_dir)
    staging_resolved = staging_dir.resolve()
    if resolved.is_relative_to(staging_resolved):
        return resolved.relative_to(staging_resolved).as_posix()

    cache_dir.mkdir(parents=True, exist_ok=True)
    enforce_owner_only_permissions(cache_dir, is_dir=True)
    digest = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:16]
    staged_name = f"{digest}_{resolved.name}"
    dest = safe_resolve_under(cache_dir, staged_name, must_exist=False)
    if not dest.exists():
        shutil.copyfile(resolved, dest)
    enforce_owner_only_permissions(dest, is_dir=False)
    return dest.resolve().relative_to(staging_resolved).as_posix()


def _allocate_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    if port < 1 or port > 65535:
        raise RenderError(f"Invalid allocated ephemeral port: {port}")
    return port


def _remotion_concurrency() -> int:
    raw = os.environ.get("TUTORIAL_CRAFT_REMOTION_CONCURRENCY", "").strip()
    if not raw:
        return 2
    try:
        val = int(raw)
    except ValueError:
        return 2
    return max(1, min(4, val))


def _is_transient_remotion_error(output: str) -> bool:
    lowered = output.lower()
    return ("got no response" in lowered) or ("getpool" in lowered)


def render_with_remotion(
    timeline: Timeline,
    out_mp4: Path,
    staging_dir: Path,
    remotion_dir: Path | None = None,
) -> Path:
    """Render a Timeline via Remotion Studio with an ephemeral localhost-only asset server."""
    rdir = get_remotion_dir(remotion_dir)
    if os.path.islink(rdir) or not rdir.is_dir():
        raise RenderError(f"Remotion directory not found: {rdir}")
    lockfile = rdir / "package-lock.json"
    if not lockfile.is_file() or os.path.islink(lockfile):
        raise RenderError(f"Remotion package-lock.json missing in {rdir}")
    remotion_nm = rdir / "node_modules" / "@remotion"
    if not remotion_nm.is_dir() or os.path.islink(remotion_nm):
        raise RenderError(f"Remotion node_modules/@remotion missing in {rdir}")

    browser = _discover_browser_executable()
    if browser is None:
        raise RenderError("Chrome for Testing / Playwright Chromium executable not found")

    if os.path.islink(staging_dir):
        raise RenderError(f"Staging directory must not be a symlink: {staging_dir}")
    staging_dir.mkdir(parents=True, exist_ok=True)
    enforce_owner_only_permissions(staging_dir, is_dir=True)

    out_resolved = out_mp4.resolve()
    if os.path.islink(out_mp4):
        raise RenderError(f"Output MP4 path must not be a symlink: {out_mp4}")
    out_resolved.parent.mkdir(parents=True, exist_ok=True)

    _ensure_compositor_exec_bits(rdir)

    token = secrets.token_urlsafe(24)
    http_cache_dir = staging_dir / "_http_assets"
    httpd = _StagingHTTPServer(("127.0.0.1", 0), staging_dir, token)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, name="tc-remotion-http", daemon=True)
    thread.start()

    props_path = staging_dir / f"{timeline.slug}.remotion-props.json"
    try:
        base_url = f"http://127.0.0.1:{port}/{token}"
        payload = timeline.model_dump()
        for scene in payload["scenes"]:
            clip_rel = _stage_asset_for_http(scene["clip_path"], staging_dir, http_cache_dir)
            audio_rel = _stage_asset_for_http(scene["audio_path"], staging_dir, http_cache_dir)
            scene["clip_path"] = f"{base_url}/{clip_rel}"
            scene["audio_path"] = f"{base_url}/{audio_rel}"
            pres = scene["presenter"]
            avatar_rel = _stage_asset_for_http(
                pres["avatar_asset_path"], staging_dir, http_cache_dir
            )
            pres["avatar_asset_path"] = f"{base_url}/{avatar_rel}"
            if pres.get("avatar_video_path"):
                video_rel = _stage_asset_for_http(
                    pres["avatar_video_path"], staging_dir, http_cache_dir
                )
                pres["avatar_video_path"] = f"{base_url}/{video_rel}"

        props_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        enforce_owner_only_permissions(props_path, is_dir=False)

        initial_concurrency = _remotion_concurrency()
        attempts = [initial_concurrency, 1]
        last_returncode = 1
        last_detail = ""

        for attempt_idx, concurrency in enumerate(attempts):
            remotion_port = _allocate_ephemeral_port()
            cmd = [
                "npm",
                "--prefix",
                str(rdir.resolve()),
                "run",
                "render",
                "--",
                "src/index.ts",
                "TutorialWalkthrough",
                str(out_resolved),
                f"--props={props_path.resolve()}",
                f"--port={remotion_port}",
                f"--concurrency={concurrency}",
                "--timeout=60000",
                "--chrome-mode=chrome-for-testing",
                "--browser-executable",
                str(browser),
                "--log=error",
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    env=build_sanitized_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=REMOTION_TIMEOUT_SEC,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RenderError(f"Remotion subprocess failed: {exc}") from exc

            if proc.returncode == 0 and out_resolved.is_file():
                break

            last_returncode = proc.returncode
            combined = "\n".join(part for part in (proc.stderr, proc.stdout) if part).strip()
            last_detail = combined[-2000:]
            if attempt_idx == 0 and _is_transient_remotion_error(combined):
                continue
            raise RenderError(
                f"Remotion render failed (exit {last_returncode}): {last_detail}"
            )
        else:
            raise RenderError(
                f"Remotion render failed (exit {last_returncode}): {last_detail}"
            )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)

    _verify_rendered_mp4(out_resolved)
    return out_resolved


def _hex_to_rgb(hex_color: str, default: tuple[int, int, int] = (37, 99, 235)) -> tuple[int, int, int]:
    cleaned = hex_color.strip().lstrip("#")
    if len(cleaned) != 6:
        return default
    try:
        return (int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16))
    except ValueError:
        return default


def _load_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _wrap_text(text: str, max_chars: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    cur: list[str] = []
    cur_len = 0
    for w in words:
        add_len = len(w) + (1 if cur else 0)
        if cur and cur_len + add_len > max_chars:
            lines.append(" ".join(cur))
            cur = [w]
            cur_len = len(w)
        else:
            cur.append(w)
            cur_len += add_len
    if cur:
        lines.append(" ".join(cur))
    return lines or [""]


def _render_title_card_png(
    out_png: Path,
    *,
    width: int,
    height: int,
    badge: str,
    headline: str,
    subline: str,
    bg_hex: str,
    surface_hex: str,
    accent_hex: str,
    text_hex: str,
) -> Path:
    bg = _hex_to_rgb(bg_hex, (15, 23, 42))
    surface = _hex_to_rgb(surface_hex, (30, 41, 59))
    accent = _hex_to_rgb(accent_hex, (37, 99, 235))
    text_rgb = _hex_to_rgb(text_hex, (248, 250, 252))

    img = Image.new("RGB", (width, height), bg)
    draw = ImageDraw.Draw(img)

    # Subtle accent glow top-left
    glow = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    r_glow = int(min(width, height) * 0.55)
    gdraw.ellipse((-r_glow // 3, -r_glow // 3, r_glow, r_glow), fill=(*accent, 42))
    img = Image.alpha_composite(img.convert("RGBA"), glow).convert("RGB")
    draw = ImageDraw.Draw(img)

    badge_font = _load_font(18)
    title_font = _load_font(48 if width >= 1000 else 36)
    sub_font = _load_font(24 if width >= 1000 else 20)

    badge_w = max(180, len(badge) * 11 + 44)
    bx0 = (width - badge_w) // 2
    by0 = int(height * 0.30)
    draw.rounded_rectangle(
        (bx0, by0, bx0 + badge_w, by0 + 36),
        radius=18,
        fill=surface,
        outline=accent,
        width=2,
    )
    draw.text((width // 2, by0 + 18), badge.upper(), fill=text_rgb, font=badge_font, anchor="mm")

    title_lines = _wrap_text(headline, 34 if width >= 1000 else 24)
    y_cursor = by0 + 78
    for line in title_lines[:3]:
        draw.text((width // 2, y_cursor), line, fill=text_rgb, font=title_font, anchor="mm")
        y_cursor += 58

    if subline.strip():
        sub_lines = _wrap_text(subline.strip(), 52 if width >= 1000 else 34)
        y_cursor += 14
        muted_text = (
            int(text_rgb[0] * 0.8 + bg[0] * 0.2),
            int(text_rgb[1] * 0.8 + bg[1] * 0.2),
            int(text_rgb[2] * 0.8 + bg[2] * 0.2),
        )
        for line in sub_lines[:3]:
            draw.text((width // 2, y_cursor), line, fill=muted_text, font=sub_font, anchor="mm")
            y_cursor += 32

    out_png.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_png, format="PNG")
    enforce_owner_only_permissions(out_png, is_dir=False)
    return out_png


def _bubble_box(
    style: Literal["circle", "pill"],
    dock: DockPosition,
    width: int,
    height: int,
) -> tuple[int, int, int, int]:
    min_dim = min(width, height)
    if style == "pill":
        bh = int(max(120, min(168, min_dim * 0.21)))
        bw = int(bh * 1.45)
    else:
        bw = int(max(128, min(176, min_dim * 0.22)))
        bh = bw

    mx = 28
    my = 28
    top_y = my + 42
    bottom_y = height - bh - my - 24
    left_x = mx
    right_x = width - bw - mx

    if dock == "top-left":
        return (left_x, top_y, bw, bh)
    if dock == "top-right":
        return (right_x, top_y, bw, bh)
    if dock == "bottom-left":
        return (left_x, bottom_y, bw, bh)
    return (right_x, bottom_y, bw, bh)


def _render_scene_overlay_png(
    out_png: Path,
    *,
    scene: TimelineScene,
    scene_index: int,
    total_scenes: int,
    width: int,
    height: int,
    theme_accent: str,
    theme_bg: str,
    theme_surface: str,
    theme_text: str,
    scaled_focus_bbox: FocusBBox | None,
    avatar_image_path: Path | None,
) -> Path:
    accent = _hex_to_rgb(scene.presenter.accent_color or theme_accent, (37, 99, 235))
    bg = _hex_to_rgb(theme_bg, (15, 23, 42))
    surface = _hex_to_rgb(theme_surface, (30, 41, 59))
    text_rgb = _hex_to_rgb(theme_text, (248, 250, 252))

    canvas = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)

    font_sm = _load_font(15)
    font_xs = _load_font(13)
    font_callout = _load_font(16)

    # Top progress pill + bar
    step_label = f"{scene_index + 1}/{total_scenes}  {scene.title}"
    pill_w = min(width - 48, max(200, len(step_label) * 9 + 44))
    draw.rounded_rectangle(
        (24, 16, 24 + pill_w, 50),
        radius=17,
        fill=(*bg, 220),
        outline=(*surface, 255),
        width=1,
    )
    draw.text((40, 33), step_label, fill=(*text_rgb, 255), font=font_sm, anchor="lm")

    bar_y = 58
    bar_w = width - 48
    draw.rounded_rectangle((24, bar_y, 24 + bar_w, bar_y + 4), radius=2, fill=(*surface, 180))
    prog = (scene_index + 1) / max(1, total_scenes)
    draw.rounded_rectangle(
        (24, bar_y, 24 + max(16, int(bar_w * prog)), bar_y + 4),
        radius=2,
        fill=(*accent, 255),
    )

    # Focus bbox + callout badge
    if scaled_focus_bbox is not None:
        fx0 = int(round(scaled_focus_bbox.x))
        fy0 = int(round(scaled_focus_bbox.y))
        fx1 = int(round(scaled_focus_bbox.x + scaled_focus_bbox.w))
        fy1 = int(round(scaled_focus_bbox.y + scaled_focus_bbox.h))
        draw.rounded_rectangle(
            (fx0, fy0, fx1, fy1),
            radius=10,
            outline=(*accent, 255),
            width=3,
        )

    if scene.callout and scene.callout.strip():
        callout_txt = scene.callout.strip()
        cw = min(360, max(160, len(callout_txt) * 10 + 36))
        ch = 38
        if scaled_focus_bbox is not None:
            cx = scaled_focus_bbox.x + scaled_focus_bbox.w / 2
            cl = int(max(16, min(width - cw - 16, cx - cw / 2)))
            pref_above = int(scaled_focus_bbox.y - ch - 10)
            ct = pref_above if pref_above >= 68 else int(min(height - ch - 72, scaled_focus_bbox.y + scaled_focus_bbox.h + 10))
        else:
            cl = (width - cw) // 2
            ct = 72
        draw.rounded_rectangle((cl, ct, cl + cw, ct + ch), radius=19, fill=(*accent, 242))
        draw.text((cl + cw // 2, ct + ch // 2), callout_txt, fill=(255, 255, 255, 255), font=font_callout, anchor="mm")

    # Presenter halo + optional static portrait + name pill
    if scene.dock != "hidden":
        bx, by, bw, bh = _bubble_box(scene.presenter.bubble_style, scene.dock, width, height)
        radius = bh // 2
        # Outer halo ring
        draw.rounded_rectangle(
            (bx - 5, by - 5, bx + bw + 5, by + bh + 5),
            radius=radius + 5,
            outline=(56, 189, 248, 220),
            width=3,
        )
        draw.rounded_rectangle(
            (bx, by, bx + bw, by + bh),
            radius=radius,
            fill=(*surface, 255),
            outline=(*accent, 255),
            width=4,
        )
        if avatar_image_path is not None:
            with Image.open(avatar_image_path) as raw_av:
                av_rgba = raw_av.convert("RGBA").resize((bw - 8, bh - 8), Image.Resampling.LANCZOS)
            mask = Image.new("L", (bw - 8, bh - 8), 0)
            mdraw = ImageDraw.Draw(mask)
            mdraw.rounded_rectangle((0, 0, bw - 9, bh - 9), radius=max(1, radius - 4), fill=255)
            canvas.paste(av_rgba, (bx + 4, by + 4), mask)

        # Presenter name pill
        name_txt = scene.presenter.avatar_name
        nw = max(72, len(name_txt) * 9 + 24)
        nx0 = bx + (bw - nw) // 2
        ny0 = by + bh - 10
        draw.rounded_rectangle(
            (nx0, ny0, nx0 + nw, ny0 + 24),
            radius=12,
            fill=(15, 23, 42, 238),
            outline=(*accent, 220),
            width=1,
        )
        draw.text((nx0 + nw // 2, ny0 + 12), name_txt, fill=(248, 250, 252, 255), font=font_xs, anchor="mm")

    out_png.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_png, format="PNG")
    enforce_owner_only_permissions(out_png, is_dir=False)
    return out_png


def _render_caption_png(
    out_png: Path,
    *,
    text: str,
    width: int,
    height: int,
    theme_surface: str,
    theme_text: str,
) -> Path:
    surface = _hex_to_rgb(theme_surface, (30, 41, 59))
    text_rgb = _hex_to_rgb(theme_text, (248, 250, 252))
    canvas = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)
    font = _load_font(20)
    lines = _wrap_text(text.strip(), 56 if width >= 1000 else 36)[:2]
    box_h = 24 + len(lines) * 28
    box_w = min(width - 260, max(260, max(len(l) for l in lines) * 11 + 40))
    x0 = (width - box_w) // 2
    y0 = height - box_h - 24
    draw.rounded_rectangle(
        (x0, y0, x0 + box_w, y0 + box_h),
        radius=12,
        fill=(15, 23, 42, 224),
        outline=(*surface, 255),
        width=1,
    )
    ty = y0 + 14
    for line in lines:
        draw.text((width // 2, ty + 12), line, fill=(*text_rgb, 255), font=font, anchor="mm")
        ty += 28
    out_png.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_png, format="PNG")
    enforce_owner_only_permissions(out_png, is_dir=False)
    return out_png


def _render_bubble_alpha_mask_png(
    out_png: Path,
    *,
    bw: int,
    bh: int,
    style: Literal["circle", "pill"],
) -> Path:
    mask = Image.new("L", (bw, bh), 0)
    draw = ImageDraw.Draw(mask)
    radius = bh // 2
    draw.rounded_rectangle((0, 0, bw - 1, bh - 1), radius=radius, fill=255)
    out_png.parent.mkdir(parents=True, exist_ok=True)
    mask.convert("RGB").save(out_png, format="PNG")
    enforce_owner_only_permissions(out_png, is_dir=False)
    return out_png


def _compute_crop_and_scaled_bbox(
    scene: TimelineScene,
    *,
    width: int,
    height: int,
) -> tuple[int, int, int, int, FocusBBox | None]:
    if not scene.focus_bboxes or scene.zoom_scale <= 1.001:
        return (width, height, 0, 0, scene.focus_bboxes[0] if scene.focus_bboxes else None)

    box = scene.focus_bboxes[0]
    scale = max(1.0, min(2.5, float(scene.zoom_scale)))
    crop_w = max(64, int(round(width / scale)))
    crop_h = max(64, int(round(height / scale)))
    crop_w -= crop_w % 2
    crop_h -= crop_h % 2

    cx = box.x + box.w / 2.0
    cy = box.y + box.h / 2.0
    crop_x = int(round(max(0.0, min(float(width - crop_w), cx - crop_w / 2.0))))
    crop_y = int(round(max(0.0, min(float(height - crop_h), cy - crop_h / 2.0))))

    sx = width / crop_w
    sy = height / crop_h
    scaled = FocusBBox(
        t_sec=box.t_sec,
        x=max(0.0, (box.x - crop_x) * sx),
        y=max(0.0, (box.y - crop_y) * sy),
        w=max(4.0, box.w * sx),
        h=max(4.0, box.h * sy),
    )
    return (crop_w, crop_h, crop_x, crop_y, scaled)


def _verify_rendered_mp4(mp4_path: Path) -> None:
    probe = probe_media(mp4_path)
    streams = probe.get("streams") or []
    has_video = any(s.get("codec_type") == "video" for s in streams)
    has_audio = any(s.get("codec_type") == "audio" for s in streams)
    if not has_video or not has_audio:
        raise RenderError(
            f"Rendered MP4 missing required streams (video={has_video}, audio={has_audio})"
        )


def render_with_ffmpeg(
    timeline: Timeline,
    out_mp4: Path,
    staging_dir: Path,
) -> Path:
    """Pure CPU FFmpeg fallback renderer supporting intro/outro, zoom, presenter bubble, and captions."""
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        raise RenderError("ffmpeg executable not found in PATH")

    if os.path.islink(staging_dir):
        raise RenderError(f"Staging directory must not be a symlink: {staging_dir}")
    staging_dir.mkdir(parents=True, exist_ok=True)
    enforce_owner_only_permissions(staging_dir, is_dir=True)
    if os.path.islink(out_mp4):
        raise RenderError(f"Output MP4 path must not be a symlink: {out_mp4}")
    out_resolved = out_mp4.resolve()
    out_resolved.parent.mkdir(parents=True, exist_ok=True)

    assets_dir = staging_dir / f"_ffmpeg_work_{timeline.slug}"
    if assets_dir.exists():
        shutil.rmtree(assets_dir)
    assets_dir.mkdir(parents=True, exist_ok=True)
    enforce_owner_only_permissions(assets_dir, is_dir=True)

    width = timeline.width
    height = timeline.height
    fps = timeline.fps

    inputs: list[str] = []
    filter_parts: list[str] = []
    segment_labels: list[str] = []
    next_input_idx = 0

    def add_input(*args: str) -> int:
        nonlocal next_input_idx
        idx = next_input_idx
        arg_list = list(args)
        if "-i" in arg_list:
            i_pos = arg_list.index("-i")
            whitelist = (
                "file,lavfi,pipe"
                if "-f" in arg_list and "lavfi" in arg_list
                else "file,pipe"
            )
            arg_list[i_pos:i_pos] = ["-protocol_whitelist", whitelist]
        inputs.extend(arg_list)
        next_input_idx += 1
        return idx

    # Intro card segment (only when enabled)
    if timeline.intro.enabled and timeline.intro.duration_sec > 0.0:
        intro_png = _render_title_card_png(
            assets_dir / "intro.png",
            width=width,
            height=height,
            badge="Guided Walkthrough",
            headline=timeline.intro.title,
            subline=timeline.intro.subtitle,
            bg_hex=timeline.theme.background_color,
            surface_hex=timeline.theme.surface_color,
            accent_hex=timeline.theme.accent_color,
            text_hex=timeline.theme.text_color,
        )
        v_in = add_input("-loop", "1", "-t", f"{timeline.intro.duration_sec:.3f}", "-i", str(intro_png.resolve()))
        a_in = add_input("-f", "lavfi", "-t", f"{timeline.intro.duration_sec:.3f}", "-i", "anullsrc=r=48000:cl=stereo")
        filter_parts.append(
            f"[{v_in}:v]fps={fps},scale={width}:{height},format=yuv420p,setsar=1[intro_v]"
        )
        filter_parts.append(
            f"[{a_in}:a]aformat=sample_fmts=fltp:sample_rates=48000:channel_layouts=stereo[intro_a]"
        )
        segment_labels.extend(["[intro_v]", "[intro_a]"])

    # Scene segments
    total_scenes = len(timeline.scenes)
    for idx, scene in enumerate(timeline.scenes):
        clip_path = _resolve_timeline_asset(scene.clip_path, staging_dir)
        audio_path = _resolve_timeline_asset(scene.audio_path, staging_dir)
        avatar_asset = _resolve_timeline_asset(scene.presenter.avatar_asset_path, staging_dir)
        avatar_video: Path | None = None
        if scene.presenter.avatar_video_path:
            avatar_video = _resolve_timeline_asset(scene.presenter.avatar_video_path, staging_dir)
        elif scene.presenter.avatar_media_type == "video":
            avatar_video = avatar_asset

        clip_in = add_input("-stream_loop", "-1", "-t", f"{scene.duration_sec:.3f}", "-i", str(clip_path))
        audio_in = add_input("-i", str(audio_path))

        crop_w, crop_h, crop_x, crop_y, scaled_bbox = _compute_crop_and_scaled_bbox(
            scene, width=width, height=height
        )

        # Normalize clip to exact canvas size, then apply zoom crop if active
        base_tag = f"s{idx}_base"
        if crop_w < width or crop_h < height:
            filter_parts.append(
                f"[{clip_in}:v]fps={fps},scale={width}:{height}:force_original_aspect_ratio=increase,"
                f"crop={width}:{height},crop={crop_w}:{crop_h}:{crop_x}:{crop_y},"
                f"scale={width}:{height}:flags=lanczos,setsar=1,format=rgba[{base_tag}]"
            )
        else:
            filter_parts.append(
                f"[{clip_in}:v]fps={fps},scale={width}:{height}:force_original_aspect_ratio=increase,"
                f"crop={width}:{height},setsar=1,format=rgba[{base_tag}]"
            )

        current_tag = base_tag

        # Static overlay (progress bar, focus box, callout, presenter halo/portrait/name)
        overlay_png = _render_scene_overlay_png(
            assets_dir / f"scene_{idx}_overlay.png",
            scene=scene,
            scene_index=idx,
            total_scenes=total_scenes,
            width=width,
            height=height,
            theme_accent=timeline.theme.accent_color,
            theme_bg=timeline.theme.background_color,
            theme_surface=timeline.theme.surface_color,
            theme_text=timeline.theme.text_color,
            scaled_focus_bbox=scaled_bbox,
            avatar_image_path=None if avatar_video is not None else avatar_asset,
        )
        ov_in = add_input("-i", str(overlay_png.resolve()))
        after_ov_tag = f"s{idx}_ov"
        filter_parts.append(
            f"[{current_tag}][{ov_in}:v]overlay=0:0:format=auto[{after_ov_tag}]"
        )
        current_tag = after_ov_tag

        # Video avatar overlay if avatar_video_path (or video avatar) is active and not hidden
        if avatar_video is not None and scene.dock != "hidden":
            bx, by, bw, bh = _bubble_box(scene.presenter.bubble_style, scene.dock, width, height)
            inner_w = max(16, bw - 8)
            inner_h = max(16, bh - 8)
            mask_png = _render_bubble_alpha_mask_png(
                assets_dir / f"scene_{idx}_avmask.png",
                bw=inner_w,
                bh=inner_h,
                style=scene.presenter.bubble_style,
            )
            av_in = add_input("-stream_loop", "-1", "-t", f"{scene.duration_sec:.3f}", "-i", str(avatar_video))
            mask_in = add_input("-i", str(mask_png.resolve()))
            av_scaled = f"s{idx}_av_s"
            av_masked = f"s{idx}_av_m"
            after_av_tag = f"s{idx}_with_av"
            filter_parts.append(
                f"[{av_in}:v]fps={fps},scale={inner_w}:{inner_h}:force_original_aspect_ratio=increase,"
                f"crop={inner_w}:{inner_h},format=rgba[{av_scaled}]"
            )
            filter_parts.append(
                f"[{av_scaled}][{mask_in}:v]alphamerge[{av_masked}]"
            )
            filter_parts.append(
                f"[{current_tag}][{av_masked}]overlay={bx + 4}:{by + 4}:format=auto[{after_av_tag}]"
            )
            current_tag = after_av_tag

        # Caption cue overlays
        for c_idx, cue in enumerate(scene.caption_cues):
            if not cue.text.strip():
                continue
            cap_png = _render_caption_png(
                assets_dir / f"scene_{idx}_cap_{c_idx}.png",
                text=cue.text,
                width=width,
                height=height,
                theme_surface=timeline.theme.surface_color,
                theme_text=timeline.theme.text_color,
            )
            cap_in = add_input("-i", str(cap_png.resolve()))
            next_tag = f"s{idx}_cap_{c_idx}"
            filter_parts.append(
                f"[{current_tag}][{cap_in}:v]overlay=0:0:enable='between(t,{cue.start_sec:.3f},{cue.end_sec:.3f})':format=auto[{next_tag}]"
            )
            current_tag = next_tag

        v_final = f"s{idx}_v"
        a_final = f"s{idx}_a"
        filter_parts.append(
            f"[{current_tag}]trim=duration={scene.duration_sec:.3f},setpts=PTS-STARTPTS,format=yuv420p[{v_final}]"
        )
        filter_parts.append(
            f"[{audio_in}:a]aformat=sample_fmts=fltp:sample_rates=48000:channel_layouts=stereo,"
            f"apad,atrim=0:{scene.duration_sec:.3f},asetpts=PTS-STARTPTS[{a_final}]"
        )
        segment_labels.extend([f"[{v_final}]", f"[{a_final}]"])

    # Outro card segment (only when enabled)
    if timeline.outro.enabled and timeline.outro.duration_sec > 0.0:
        outro_png = _render_title_card_png(
            assets_dir / "outro.png",
            width=width,
            height=height,
            badge="Walkthrough Complete",
            headline=timeline.outro.headline,
            subline=timeline.outro.cta,
            bg_hex=timeline.theme.background_color,
            surface_hex=timeline.theme.surface_color,
            accent_hex=timeline.theme.accent_color,
            text_hex=timeline.theme.text_color,
        )
        v_in = add_input("-loop", "1", "-t", f"{timeline.outro.duration_sec:.3f}", "-i", str(outro_png.resolve()))
        a_in = add_input("-f", "lavfi", "-t", f"{timeline.outro.duration_sec:.3f}", "-i", "anullsrc=r=48000:cl=stereo")
        filter_parts.append(
            f"[{v_in}:v]fps={fps},scale={width}:{height},format=yuv420p,setsar=1[outro_v]"
        )
        filter_parts.append(
            f"[{a_in}:a]aformat=sample_fmts=fltp:sample_rates=48000:channel_layouts=stereo[outro_a]"
        )
        segment_labels.extend(["[outro_v]", "[outro_a]"])

    num_segments = len(segment_labels) // 2
    if num_segments == 0:
        raise RenderError("Timeline contains no playable segments")

    concat_inputs = "".join(segment_labels)
    filter_parts.append(f"{concat_inputs}concat=n={num_segments}:v=1:a=1[outv][outa]")
    filter_complex = ";".join(filter_parts)

    cmd = [
        ffmpeg_bin,
        "-y",
        *inputs,
        "-filter_complex",
        filter_complex,
        "-map",
        "[outv]",
        "-map",
        "[outa]",
        "-c:v",
        "libx264",
        "-preset",
        "veryfast",
        "-crf",
        "21",
        "-pix_fmt",
        "yuv420p",
        "-c:a",
        "aac",
        "-b:a",
        "160k",
        "-ar",
        "48000",
        "-ac",
        "2",
        "-movflags",
        "+faststart",
        str(out_resolved),
    ]

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=build_sanitized_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=FFMPEG_TIMEOUT_SEC,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RenderError(f"FFmpeg subprocess failed: {exc}") from exc

    if proc.returncode != 0 or not out_resolved.is_file():
        detail = (proc.stderr or proc.stdout or "").strip()[-800:]
        raise RenderError(f"FFmpeg render failed (exit {proc.returncode}): {detail}")

    _verify_rendered_mp4(out_resolved)
    return out_resolved


def render_timeline(
    timeline: Timeline,
    out_mp4: Path,
    staging_dir: Path,
    *,
    renderer: str = "auto",
    remotion_dir: Path | None = None,
) -> tuple[Path, str]:
    """Render a Timeline using Remotion (primary) or FFmpeg (explicit or auto fallback)."""
    rdir = get_remotion_dir(remotion_dir)
    if renderer == "remotion":
        rendered = render_with_remotion(timeline, out_mp4, staging_dir, remotion_dir=rdir)
        return rendered, "remotion"
    if renderer == "ffmpeg":
        rendered = render_with_ffmpeg(timeline, out_mp4, staging_dir)
        return rendered, "ffmpeg"
    if renderer == "auto":
        if _is_remotion_available(rdir):
            rendered = render_with_remotion(timeline, out_mp4, staging_dir, remotion_dir=rdir)
            return rendered, "remotion"
        rendered = render_with_ffmpeg(timeline, out_mp4, staging_dir)
        return rendered, "ffmpeg"
    raise ValueError(f"Unsupported renderer {renderer!r}; expected 'auto', 'remotion', or 'ffmpeg'")


def extract_poster(mp4_path: Path, poster_jpg: Path, duration_sec: float) -> Path:
    """Extract a clean midpoint JPEG poster frame from a rendered MP4."""
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        raise RenderError("ffmpeg executable not found in PATH")
    if os.path.islink(mp4_path) or not mp4_path.is_file():
        raise RenderError(f"Cannot extract poster from missing/symlinked MP4: {mp4_path}")
    if os.path.islink(poster_jpg):
        raise RenderError(f"Poster path must not be a symlink: {poster_jpg}")

    mp4_resolved = mp4_path.resolve(strict=True)
    poster_resolved = poster_jpg.resolve()
    poster_resolved.parent.mkdir(parents=True, exist_ok=True)

    midpoint = max(0.0, min(float(duration_sec) * 0.5, max(0.0, float(duration_sec) - 0.1)))

    for seek_sec in (midpoint, 0.0):
        cmd = [
            ffmpeg_bin,
            "-y",
            "-ss",
            f"{seek_sec:.3f}",
            "-protocol_whitelist",
            "file,pipe",
            "-i",
            str(mp4_resolved),
            "-frames:v",
            "1",
            "-q:v",
            "2",
            str(poster_resolved),
        ]
        proc = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=build_sanitized_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode == 0 and poster_resolved.is_file() and poster_resolved.stat().st_size > 0:
            return poster_resolved

    raise RenderError(f"Failed to extract poster frame from {mp4_resolved.name}")
