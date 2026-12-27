"""Playwright scene recording and pre-recorded source_video normalization."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from playwright.sync_api import Page, sync_playwright

from tutorial_craft.capture.ui_inspector import (
    build_chromium_launch_args,
    install_ssrf_route_guard,
    resolve_auth_hook,
    resolve_pinned_capture_hosts,
)
from tutorial_craft.models import Action, FocusBBox, Scene
from tutorial_craft.security import (
    SecurityError,
    build_sanitized_subprocess_env,
    safe_resolve_under,
    validate_capture_url,
    validate_storage_state,
    validate_video_file,
)


class CaptureError(RuntimeError):
    """Raised when Playwright scene capture or ffmpeg clip normalization fails."""


@dataclass(frozen=True)
class CaptureResult:
    scene_id: str
    clip_path: Path
    duration_sec: float
    focus_bboxes: list[FocusBBox]


def _normalize_clip_ffmpeg(
    src_video: Path,
    dst_mp4: Path,
    *,
    width: int,
    height: int,
    target_duration_sec: float,
    fps: int = 30,
) -> Path:
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        raise CaptureError("ffmpeg executable not found in PATH")

    meta = validate_video_file(src_video, max_duration_sec=None)
    src_duration = float(meta["duration_sec"])
    dst_mp4.parent.mkdir(parents=True, exist_ok=True)

    filters = [
        f"scale={width}:{height}:force_original_aspect_ratio=decrease",
        f"pad={width}:{height}:(ow-iw)/2:(oh-ih)/2:color=#0f172a",
        "setsar=1",
    ]
    if src_duration + 0.05 < target_duration_sec:
        pad_dur = max(0.1, target_duration_sec - src_duration + 0.1)
        filters.append(f"tpad=stop_mode=clone:stop_duration={pad_dur:.3f}")

    vf_chain = ",".join(filters)
    cmd = [
        ffmpeg_bin,
        "-y",
        "-protocol_whitelist",
        "file,pipe",
        "-i",
        str(src_video.resolve(strict=True)),
        "-t",
        f"{target_duration_sec:.3f}",
        "-vf",
        vf_chain,
        "-r",
        str(fps),
        "-an",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        str(dst_mp4.resolve()),
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
        env=build_sanitized_subprocess_env(),
        check=False,
    )
    if proc.returncode != 0:
        raise CaptureError(f"ffmpeg clip normalization failed: {proc.stderr.strip()[:260]}")

    validate_video_file(dst_mp4, max_duration_sec=None)
    return dst_mp4


def _sample_focus_bbox(
    page: Page,
    scene: Scene,
    *,
    t_sec: float,
    width: int,
    height: int,
) -> FocusBBox | None:
    if scene.focus_selector:
        try:
            loc = page.locator(scene.focus_selector).first
            if loc.is_visible(timeout=1000):
                box = loc.bounding_box()
                if box and box["width"] > 0 and box["height"] > 0:
                    x = max(0.0, min(float(width - 1), float(box["x"])))
                    y = max(0.0, min(float(height - 1), float(box["y"])))
                    w = max(1.0, min(float(width) - x, float(box["width"])))
                    h = max(1.0, min(float(height) - y, float(box["height"])))
                    return FocusBBox(
                        t_sec=round(max(0.0, t_sec), 3),
                        x=round(x, 2),
                        y=round(y, 2),
                        w=round(w, 2),
                        h=round(h, 2),
                    )
        except Exception:
            pass
    if scene.focus_bbox is not None:
        x, y, w, h = scene.focus_bbox
        return FocusBBox(
            t_sec=round(max(0.0, t_sec), 3),
            x=float(x),
            y=float(y),
            w=float(w),
            h=float(h),
        )
    return None


def _execute_action(
    page: Page,
    action: Action,
    *,
    allowed_origins: Sequence[str] | None,
    allow_file_roots: Sequence[Path] | None,
    violations: list[SecurityError],
) -> None:
    atype = action.type
    if atype == "wait":
        if action.selector:
            page.locator(action.selector).first.wait_for(state="visible", timeout=10000)
        if action.ms > 0:
            page.wait_for_timeout(action.ms)
        return

    if atype == "click":
        if not action.selector:
            raise CaptureError("click action requires 'selector'")
        page.locator(action.selector).first.click(timeout=10000)
    elif atype == "fill":
        if not action.selector:
            raise CaptureError("fill action requires 'selector'")
        page.locator(action.selector).first.fill(action.value or "", timeout=10000)
    elif atype == "hover":
        if not action.selector:
            raise CaptureError("hover action requires 'selector'")
        page.locator(action.selector).first.hover(timeout=10000)
    elif atype == "press":
        key = action.value or "Enter"
        if action.selector:
            page.locator(action.selector).first.press(key, timeout=10000)
        else:
            page.keyboard.press(key)
    elif atype == "scroll":
        if action.selector:
            page.locator(action.selector).first.scroll_into_view_if_needed(timeout=10000)
        else:
            try:
                delta_y = int(action.value) if action.value is not None else 300
            except ValueError:
                delta_y = 300
            page.mouse.wheel(0, delta_y)
    elif atype == "navigate":
        if not action.value:
            raise CaptureError("navigate action requires target URL in 'value'")
        validate_capture_url(
            action.value,
            allowed_origins=allowed_origins,
            allow_file_roots=allow_file_roots,
        )
        page.goto(action.value, wait_until="domcontentloaded", timeout=15000)
        if violations:
            raise violations[0]
    else:
        raise CaptureError(f"Unsupported action type: {atype!r}")

    if action.ms > 0:
        page.wait_for_timeout(action.ms)
    if violations:
        raise violations[0]


def capture_scene(
    scene: Scene,
    *,
    out_dir: Path,
    width: int,
    height: int,
    target_duration_sec: float,
    allowed_origins: Sequence[str] | None = None,
    allow_file_roots: Sequence[Path] | None = None,
    storage_state: Path | None = None,
    auth_hook: str | None = None,
    allowed_auth_hooks: Sequence[str] | None = None,
    workspace_root: Path | None = None,
    fps: int = 30,
) -> CaptureResult:
    """Capture a scene via Playwright browser recording or normalize a pre-recorded source_video."""
    if target_duration_sec <= 0:
        raise CaptureError(f"target_duration_sec must be positive, got {target_duration_sec}")
    if fps <= 0:
        raise CaptureError(f"fps must be positive, got {fps}")

    out_dir.mkdir(parents=True, exist_ok=True)
    out_clip = safe_resolve_under(out_dir, f"{scene.id}.mp4", must_exist=False)

    if scene.source_video is not None:
        base_root = workspace_root if workspace_root is not None else Path.cwd()
        src_video = safe_resolve_under(base_root, scene.source_video, must_exist=True)
        _normalize_clip_ffmpeg(
            src_video,
            out_clip,
            width=width,
            height=height,
            target_duration_sec=target_duration_sec,
            fps=fps,
        )
        focus_bboxes: list[FocusBBox] = []
        if scene.focus_bbox is not None:
            x, y, w, h = scene.focus_bbox
            focus_bboxes.append(FocusBBox(t_sec=0.0, x=float(x), y=float(y), w=float(w), h=float(h)))
        return CaptureResult(
            scene_id=scene.id,
            clip_path=out_clip,
            duration_sec=target_duration_sec,
            focus_bboxes=focus_bboxes,
        )

    assert scene.url is not None
    pinned_hosts, pinned_host_ips = resolve_pinned_capture_hosts(
        scene.url,
        allowed_origins=allowed_origins,
        allow_file_roots=allow_file_roots,
    )

    resolved_storage: Path | None = None
    if storage_state is not None:
        roots = [workspace_root] if workspace_root is not None else [Path.cwd()]
        resolved_storage = validate_storage_state(
            storage_state,
            allowed_roots=roots,
            allowed_origins=allowed_origins,
        )

    auth_fn = resolve_auth_hook(auth_hook, allowed_auth_hooks=allowed_auth_hooks)
    launch_args = build_chromium_launch_args(
        allowed_origins,
        pinned_hosts=pinned_hosts or None,
    )
    focus_bboxes = []

    with tempfile.TemporaryDirectory(prefix=f"tc_rec_{scene.id}_") as tmp_rec_raw:
        tmp_rec_dir = Path(tmp_rec_raw)
        recorded_video_path: Path | None = None

        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                headless=True,
                args=launch_args,
                env=build_sanitized_subprocess_env(),
            )
            try:
                ctx_kwargs: dict[str, Any] = {
                    "viewport": {"width": width, "height": height},
                    "record_video_dir": str(tmp_rec_dir),
                    "record_video_size": {"width": width, "height": height},
                    "service_workers": "block",
                }
                if resolved_storage is not None:
                    ctx_kwargs["storage_state"] = str(resolved_storage)

                context = browser.new_context(**ctx_kwargs)
                page = context.new_page()
                violations = install_ssrf_route_guard(
                    context,
                    allowed_origins=allowed_origins,
                    allow_file_roots=allow_file_roots,
                    primary_page=page,
                    pinned_host_ips=pinned_host_ips,
                )

                try:
                    page.goto(scene.url, wait_until="domcontentloaded", timeout=15000)
                except Exception as exc:
                    if violations:
                        raise violations[0] from exc
                    raise
                if violations:
                    raise violations[0]

                if auth_fn is not None:
                    auth_fn(page, context)
                    if violations:
                        raise violations[0]

                start_mono = time.monotonic()
                initial_box = _sample_focus_bbox(
                    page, scene, t_sec=0.0, width=width, height=height
                )
                if initial_box is not None:
                    focus_bboxes.append(initial_box)

                for action in scene.actions:
                    _execute_action(
                        page,
                        action,
                        allowed_origins=allowed_origins,
                        allow_file_roots=allow_file_roots,
                        violations=violations,
                    )
                    sampled = _sample_focus_bbox(
                        page,
                        scene,
                        t_sec=time.monotonic() - start_mono,
                        width=width,
                        height=height,
                    )
                    if sampled is not None:
                        focus_bboxes.append(sampled)

                elapsed = time.monotonic() - start_mono
                remaining_ms = int(max(0.0, target_duration_sec - elapsed) * 1000)
                if remaining_ms > 0:
                    page.wait_for_timeout(remaining_ms)
                    final_box = _sample_focus_bbox(
                        page,
                        scene,
                        t_sec=time.monotonic() - start_mono,
                        width=width,
                        height=height,
                    )
                    if final_box is not None:
                        focus_bboxes.append(final_box)

                if violations:
                    raise violations[0]

                video_obj = page.video
                page.close()
                context.close()
                if video_obj is not None:
                    recorded_video_path = Path(video_obj.path())
            finally:
                browser.close()

        if recorded_video_path is None or not recorded_video_path.is_file():
            raise CaptureError(f"Playwright failed to produce recorded video for scene {scene.id!r}")

        _normalize_clip_ffmpeg(
            recorded_video_path,
            out_clip,
            width=width,
            height=height,
            target_duration_sec=target_duration_sec,
            fps=fps,
        )

    if not focus_bboxes and scene.focus_bbox is not None:
        x, y, w, h = scene.focus_bbox
        focus_bboxes.append(FocusBBox(t_sec=0.0, x=float(x), y=float(y), w=float(w), h=float(h)))

    return CaptureResult(
        scene_id=scene.id,
        clip_path=out_clip,
        duration_sec=target_duration_sec,
        focus_bboxes=focus_bboxes,
    )
