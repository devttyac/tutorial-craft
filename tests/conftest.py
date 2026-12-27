"""Shared pytest fixtures and clean programmatic media helpers for tutorial-craft tests."""

from __future__ import annotations

import functools
import math
import shutil
import struct
import subprocess
import threading
import wave
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator

import pytest
from PIL import Image

from tutorial_craft.security import strip_image_metadata

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = REPO_ROOT / "examples"
DEMO_APP_DIR = EXAMPLES_DIR / "demo-app"
STARTER_PACKS_DIR = EXAMPLES_DIR / "starter-packs"
STORYBOARDS_DIR = EXAMPLES_DIR / "storyboards"
REMOTION_DIR = REPO_ROOT / "remotion"


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def make_clean_png(
    dst: Path,
    *,
    width: int = 128,
    height: int = 128,
    color: tuple[int, int, int] = (37, 99, 235),
) -> Path:
    """Create a valid PNG with all ancillary metadata chunks stripped."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    img = Image.new("RGB", (width, height), color)
    img.save(dst, format="PNG")
    return strip_image_metadata(dst)


def make_pcm_wav(
    dst: Path,
    *,
    duration_sec: float = 6.0,
    sample_rate_hz: int = 24000,
    freq_hz: float = 220.0,
) -> Path:
    """Create a valid mono 16-bit PCM WAV file."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    total_frames = max(1, int(round(duration_sec * sample_rate_hz)))
    buf = bytearray()
    two_pi = 2.0 * math.pi
    for i in range(total_frames):
        t = i / float(sample_rate_hz)
        env = 0.6 + 0.4 * math.sin(two_pi * 2.0 * t)
        val = int(round(math.sin(two_pi * freq_hz * t) * env * 12000.0))
        buf.extend(struct.pack("<h", max(-32767, min(32767, val))))
    with wave.open(str(dst), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate_hz)
        wf.writeframes(bytes(buf))
    return dst


def make_mp3(
    dst: Path,
    *,
    duration_sec: float = 1.5,
    sample_rate_hz: int = 24000,
) -> Path:
    """Create a valid MP3 file via ffmpeg from a synthetic sine wave."""
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        raise RuntimeError("ffmpeg is required for test fixture generation")
    dst.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            ffmpeg_bin,
            "-y",
            "-f",
            "lavfi",
            "-i",
            f"sine=frequency=330:sample_rate={sample_rate_hz}:duration={duration_sec:.2f}",
            "-c:a",
            "libmp3lame",
            "-b:a",
            "64k",
            str(dst.resolve()),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed creating test MP3: {proc.stderr[:240]}")
    return dst


def make_mp4(
    dst: Path,
    *,
    duration_sec: float = 2.0,
    width: int = 320,
    height: int = 240,
    fps: int = 15,
    with_audio: bool = False,
) -> Path:
    """Create a valid H.264 MP4 test clip via ffmpeg lavfi."""
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        raise RuntimeError("ffmpeg is required for test fixture generation")
    dst.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        ffmpeg_bin,
        "-y",
        "-f",
        "lavfi",
        "-i",
        f"testsrc=size={width}x{height}:rate={fps}:duration={duration_sec:.2f}",
    ]
    if with_audio:
        cmd.extend(
            [
                "-f",
                "lavfi",
                "-i",
                f"sine=frequency=440:sample_rate=48000:duration={duration_sec:.2f}",
            ]
        )
    cmd.extend(["-c:v", "libx264", "-pix_fmt", "yuv420p"])
    if with_audio:
        cmd.extend(["-c:a", "aac", "-shortest"])
    else:
        cmd.append("-an")
    cmd.append(str(dst.resolve()))

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed creating test MP4: {proc.stderr[:240]}")
    return dst


@pytest.fixture()
def packs_dir(tmp_path: Path) -> Path:
    root = tmp_path / "packs"
    root.mkdir(parents=True, exist_ok=True)
    return root


@pytest.fixture()
def workspace_root(tmp_path: Path) -> Path:
    root = tmp_path / "workspace"
    root.mkdir(parents=True, exist_ok=True)
    return root


@pytest.fixture()
def demo_app_url() -> Iterator[str]:
    """Serve examples/demo-app on an ephemeral 127.0.0.1:0 HTTP server."""
    handler = functools.partial(_QuietHandler, directory=str(DEMO_APP_DIR))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/index.html"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)
