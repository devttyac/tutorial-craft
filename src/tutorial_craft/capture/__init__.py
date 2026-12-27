"""Browser UI inspection and Playwright scene capture modules."""

from __future__ import annotations

from tutorial_craft.capture.playwright_runner import CaptureResult, capture_scene
from tutorial_craft.capture.ui_inspector import inspect_ui_targets

__all__ = [
    "CaptureResult",
    "capture_scene",
    "inspect_ui_targets",
]
