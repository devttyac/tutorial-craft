"""Timed caption cue generation and WebVTT (.vtt) export."""

from __future__ import annotations

import re
from pathlib import Path

from tutorial_craft.models import CaptionCue, Timeline

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+")


def format_vtt_timestamp(seconds: float) -> str:
    """Format non-negative seconds as HH:MM:SS.mmm for WebVTT."""
    clamped = max(0.0, float(seconds))
    total_ms = round(clamped * 1000)
    hours, rem_ms = divmod(total_ms, 3_600_000)
    minutes, rem_ms = divmod(rem_ms, 60_000)
    secs, ms = divmod(rem_ms, 1000)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}.{ms:03d}"


def _chunk_text(narration: str, max_words_per_cue: int) -> list[str]:
    cleaned = " ".join(narration.strip().split())
    if not cleaned:
        return []

    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(cleaned) if s.strip()]
    chunks: list[str] = []
    for sentence in sentences:
        words = sentence.split()
        if len(words) <= max_words_per_cue:
            chunks.append(sentence)
            continue
        for idx in range(0, len(words), max_words_per_cue):
            part = " ".join(words[idx : idx + max_words_per_cue]).strip()
            if part:
                chunks.append(part)
    return chunks


def generate_caption_cues(
    narration: str,
    audio_duration_sec: float,
    *,
    max_words_per_cue: int = 12,
) -> list[CaptionCue]:
    """Split scene narration into timed CaptionCue items spanning audio_duration_sec."""
    duration = max(0.1, float(audio_duration_sec))
    chunks = _chunk_text(narration, max(2, max_words_per_cue))
    if not chunks:
        return []

    word_counts = [max(1, len(chunk.split())) for chunk in chunks]
    total_words = sum(word_counts)

    cues: list[CaptionCue] = []
    cursor = 0.0
    for idx, (chunk, words) in enumerate(zip(chunks, word_counts)):
        if idx == len(chunks) - 1:
            end_sec = round(duration, 3)
        else:
            slice_dur = duration * (words / total_words)
            end_sec = round(min(duration, cursor + slice_dur), 3)
        if end_sec <= cursor:
            end_sec = round(min(duration, cursor + 0.1), 3)
        cues.append(
            CaptionCue(
                start_sec=round(cursor, 3),
                end_sec=end_sec,
                text=chunk,
            )
        )
        cursor = end_sec
    return cues


def write_webvtt(timeline: Timeline, vtt_path: Path) -> Path:
    """Export a valid WEBVTT file covering all scenes in a Timeline."""
    vtt_path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = ["WEBVTT", ""]
    cue_num = 1

    for scene in timeline.scenes:
        cues = scene.caption_cues
        if not cues:
            continue
        for cue in cues:
            start = scene.start_sec + cue.start_sec
            end = scene.start_sec + cue.end_sec
            if end <= start:
                end = start + 0.1
            safe_text = " ".join(cue.text.replace("-->", "->").splitlines()).strip()
            if not safe_text:
                continue
            lines.append(str(cue_num))
            lines.append(f"{format_vtt_timestamp(start)} --> {format_vtt_timestamp(end)}")
            lines.append(safe_text)
            lines.append("")
            cue_num += 1

    vtt_path.write_text("\n".join(lines), encoding="utf-8")
    return vtt_path
