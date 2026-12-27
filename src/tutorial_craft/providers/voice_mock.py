"""Deterministic offline mock voice provider (tone cadence + optional macOS say)."""

from __future__ import annotations

import hashlib
import math
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from tutorial_craft.models import VoicePack
from tutorial_craft.providers.base import (
    ProviderError,
    VoiceProvider,
    VoiceResult,
    compute_amplitude_envelope,
    normalize_audio_to_wav,
    write_pcm16_wav,
)
from tutorial_craft.security import (
    SecurityError,
    build_sanitized_subprocess_env,
    validate_audio_file,
)

_SAY_BIN = Path("/usr/bin/say")
_SAFE_VOICE_RE = re.compile(r"^[A-Za-z0-9 _-]{1,64}$")


class MockVoiceProvider(VoiceProvider):
    """Offline voice provider generating modulated speech-cadence WAV or macOS say audio."""

    name = "mock"

    def __init__(self, *, use_macos_say: bool = False) -> None:
        self.use_macos_say = use_macos_say

    def synthesize(
        self,
        text: str,
        voice_pack: VoicePack,
        out_wav: Path,
        *,
        style_prompt: str | None = None,
        fps: int = 30,
        pack_dir: Path | None = None,
    ) -> VoiceResult:
        del style_prompt, pack_dir
        clean_text = text.strip()
        if not clean_text:
            raise ProviderError("Narration text must not be empty")

        sample_rate_hz = voice_pack.sample_rate_hz or 24000
        out_wav.parent.mkdir(parents=True, exist_ok=True)

        if self.use_macos_say and _SAY_BIN.is_file():
            self._synthesize_say(clean_text, voice_pack.voice_name, out_wav, sample_rate_hz)
        else:
            self._synthesize_cadence_tone(clean_text, voice_pack.voice_name, out_wav, sample_rate_hz)

        try:
            validate_audio_file(out_wav)
        except SecurityError as exc:
            raise ProviderError(f"Mock voice provider produced invalid WAV output: {exc}") from exc

        duration_sec, actual_sr, envelope = compute_amplitude_envelope(out_wav, fps=fps)
        return VoiceResult(
            audio_path=out_wav,
            duration_sec=duration_sec,
            sample_rate_hz=actual_sr,
            amplitude_envelope=envelope,
            provider_used="mock",
        )

    def _synthesize_cadence_tone(
        self,
        text: str,
        voice_name: str,
        out_wav: Path,
        sample_rate_hz: int,
    ) -> None:
        words = text.split()
        word_count = max(1, len(words))
        duration_sec = max(1.5, word_count / 2.4)
        total_frames = int(round(duration_sec * sample_rate_hz))

        seed_byte = hashlib.sha256(voice_name.encode("utf-8")).digest()[0]
        base_freq = 145.0 + (seed_byte / 255.0) * 70.0

        # Build per-word rhythmic slots with short inter-word pauses for speech-like envelope
        slot_frames = total_frames / float(word_count)
        samples = bytearray()
        two_pi = 2.0 * math.pi

        for i in range(total_frames):
            t = i / float(sample_rate_hz)
            word_idx = min(word_count - 1, int(i / slot_frames))
            pos_in_slot = (i - word_idx * slot_frames) / slot_frames
            word_text = words[word_idx]

            # Active speech occupies ~78% of each word slot; slight pause at commas/periods
            pause_cutoff = 0.68 if word_text.endswith((".", ",", "!", "?", ";", ":")) else 0.80
            if pos_in_slot >= pause_cutoff:
                env = 0.04
            else:
                phase = pos_in_slot / pause_cutoff
                # Double-syllable modulation inside longer words
                syllables = 2.0 if len(word_text) >= 6 else 1.0
                syllable_env = 0.55 + 0.45 * math.sin(math.pi * ((phase * syllables) % 1.0))
                word_window = math.sin(math.pi * phase)
                env = (0.25 + 0.75 * word_window) * syllable_env

            pitch_shift = 1.0 + 0.04 * math.sin(two_pi * 1.4 * t + word_idx * 0.7)
            f0 = base_freq * pitch_shift
            carrier = (
                0.62 * math.sin(two_pi * f0 * t)
                + 0.25 * math.sin(two_pi * (f0 * 2.0) * t)
                + 0.13 * math.sin(two_pi * (f0 * 3.0) * t)
            )
            sample_val = int(max(-32767, min(32767, round(carrier * env * 14000.0))))
            samples.extend(struct.pack("<h", sample_val))

        write_pcm16_wav(bytes(samples), out_wav, sample_rate_hz=sample_rate_hz, channels=1)

    def _synthesize_say(
        self,
        text: str,
        voice_name: str,
        out_wav: Path,
        sample_rate_hz: int,
    ) -> None:
        if not shutil.which("ffmpeg"):
            raise ProviderError("ffmpeg is required to convert macOS say audio to WAV")

        safe_voice = voice_name.strip() if _SAFE_VOICE_RE.fullmatch(voice_name.strip()) else "Samantha"
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as tf:
            tf.write(text)
            txt_path = Path(tf.name)
        with tempfile.NamedTemporaryFile(suffix=".aiff", delete=False) as af:
            aiff_path = Path(af.name)

        try:
            clean_env = build_sanitized_subprocess_env()
            proc = subprocess.run(
                [
                    str(_SAY_BIN),
                    "-v",
                    safe_voice,
                    "-o",
                    str(aiff_path.resolve()),
                    "-f",
                    str(txt_path.resolve()),
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
                env=clean_env,
                shell=False,
                check=False,
            )
            if proc.returncode != 0 and safe_voice != "Samantha":
                # Fallback to system default voice if named preset voice isn't installed locally
                proc = subprocess.run(
                    [
                        str(_SAY_BIN),
                        "-o",
                        str(aiff_path.resolve()),
                        "-f",
                        str(txt_path.resolve()),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    stdin=subprocess.DEVNULL,
                    env=clean_env,
                    shell=False,
                    check=False,
                )
            if proc.returncode != 0:
                raise ProviderError(f"macOS say failed: {proc.stderr.strip()[:200]}")

            normalize_audio_to_wav(aiff_path, out_wav, sample_rate_hz=sample_rate_hz)
        finally:
            txt_path.unlink(missing_ok=True)
            aiff_path.unlink(missing_ok=True)
