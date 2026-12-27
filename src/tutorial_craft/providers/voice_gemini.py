"""Gemini TTS voice provider."""

from __future__ import annotations

import base64
import json
import os
import re
import tempfile
import urllib.parse
from pathlib import Path

from tutorial_craft.models import VoicePack
from tutorial_craft.providers.base import (
    ProviderError,
    VoiceProvider,
    VoiceResult,
    check_and_increment_cloud_call_budget,
    compute_amplitude_envelope,
    http_request_bytes,
    normalize_audio_to_wav,
    parse_allowed_origins_env,
    sanitize_error_message,
    write_pcm16_wav,
)
from tutorial_craft.security import (
    SecurityError,
    emit_audit_event,
    validate_audio_file,
    validate_service_url_with_ips,
)

_RATE_RE = re.compile(r"rate=(\d+)", re.IGNORECASE)
_MAX_GEMINI_AUDIO_JSON_BYTES = 30 * 1024 * 1024  # 30 MiB
_MIN_PCM_RATE_HZ = 8000
_MAX_PCM_RATE_HZ = 192000


class GeminiVoiceProvider(VoiceProvider):
    """Synthesizes narration via Google Gemini TTS REST API."""

    name = "gemini"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        self._explicit_api_key = api_key
        self._explicit_base_url = base_url
        self.timeout_sec = timeout_sec

    def _resolve_credentials(self) -> tuple[str, str, tuple[str, ...]]:
        api_key = (self._explicit_api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
        if not api_key:
            raise ProviderError("Gemini voice provider requires GEMINI_API_KEY environment variable")

        raw_base = (
            self._explicit_base_url
            or os.environ.get("GEMINI_API_BASE_URL")
            or os.environ.get("TUTORIAL_CRAFT_API_BASE_URL")
            or "https://generativelanguage.googleapis.com"
        )
        try:
            validated_base, pinned_ips = validate_service_url_with_ips(
                raw_base,
                default_https_hosts=("generativelanguage.googleapis.com",),
                allow_loopback=True,
                allowed_origins=parse_allowed_origins_env("TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS"),
            )
        except SecurityError as exc:
            raise ProviderError(
                sanitize_error_message(f"Invalid Gemini base URL: {exc}", [api_key])
            ) from exc
        return api_key, validated_base, pinned_ips

    def validate_config(self) -> None:
        self._resolve_credentials()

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
        del pack_dir
        clean_text = text.strip()
        if not clean_text:
            raise ProviderError("Narration text must not be empty")

        api_key, base_url, pinned_ips = self._resolve_credentials()
        model = str(voice_pack.provider_config.get("model") or "gemini-2.5-flash-preview-tts")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", model):
            raise ProviderError(f"Invalid Gemini model identifier: {model!r}")

        call_num = check_and_increment_cloud_call_budget("voice:gemini")
        emit_audit_event(
            "cloud_voice_synthesis",
            provider="gemini",
            vendor="gemini",
            voice_id=voice_pack.id,
            model=model,
            subject_type=voice_pack.consent.subject_type,
            text_length=len(clean_text),
            call_number=call_num,
        )

        effective_style = (style_prompt or voice_pack.style_prompt or "").strip()
        prompt_text = f"Speak in a {effective_style} tone: {clean_text}" if effective_style else clean_text

        request_payload = {
            "contents": [{"parts": [{"text": prompt_text}]}],
            "generationConfig": {
                "responseModalities": ["AUDIO"],
                "speechConfig": {
                    "voiceConfig": {
                        "prebuiltVoiceConfig": {
                            "voiceName": voice_pack.voice_name,
                        }
                    }
                },
            },
        }
        endpoint = f"{base_url}/v1beta/models/{urllib.parse.quote(model, safe='')}:generateContent"
        _, _, resp_body = http_request_bytes(
            endpoint,
            method="POST",
            data=json.dumps(request_payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": api_key,
            },
            timeout=self.timeout_sec,
            max_retries=2,
            max_bytes=_MAX_GEMINI_AUDIO_JSON_BYTES,
            pinned_ips=pinned_ips,
            secrets_to_redact=[api_key],
            vendor_label="gemini-tts",
        )

        try:
            parsed = json.loads(resp_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderError(
                sanitize_error_message(f"Invalid JSON from Gemini TTS: {exc}", [api_key])
            ) from exc

        inline_data = _extract_inline_audio(parsed)
        if inline_data is None:
            raise ProviderError("Gemini TTS response missing inline audio data")

        b64_data, mime_type = inline_data
        try:
            audio_bytes = base64.b64decode(b64_data, validate=True)
        except Exception as exc:
            raise ProviderError(f"Invalid base64 audio from Gemini TTS: {exc}") from exc
        if not audio_bytes:
            raise ProviderError("Gemini TTS returned empty audio payload")

        target_sr = voice_pack.sample_rate_hz or 24000
        mime_lower = mime_type.lower()
        out_wav.parent.mkdir(parents=True, exist_ok=True)

        if "audio/l16" in mime_lower or "audio/pcm" in mime_lower:
            rate_match = _RATE_RE.search(mime_lower)
            src_rate = int(rate_match.group(1)) if rate_match else 24000
            if not (_MIN_PCM_RATE_HZ <= src_rate <= _MAX_PCM_RATE_HZ):
                raise ProviderError(
                    f"Gemini TTS returned out-of-bounds PCM sample rate: {src_rate} Hz"
                )
            if src_rate == target_sr:
                write_pcm16_wav(audio_bytes, out_wav, sample_rate_hz=src_rate, channels=1)
            else:
                with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
                    tmp_path = Path(tmp.name)
                try:
                    write_pcm16_wav(audio_bytes, tmp_path, sample_rate_hz=src_rate, channels=1)
                    normalize_audio_to_wav(tmp_path, out_wav, sample_rate_hz=target_sr)
                finally:
                    tmp_path.unlink(missing_ok=True)
        else:
            ext = ".wav" if "wav" in mime_lower else ".mp3" if "mpeg" in mime_lower or "mp3" in mime_lower else ".bin"
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
                tmp_path = Path(tmp.name)
            try:
                tmp_path.write_bytes(audio_bytes)
                normalize_audio_to_wav(tmp_path, out_wav, sample_rate_hz=target_sr)
            finally:
                tmp_path.unlink(missing_ok=True)

        try:
            validate_audio_file(out_wav)
        except SecurityError as exc:
            raise ProviderError(f"Gemini TTS produced invalid WAV output: {exc}") from exc

        duration_sec, sample_rate_hz, envelope = compute_amplitude_envelope(out_wav, fps=fps)
        return VoiceResult(
            audio_path=out_wav,
            duration_sec=duration_sec,
            sample_rate_hz=sample_rate_hz,
            amplitude_envelope=envelope,
            provider_used="gemini",
        )


def _extract_inline_audio(payload: object) -> tuple[str, str] | None:
    if not isinstance(payload, dict):
        return None
    candidates = payload.get("candidates")
    if not isinstance(candidates, list):
        return None
    for cand in candidates:
        if not isinstance(cand, dict):
            continue
        content = cand.get("content")
        if not isinstance(content, dict):
            continue
        parts = content.get("parts")
        if not isinstance(parts, list):
            continue
        for part in parts:
            if not isinstance(part, dict):
                continue
            inline = part.get("inlineData") or part.get("inline_data")
            if isinstance(inline, dict) and isinstance(inline.get("data"), str):
                mime = str(inline.get("mimeType") or inline.get("mime_type") or "audio/L16;rate=24000")
                return inline["data"], mime
    return None
