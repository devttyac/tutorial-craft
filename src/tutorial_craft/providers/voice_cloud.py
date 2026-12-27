"""Cloud TTS voice provider supporting ElevenLabs and OpenAI."""

from __future__ import annotations

import json
import os
import tempfile
import urllib.parse
from pathlib import Path
from typing import Literal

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
)
from tutorial_craft.security import (
    SecurityError,
    emit_audit_event,
    validate_audio_file,
    validate_service_url_with_ips,
)

_MAX_AUDIO_HTTP_BYTES = 20 * 1024 * 1024  # 20 MiB

CloudVoiceVendor = Literal["elevenlabs", "openai"]

_VENDOR_CONFIG: dict[CloudVoiceVendor, dict[str, object]] = {
    "elevenlabs": {
        "key_env": "ELEVENLABS_API_KEY",
        "url_env": "ELEVENLABS_API_BASE_URL",
        "default_base_url": "https://api.elevenlabs.io",
        "default_hosts": ("api.elevenlabs.io",),
    },
    "openai": {
        "key_env": "OPENAI_API_KEY",
        "url_env": "OPENAI_API_BASE_URL",
        "default_base_url": "https://api.openai.com",
        "default_hosts": ("api.openai.com",),
    },
}


class CloudVoiceProvider(VoiceProvider):
    """Managed cloud TTS adapter for ElevenLabs and OpenAI."""

    name = "cloud"

    def __init__(
        self,
        vendor: CloudVoiceVendor,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        if vendor not in _VENDOR_CONFIG:
            raise ProviderError(f"Unsupported cloud voice vendor: {vendor!r}")
        self.vendor: CloudVoiceVendor = vendor
        self._explicit_api_key = api_key
        self._explicit_base_url = base_url
        self.timeout_sec = timeout_sec

    def _resolve_credentials(self) -> tuple[str, str, tuple[str, ...]]:
        cfg = _VENDOR_CONFIG[self.vendor]
        key_env = str(cfg["key_env"])
        url_env = str(cfg["url_env"])
        default_base = str(cfg["default_base_url"])
        default_hosts = tuple(cfg["default_hosts"])  # type: ignore[arg-type]

        api_key = (self._explicit_api_key or os.environ.get(key_env, "")).strip()
        if not api_key:
            raise ProviderError(
                f"{self.vendor} voice provider requires {key_env} environment variable"
            )

        raw_base = (
            self._explicit_base_url
            or os.environ.get(url_env)
            or os.environ.get("TUTORIAL_CRAFT_API_BASE_URL")
            or default_base
        )
        try:
            validated_base, pinned_ips = validate_service_url_with_ips(
                raw_base,
                default_https_hosts=default_hosts,
                allow_loopback=True,
                allowed_origins=parse_allowed_origins_env("TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS"),
            )
        except SecurityError as exc:
            raise ProviderError(
                sanitize_error_message(f"Invalid {self.vendor} base URL: {exc}", [api_key])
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
        effective_style = (style_prompt or voice_pack.style_prompt or "").strip()

        call_num = check_and_increment_cloud_call_budget(f"voice:cloud:{self.vendor}")
        emit_audit_event(
            "cloud_voice_synthesis",
            provider="cloud",
            vendor=self.vendor,
            voice_id=voice_pack.id,
            subject_type=voice_pack.consent.subject_type,
            text_length=len(clean_text),
            call_number=call_num,
        )

        if self.vendor == "elevenlabs":
            voice_id = urllib.parse.quote(voice_pack.voice_name, safe="")
            endpoint = f"{base_url}/v1/text-to-speech/{voice_id}"
            payload: dict[str, object] = {
                "text": clean_text,
                "model_id": str(voice_pack.provider_config.get("model_id") or "eleven_multilingual_v2"),
            }
            headers = {
                "Content-Type": "application/json",
                "Accept": "audio/mpeg",
                "xi-api-key": api_key,
            }
            raw_suffix = ".mp3"
        else:
            endpoint = f"{base_url}/v1/audio/speech"
            payload = {
                "model": str(voice_pack.provider_config.get("model") or "gpt-4o-mini-tts"),
                "voice": voice_pack.voice_name,
                "input": clean_text,
                "response_format": "wav",
            }
            if effective_style:
                payload["instructions"] = effective_style
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            }
            raw_suffix = ".wav"

        _, resp_headers, resp_body = http_request_bytes(
            endpoint,
            method="POST",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            timeout=self.timeout_sec,
            max_retries=2,
            max_bytes=_MAX_AUDIO_HTTP_BYTES,
            pinned_ips=pinned_ips,
            secrets_to_redact=[api_key],
            vendor_label=f"{self.vendor}-tts",
        )
        if not resp_body:
            raise ProviderError(f"{self.vendor} TTS returned empty audio payload")

        ctype = resp_headers.get("content-type", "").lower()
        if "wav" in ctype:
            raw_suffix = ".wav"
        elif "mpeg" in ctype or "mp3" in ctype:
            raw_suffix = ".mp3"

        out_wav.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(suffix=raw_suffix, delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            tmp_path.write_bytes(resp_body)
            normalize_audio_to_wav(
                tmp_path,
                out_wav,
                sample_rate_hz=voice_pack.sample_rate_hz or 24000,
            )
        finally:
            tmp_path.unlink(missing_ok=True)

        try:
            validate_audio_file(out_wav)
        except SecurityError as exc:
            raise ProviderError(f"{self.vendor} TTS produced invalid WAV output: {exc}") from exc

        duration_sec, sample_rate_hz, envelope = compute_amplitude_envelope(out_wav, fps=fps)
        return VoiceResult(
            audio_path=out_wav,
            duration_sec=duration_sec,
            sample_rate_hz=sample_rate_hz,
            amplitude_envelope=envelope,
            provider_used=f"cloud:{self.vendor}",
        )
