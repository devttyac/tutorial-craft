"""Apple Silicon local TTS & zero-shot voice cloning provider."""

from __future__ import annotations

import json
import mimetypes
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from tutorial_craft.models import VoicePack
from tutorial_craft.providers.base import (
    ProviderError,
    VoiceProvider,
    VoiceResult,
    build_multipart_form_data,
    compute_amplitude_envelope,
    http_request_bytes,
    normalize_audio_to_wav,
    parse_service_allowed_origins_env,
    resolve_voice_reference,
    sanitize_error_message,
)
from tutorial_craft.security import (
    SecurityError,
    build_sanitized_subprocess_env,
    validate_audio_file,
    validate_service_url_with_ips,
)

ALLOWED_LOCAL_TTS_CMDS = frozenset({"kokoro", "chatterbox", "f5-tts"})
_MAX_LOCAL_AUDIO_BYTES = 20 * 1024 * 1024  # 20 MiB


class LocalVoiceProvider(VoiceProvider):
    """Local TTS adapter supporting HTTP bridge or allowlisted local CLI (kokoro/chatterbox/f5-tts)."""

    name = "local"

    def __init__(
        self,
        *,
        local_url: str | None = None,
        local_cmd: str | None = None,
        timeout_sec: float = 60.0,
    ) -> None:
        self._explicit_url = local_url
        self._explicit_cmd = local_cmd
        self.timeout_sec = timeout_sec

    def _resolve_backend(self) -> tuple[str, str, tuple[str, ...]]:
        raw_url = (
            self._explicit_url
            or os.environ.get("TUTORIAL_CRAFT_LOCAL_TTS_URL")
            or ""
        ).strip()
        if raw_url:
            auth_token = os.environ.get("TUTORIAL_CRAFT_LOCAL_TTS_AUTH_TOKEN", "").strip()
            secrets_list = [auth_token] if auth_token else ()
            allowed_origins = parse_service_allowed_origins_env()
            try:
                validated_url, pinned_ips = validate_service_url_with_ips(
                    raw_url,
                    default_https_hosts=(),
                    allow_loopback=True,
                    allowed_origins=allowed_origins,
                )
            except SecurityError as exc:
                raise ProviderError(
                    sanitize_error_message(
                        f"Invalid TUTORIAL_CRAFT_LOCAL_TTS_URL: {exc}",
                        secrets_list,
                    )
                ) from exc
            return "http", validated_url, pinned_ips

        raw_cmd = (
            self._explicit_cmd
            or os.environ.get("TUTORIAL_CRAFT_LOCAL_TTS_CMD")
            or ""
        ).strip()
        if raw_cmd:
            if raw_cmd not in ALLOWED_LOCAL_TTS_CMDS:
                raise ProviderError(
                    f"Disallowed TUTORIAL_CRAFT_LOCAL_TTS_CMD {raw_cmd!r}; "
                    f"must be one of {sorted(ALLOWED_LOCAL_TTS_CMDS)}"
                )
            exe = shutil.which(raw_cmd)
            if not exe:
                raise ProviderError(
                    f"Configured local TTS CLI {raw_cmd!r} was not found in PATH"
                )
            return "cli", exe, ()

        raise ProviderError(
            "Local voice provider requires TUTORIAL_CRAFT_LOCAL_TTS_URL or "
            "TUTORIAL_CRAFT_LOCAL_TTS_CMD (kokoro, chatterbox, f5-tts)"
        )

    def validate_config(self) -> None:
        self._resolve_backend()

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
        clean_text = text.strip()
        if not clean_text:
            raise ProviderError("Narration text must not be empty")

        mode, target, pinned_ips = self._resolve_backend()
        ref_audio = resolve_voice_reference(voice_pack, pack_dir=pack_dir)
        effective_style = (style_prompt or voice_pack.style_prompt or "").strip()
        target_sr = voice_pack.sample_rate_hz or 24000

        out_wav.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
            raw_out = Path(tmp.name)

        try:
            if mode == "http":
                self._synthesize_http(
                    target,
                    pinned_ips=pinned_ips,
                    text=clean_text,
                    voice_pack=voice_pack,
                    style_prompt=effective_style,
                    ref_audio=ref_audio,
                    raw_out=raw_out,
                )
            else:
                self._synthesize_cli(
                    target,
                    text=clean_text,
                    voice_pack=voice_pack,
                    style_prompt=effective_style,
                    ref_audio=ref_audio,
                    raw_out=raw_out,
                )

            normalize_audio_to_wav(raw_out, out_wav, sample_rate_hz=target_sr)
        finally:
            raw_out.unlink(missing_ok=True)

        try:
            validate_audio_file(out_wav)
        except SecurityError as exc:
            raise ProviderError(f"Local TTS produced invalid WAV output: {exc}") from exc

        duration_sec, sample_rate_hz, envelope = compute_amplitude_envelope(out_wav, fps=fps)
        return VoiceResult(
            audio_path=out_wav,
            duration_sec=duration_sec,
            sample_rate_hz=sample_rate_hz,
            amplitude_envelope=envelope,
            provider_used="local",
        )

    def _synthesize_http(
        self,
        base_url: str,
        *,
        pinned_ips: tuple[str, ...] = (),
        text: str,
        voice_pack: VoicePack,
        style_prompt: str,
        ref_audio: Path | None,
        raw_out: Path,
    ) -> None:
        auth_token = os.environ.get("TUTORIAL_CRAFT_LOCAL_TTS_AUTH_TOKEN", "").strip()
        secrets_list = [auth_token] if auth_token else ()

        if ref_audio is not None:
            ref_mime = mimetypes.guess_type(ref_audio.name)[0] or "audio/wav"
            fields = {
                "text": text,
                "voice_name": voice_pack.voice_name,
                "sample_rate_hz": str(voice_pack.sample_rate_hz),
            }
            if style_prompt:
                fields["style_prompt"] = style_prompt
            content_type, body = build_multipart_form_data(
                fields=fields,
                files=[("reference_audio", ref_audio.name, ref_mime, ref_audio.read_bytes())],
            )
            headers = {"Content-Type": content_type}
        else:
            payload: dict[str, object] = {
                "text": text,
                "voice_name": voice_pack.voice_name,
                "sample_rate_hz": voice_pack.sample_rate_hz,
            }
            if style_prompt:
                payload["style_prompt"] = style_prompt
            body = json.dumps(payload).encode("utf-8")
            headers = {"Content-Type": "application/json"}

        if auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"

        _, _, resp_body = http_request_bytes(
            f"{base_url}/synthesize",
            method="POST",
            data=body,
            headers=headers,
            timeout=self.timeout_sec,
            max_retries=2,
            max_bytes=_MAX_LOCAL_AUDIO_BYTES,
            pinned_ips=pinned_ips,
            secrets_to_redact=secrets_list,
            vendor_label="local-tts",
        )
        if not resp_body:
            raise ProviderError("Local TTS HTTP bridge returned empty audio response")
        raw_out.write_bytes(resp_body)

    def _synthesize_cli(
        self,
        exe_path: str,
        *,
        text: str,
        voice_pack: VoicePack,
        style_prompt: str,
        ref_audio: Path | None,
        raw_out: Path,
    ) -> None:
        if voice_pack.voice_name.lstrip().startswith("-"):
            raise ProviderError("voice_name must not start with '-'")
        if style_prompt and style_prompt.lstrip().startswith("-"):
            raise ProviderError("style_prompt must not start with '-'")
        safe_text = f" {text}" if text.startswith("-") else text

        cmd = [
            exe_path,
            "--text",
            safe_text,
            "--voice",
            voice_pack.voice_name,
            "--output",
            str(raw_out.resolve()),
        ]
        if style_prompt:
            cmd.extend(["--style", style_prompt])
        if ref_audio is not None:
            cmd.extend(["--ref-audio", str(ref_audio.resolve(strict=True))])

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=self.timeout_sec,
            stdin=subprocess.DEVNULL,
            env=build_sanitized_subprocess_env(),
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            raise ProviderError(
                f"Local TTS CLI failed (exit {proc.returncode}): {proc.stderr.strip()[:240]}"
            )
        if not raw_out.is_file() or raw_out.stat().st_size == 0:
            raise ProviderError("Local TTS CLI exited cleanly without writing output audio")
