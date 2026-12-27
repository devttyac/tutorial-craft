"""Base contracts, shared HTTP utilities, amplitude envelope, and provider dispatch."""

from __future__ import annotations

import abc
import http.client
import math
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
import wave
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Sequence

from tutorial_craft.models import AvatarPack, VoicePack
from tutorial_craft.packs.registry import PackError, resolve_avatar_pack, resolve_voice_pack
from tutorial_craft.security import (
    DEFAULT_CLOUD_CALL_LIMIT,
    MAX_VOICE_REF_DURATION_SEC,
    MIN_VOICE_REF_DURATION_SEC,
    NoRedirectHandler,
    SecurityError,
    build_sanitized_subprocess_env,
    safe_resolve_under,
    sha256_file,
    validate_audio_file,
    validate_image_file,
    validate_video_file,
)

if TYPE_CHECKING:
    from tutorial_craft.providers.avatar_bubble import BubbleAvatarProvider  # noqa: F401
    from tutorial_craft.providers.voice_mock import MockVoiceProvider  # noqa: F401

_SECRET_REDACTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{12,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{8,}\b", re.IGNORECASE),
]

TRANSIENT_HTTP_CODES = frozenset({429, 500, 502, 503, 504})
DEFAULT_MAX_HTTP_BYTES = 50 * 1024 * 1024  # 50 MiB
_HTTP_CHUNK_BYTES = 65536

_CLOUD_BUDGET_LOCK = threading.Lock()
_cloud_call_count = 0


class ProviderError(RuntimeError):
    """Sanitized error raised by avatar or voice providers without leaking credentials."""


def reset_cloud_call_budget() -> None:
    """Reset the per-run cloud synthesis invocation counter."""
    global _cloud_call_count
    with _CLOUD_BUDGET_LOCK:
        _cloud_call_count = 0


def check_and_increment_cloud_call_budget(provider_label: str) -> int:
    """Enforce TUTORIAL_CRAFT_MAX_CLOUD_CALLS and increment the active cloud call counter."""
    global _cloud_call_count
    raw_limit = os.environ.get("TUTORIAL_CRAFT_MAX_CLOUD_CALLS")
    if raw_limit is None or not raw_limit.strip():
        limit = DEFAULT_CLOUD_CALL_LIMIT
    else:
        try:
            limit = int(raw_limit.strip())
        except ValueError as exc:
            raise ProviderError(
                f"Invalid TUTORIAL_CRAFT_MAX_CLOUD_CALLS value: {raw_limit!r}"
            ) from exc

    if limit <= 0:
        raise ProviderError(
            f"Cloud synthesis disabled for {provider_label}: "
            f"TUTORIAL_CRAFT_MAX_CLOUD_CALLS={limit}"
        )

    with _CLOUD_BUDGET_LOCK:
        if _cloud_call_count >= limit:
            raise ProviderError(
                f"Cloud synthesis circuit breaker tripped for {provider_label}: "
                f"limit of {limit} calls reached"
            )
        _cloud_call_count += 1
        return _cloud_call_count


def sanitize_error_message(message: str, secrets: Sequence[str] = ()) -> str:
    """Redact known secrets and token-like substrings from provider error messages."""
    cleaned = str(message)
    for secret in secrets:
        if secret and len(secret) >= 4:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    for pat in _SECRET_REDACTION_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned


@dataclass(frozen=True)
class AvatarResult:
    mode: Literal["bubble", "video"]
    asset_path: Path
    media_type: Literal["image", "video"]
    duration_sec: float | None = None


@dataclass(frozen=True)
class VoiceResult:
    audio_path: Path
    duration_sec: float
    sample_rate_hz: int
    amplitude_envelope: list[float]
    provider_used: str


class AvatarProvider(abc.ABC):
    """Abstract base class for presenter visual/avatar rendering adapters."""

    name: str

    @abc.abstractmethod
    def prepare_presenter(
        self,
        avatar_pack: AvatarPack,
        audio_path: Path,
        out_dir: Path,
        *,
        duration_sec: float,
        pack_dir: Path | None = None,
    ) -> AvatarResult:
        """Prepare an avatar asset or lip-synced presenter video for a scene."""


class VoiceProvider(abc.ABC):
    """Abstract base class for narration voice synthesis adapters."""

    name: str

    @abc.abstractmethod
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
        """Synthesize narration audio as a WAV file and compute its amplitude envelope."""


def compute_amplitude_envelope(
    wav_path: Path,
    fps: int = 30,
) -> tuple[float, int, list[float]]:
    """Compute normalized [0.0..1.0] RMS amplitude envelope per video frame from a PCM WAV."""
    if fps <= 0:
        raise ProviderError(f"fps must be positive, got {fps}")
    if not wav_path.is_file():
        raise ProviderError(f"WAV file does not exist: {wav_path}")

    try:
        with wave.open(str(wav_path), "rb") as wf:
            nchannels = wf.getnchannels()
            sampwidth = wf.getsampwidth()
            framerate = wf.getframerate()
            nframes = wf.getnframes()
            raw = wf.readframes(nframes)
    except (wave.Error, OSError) as exc:
        raise ProviderError(f"Failed to read WAV file {wav_path.name}: {exc}") from exc

    if nchannels <= 0 or framerate <= 0 or nframes <= 0:
        raise ProviderError(f"Invalid or empty WAV audio stream in {wav_path.name}")
    if sampwidth not in {1, 2, 3, 4}:
        raise ProviderError(f"Unsupported WAV sample width: {sampwidth} bytes")

    duration_sec = nframes / float(framerate)
    total_samples = nframes * nchannels

    if sampwidth == 1:
        unpacked = struct.unpack(f"<{total_samples}B", raw[:total_samples])
        mono = _to_mono_normalized(unpacked, nchannels, offset=128.0, scale=128.0)
    elif sampwidth == 2:
        unpacked = struct.unpack(f"<{total_samples}h", raw[: total_samples * 2])
        mono = _to_mono_normalized(unpacked, nchannels, offset=0.0, scale=32768.0)
    elif sampwidth == 3:
        vals: list[float] = []
        limit = total_samples * 3
        for idx in range(0, limit, 3):
            b0 = raw[idx]
            b1 = raw[idx + 1]
            b2 = raw[idx + 2]
            signed = b0 | (b1 << 8) | (b2 << 16)
            if signed & 0x800000:
                signed -= 0x1000000
            vals.append(signed / 8388608.0)
        mono = _collapse_channels(vals, nchannels)
    else:
        unpacked = struct.unpack(f"<{total_samples}i", raw[: total_samples * 4])
        mono = _to_mono_normalized(unpacked, nchannels, offset=0.0, scale=2147483648.0)

    num_buckets = max(1, int(round(duration_sec * fps)))
    rms_values: list[float] = []
    for bucket in range(num_buckets):
        start_idx = int(bucket * nframes / num_buckets)
        end_idx = int((bucket + 1) * nframes / num_buckets)
        if end_idx <= start_idx:
            end_idx = min(nframes, start_idx + 1)
        window = mono[start_idx:end_idx]
        if not window:
            rms_values.append(0.0)
            continue
        sq_sum = sum(sample * sample for sample in window)
        rms_values.append(math.sqrt(sq_sum / len(window)))

    peak = max(rms_values) if rms_values else 0.0
    if peak <= 1e-12:
        envelope = [0.0] * num_buckets
    else:
        envelope = [round(min(1.0, max(0.0, val / peak)), 4) for val in rms_values]

    return duration_sec, framerate, envelope


def _to_mono_normalized(
    samples: Sequence[int],
    nchannels: int,
    *,
    offset: float,
    scale: float,
) -> list[float]:
    if nchannels == 1:
        return [(s - offset) / scale for s in samples]
    mono: list[float] = []
    for i in range(0, len(samples), nchannels):
        acc = 0.0
        for ch in range(nchannels):
            acc += (samples[i + ch] - offset) / scale
        mono.append(acc / nchannels)
    return mono


def _collapse_channels(samples: Sequence[float], nchannels: int) -> list[float]:
    if nchannels == 1:
        return list(samples)
    mono: list[float] = []
    for i in range(0, len(samples), nchannels):
        mono.append(sum(samples[i : i + nchannels]) / nchannels)
    return mono


def resample_envelope(envelope: Sequence[float], target_len: int) -> list[float]:
    """Deterministically resample an amplitude envelope to target_len frames."""
    if target_len <= 0:
        return []
    if not envelope:
        return [0.0] * target_len
    if len(envelope) == target_len:
        return [round(min(1.0, max(0.0, float(v))), 4) for v in envelope]
    src_len = len(envelope)
    out: list[float] = []
    for i in range(target_len):
        idx = min(src_len - 1, int(i * src_len / target_len))
        out.append(round(min(1.0, max(0.0, float(envelope[idx]))), 4))
    return out


def _connect_pinned_ips(
    pinned_ips: Sequence[str],
    port: int,
    timeout: Any,
    source_address: tuple[str, int] | None,
) -> socket.socket:
    last_exc: OSError | None = None
    for ip in pinned_ips:
        sock: socket.socket | None = None
        try:
            infos = socket.getaddrinfo(
                ip,
                port,
                0,
                socket.SOCK_STREAM,
                0,
                socket.AI_NUMERICHOST,
            )
            for af, socktype, proto, _, sa in infos:
                try:
                    sock = socket.socket(af, socktype, proto)
                    if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                        sock.settimeout(timeout)
                    if source_address:
                        sock.bind(source_address)
                    sock.connect(sa)
                    return sock
                except OSError as exc:
                    last_exc = exc
                    if sock is not None:
                        sock.close()
                        sock = None
        except OSError as exc:
            last_exc = exc
    if last_exc is not None:
        raise last_exc
    raise OSError("No pinned IP addresses available")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: tuple[str, int] | None = None,
        blocksize: int = 8192,
        *,
        pinned_ips: Sequence[str],
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            blocksize=blocksize,
        )
        self._pinned_ips = tuple(pinned_ips)

    def connect(self) -> None:
        if self._tunnel_host:
            raise SecurityError("HTTP tunneling is not supported with pinned IP connections")
        self.sock = _connect_pinned_ips(
            self._pinned_ips,
            self.port,
            self.timeout,
            self.source_address,
        )
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: tuple[str, int] | None = None,
        context: Any = None,
        blocksize: int = 8192,
        pinned_ips: Sequence[str],
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
            blocksize=blocksize,
        )
        self._pinned_ips = tuple(pinned_ips)

    def connect(self) -> None:
        if self._tunnel_host:
            raise SecurityError("HTTPS tunneling is not supported with pinned IP connections")
        raw_sock = _connect_pinned_ips(
            self._pinned_ips,
            self.port,
            self.timeout,
            self.source_address,
        )
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ips: Sequence[str], debuglevel: int = 0) -> None:
        super().__init__(debuglevel=debuglevel)
        self._pinned_ips = tuple(pinned_ips)

    def http_open(self, req: urllib.request.Request) -> Any:
        def _conn_factory(host: str, **kwargs: Any) -> _PinnedHTTPConnection:
            return _PinnedHTTPConnection(host, pinned_ips=self._pinned_ips, **kwargs)

        return self.do_open(_conn_factory, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(
        self,
        pinned_ips: Sequence[str],
        debuglevel: int = 0,
        context: Any = None,
        check_hostname: bool | None = None,
    ) -> None:
        super().__init__(debuglevel=debuglevel, context=context, check_hostname=check_hostname)
        self._pinned_ips = tuple(pinned_ips)

    def https_open(self, req: urllib.request.Request) -> Any:
        def _conn_factory(host: str, **kwargs: Any) -> _PinnedHTTPSConnection:
            return _PinnedHTTPSConnection(host, pinned_ips=self._pinned_ips, **kwargs)

        return self.do_open(_conn_factory, req, context=self._context)


def http_request_bytes(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
    max_retries: int = 2,
    max_bytes: int = DEFAULT_MAX_HTTP_BYTES,
    pinned_ips: Sequence[str] | None = None,
    secrets_to_redact: Sequence[str] = (),
    vendor_label: str = "upstream",
) -> tuple[int, dict[str, str], bytes]:
    """Execute a bounded HTTP/HTTPS request with NoRedirectHandler, IP pinning, and retries."""
    if max_bytes <= 0:
        raise ProviderError("max_bytes must be positive")
    if max_retries > 2:
        max_retries = 2
    req_headers = dict(headers or {})
    handlers: list[urllib.request.BaseHandler] = [NoRedirectHandler()]
    if pinned_ips:
        handlers.append(_PinnedHTTPHandler(pinned_ips))
        handlers.append(_PinnedHTTPSHandler(pinned_ips))
    opener = urllib.request.build_opener(*handlers)
    last_exc: Exception | None = None

    for attempt in range(max_retries + 1):
        req = urllib.request.Request(url=url, data=data, headers=req_headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200))
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw_cl = resp_headers.get("content-length")
                if raw_cl is not None and raw_cl.strip():
                    try:
                        declared_len = int(raw_cl.strip())
                    except ValueError:
                        declared_len = None
                    if declared_len is not None and declared_len > max_bytes:
                        raise ProviderError(
                            sanitize_error_message(
                                f"{vendor_label} response Content-Length ({declared_len}) exceeds limit ({max_bytes} bytes)",
                                secrets_to_redact,
                            )
                        )

                chunks: list[bytes] = []
                total_bytes = 0
                while True:
                    chunk = resp.read(_HTTP_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise ProviderError(
                            sanitize_error_message(
                                f"{vendor_label} response body exceeded limit ({max_bytes} bytes)",
                                secrets_to_redact,
                            )
                        )
                    chunks.append(chunk)
                return status, resp_headers, b"".join(chunks)
        except (SecurityError, ProviderError):
            raise
        except urllib.error.HTTPError as exc:
            last_exc = exc
            code = int(exc.code)
            if code in TRANSIENT_HTTP_CODES and attempt < max_retries:
                time.sleep(min(2.0, 0.5 * (2**attempt)))
                continue
            raise ProviderError(
                sanitize_error_message(
                    f"{vendor_label} request failed with HTTP {code}",
                    secrets_to_redact,
                )
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt < max_retries:
                time.sleep(min(2.0, 0.5 * (2**attempt)))
                continue
            raise ProviderError(
                sanitize_error_message(
                    f"{vendor_label} request failed ({type(exc).__name__}): {exc}",
                    secrets_to_redact,
                )
            ) from None

    raise ProviderError(
        sanitize_error_message(
            f"{vendor_label} request failed after retries: {last_exc}",
            secrets_to_redact,
        )
    )


def parse_allowed_origins_env(env_var: str) -> list[str] | None:
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        return None
    entries = [item.strip() for item in raw.split(",") if item.strip()]
    return entries or None


def parse_service_allowed_origins_env() -> list[str] | None:
    """Resolve canonical TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS with WORKER fallback."""
    canonical = parse_allowed_origins_env("TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS")
    if canonical is not None:
        return canonical
    return parse_allowed_origins_env("TUTORIAL_CRAFT_ALLOWED_WORKER_ORIGINS")


def resolve_avatar_asset(avatar_pack: AvatarPack, pack_dir: Path | None = None) -> Path:
    """Resolve, confinement-check, SHA-256-verify, and media-validate an AvatarPack asset."""
    try:
        if pack_dir is not None:
            asset_path = safe_resolve_under(pack_dir, avatar_pack.asset_path, must_exist=True)
        else:
            resolved = resolve_avatar_pack(avatar_pack.id)
            asset_path = resolved.asset_path
    except (PackError, SecurityError) as exc:
        raise ProviderError(f"Failed to resolve avatar asset for {avatar_pack.id!r}: {exc}") from exc

    actual_sha = sha256_file(asset_path)
    if actual_sha != avatar_pack.asset_sha256:
        raise ProviderError(
            f"SHA-256 mismatch for avatar asset {avatar_pack.id!r}: "
            f"expected {avatar_pack.asset_sha256}, got {actual_sha}"
        )

    try:
        if avatar_pack.media_type == "image":
            validate_image_file(asset_path)
        else:
            validate_video_file(asset_path)
    except SecurityError as exc:
        raise ProviderError(f"Invalid avatar asset for {avatar_pack.id!r}: {exc}") from exc

    return asset_path


def resolve_voice_reference(voice_pack: VoicePack, pack_dir: Path | None = None) -> Path | None:
    """Resolve and validate an optional 5-30s zero-shot voice cloning reference audio clip."""
    if voice_pack.reference_audio_path is None:
        return None
    try:
        if pack_dir is not None:
            ref_path = safe_resolve_under(
                pack_dir, voice_pack.reference_audio_path, must_exist=True
            )
        else:
            resolved = resolve_voice_pack(voice_pack.id)
            ref_path = resolved.reference_audio_path
            if ref_path is None:
                raise ProviderError(f"Voice pack {voice_pack.id!r} missing reference audio path")
    except (PackError, SecurityError) as exc:
        raise ProviderError(
            f"Failed to resolve voice reference audio for {voice_pack.id!r}: {exc}"
        ) from exc

    actual_sha = sha256_file(ref_path)
    if voice_pack.reference_audio_sha256 and actual_sha != voice_pack.reference_audio_sha256:
        raise ProviderError(
            f"SHA-256 mismatch for voice reference audio {voice_pack.id!r}"
        )

    try:
        validate_audio_file(
            ref_path,
            min_duration_sec=MIN_VOICE_REF_DURATION_SEC,
            max_duration_sec=MAX_VOICE_REF_DURATION_SEC,
        )
    except SecurityError as exc:
        raise ProviderError(f"Invalid voice reference audio for {voice_pack.id!r}: {exc}") from exc

    return ref_path


def normalize_audio_to_wav(
    src_audio: Path,
    dst_wav: Path,
    *,
    sample_rate_hz: int = 24000,
) -> Path:
    """Convert an arbitrary valid audio file to mono 16-bit PCM WAV using ffmpeg."""
    if os.path.islink(src_audio) or not src_audio.is_file():
        raise ProviderError(f"Audio source must be a regular non-symlink file: {src_audio}")
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        raise ProviderError("ffmpeg executable not found in PATH")

    dst_wav.parent.mkdir(parents=True, exist_ok=True)
    src_resolved = src_audio.resolve(strict=True)
    dst_resolved = dst_wav.resolve()
    cmd = [
        ffmpeg_bin,
        "-y",
        "-protocol_whitelist",
        "file,pipe",
        "-i",
        str(src_resolved),
        "-ar",
        str(sample_rate_hz),
        "-ac",
        "1",
        "-c:a",
        "pcm_s16le",
        str(dst_resolved),
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
        env=build_sanitized_subprocess_env(),
        check=False,
    )
    if proc.returncode != 0:
        raise ProviderError(
            f"ffmpeg audio normalization failed: {proc.stderr.strip()[:240]}"
        )
    try:
        validate_audio_file(dst_resolved)
    except SecurityError as exc:
        raise ProviderError(f"Normalized WAV failed validation: {exc}") from exc
    return dst_resolved


def write_pcm16_wav(
    pcm_bytes: bytes,
    dst_wav: Path,
    *,
    sample_rate_hz: int = 24000,
    channels: int = 1,
) -> Path:
    """Write raw little-endian 16-bit PCM bytes into a standard WAV container."""
    dst_wav.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(dst_wav), "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate_hz)
        wf.writeframes(pcm_bytes)
    return dst_wav


def build_multipart_form_data(
    fields: dict[str, str],
    files: Sequence[tuple[str, str, str, bytes]],
) -> tuple[str, bytes]:
    """Encode multipart/form-data payload with field values and binary file parts."""
    boundary = f"----TutorialCraftBoundary{secrets.token_hex(16)}"
    chunks: list[bytes] = []
    for name, value in fields.items():
        safe_name = name.replace('"', "")
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{safe_name}"\r\n\r\n'
                f"{value}\r\n"
            ).encode("utf-8")
        )
    for field_name, filename, content_type, data in files:
        safe_field = field_name.replace('"', "")
        safe_file = Path(filename).name.replace('"', "")
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{safe_field}"; filename="{safe_file}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n"
            ).encode("utf-8")
        )
        chunks.append(data)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


def get_avatar_provider(
    name: str = "auto",
    pack: AvatarPack | None = None,
) -> AvatarProvider:
    """Resolve an AvatarProvider instance according to SPEC §3.2 dispatch rules."""
    from tutorial_craft.providers.avatar_bubble import BubbleAvatarProvider
    from tutorial_craft.providers.avatar_cloud import CloudAvatarProvider
    from tutorial_craft.providers.avatar_http_worker import HttpWorkerAvatarProvider

    choice = (name or "auto").strip().lower()
    if choice == "auto":
        if pack is None:
            raise ProviderError("Cannot dispatch 'auto' avatar provider without an AvatarPack")
        choice = pack.provider

    if choice == "bubble":
        return BubbleAvatarProvider()

    if choice == "cloud":
        vendor = (pack.provider_config.get("vendor") if pack is not None else None) or ""
        if vendor not in {"hedra", "heygen"}:
            raise ProviderError(
                "Cloud avatar provider requires AvatarPack.provider_config['vendor'] in {'hedra', 'heygen'}"
            )
        provider = CloudAvatarProvider(vendor=vendor)
        provider.validate_config()
        return provider

    if choice in {"hedra", "heygen"}:
        provider = CloudAvatarProvider(vendor=choice)
        provider.validate_config()
        return provider

    if choice == "http_worker":
        worker = HttpWorkerAvatarProvider()
        worker.validate_config()
        return worker

    raise ProviderError(f"Unsupported avatar provider: {name!r}")


def get_voice_provider(
    name: str = "auto",
    pack: VoicePack | None = None,
    *,
    use_macos_say: bool = False,
) -> VoiceProvider:
    """Resolve a VoiceProvider instance according to SPEC §3.2 dispatch rules."""
    from tutorial_craft.providers.voice_cloud import CloudVoiceProvider
    from tutorial_craft.providers.voice_gemini import GeminiVoiceProvider
    from tutorial_craft.providers.voice_local import LocalVoiceProvider
    from tutorial_craft.providers.voice_mock import MockVoiceProvider

    choice = (name or "auto").strip().lower()
    if choice == "auto":
        if pack is None:
            raise ProviderError("Cannot dispatch 'auto' voice provider without a VoicePack")
        choice = pack.provider

    if choice == "mock":
        return MockVoiceProvider(use_macos_say=use_macos_say)

    if choice == "gemini":
        provider = GeminiVoiceProvider()
        provider.validate_config()
        return provider

    if choice == "local":
        local_provider = LocalVoiceProvider()
        local_provider.validate_config()
        return local_provider

    if choice == "cloud":
        vendor = (pack.provider_config.get("vendor") if pack is not None else None) or ""
        if vendor not in {"elevenlabs", "openai"}:
            raise ProviderError(
                "Cloud voice provider requires VoicePack.provider_config['vendor'] in {'elevenlabs', 'openai'}"
            )
        cloud_provider = CloudVoiceProvider(vendor=vendor)
        cloud_provider.validate_config()
        return cloud_provider

    if choice in {"elevenlabs", "openai"}:
        cloud_provider = CloudVoiceProvider(vendor=choice)
        cloud_provider.validate_config()
        return cloud_provider

    raise ProviderError(f"Unsupported voice provider: {name!r}")
