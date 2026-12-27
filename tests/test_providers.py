"""Tests for AvatarProvider & VoiceProvider contracts, retries, SSRF checks, and redaction."""

from __future__ import annotations

import base64
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import make_clean_png, make_mp3, make_mp4, make_pcm_wav
from tutorial_craft.models import AvatarPack, ConsentAttestation, VoicePack
from tutorial_craft.providers import (
    BubbleAvatarProvider,
    CloudAvatarProvider,
    CloudVoiceProvider,
    GeminiVoiceProvider,
    HttpWorkerAvatarProvider,
    LocalVoiceProvider,
    MockVoiceProvider,
    ProviderError,
    get_avatar_provider,
    get_voice_provider,
)
from tutorial_craft.security import sha256_file


def _consent() -> ConsentAttestation:
    return ConsentAttestation(
        consent_attested=True,
        subject_type="synthetic",
        source_note="Test provider pack",
    )


def _make_avatar_pack(tmp_path: Path, provider: str = "bubble", **cfg: Any) -> tuple[AvatarPack, Path]:
    pack_dir = tmp_path / "avatar_pack"
    pack_dir.mkdir(parents=True, exist_ok=True)
    png = make_clean_png(pack_dir / "portrait.png")
    pack = AvatarPack(
        id="avatar-test",
        name="Test Avatar",
        provider=provider,  # type: ignore[arg-type]
        asset_path="portrait.png",
        asset_sha256=sha256_file(png),
        media_type="image",
        consent=_consent(),
        provider_config=cfg,
    )
    return pack, pack_dir


def _make_voice_pack(
    provider: str = "mock",
    voice_name: str = "Aoede",
    *,
    ref_wav: Path | None = None,
    pack_dir: Path | None = None,
    **cfg: Any,
) -> VoicePack:
    return VoicePack(
        id="voice-test",
        name="Test Voice",
        provider=provider,  # type: ignore[arg-type]
        voice_name=voice_name,
        style_prompt="clear guide",
        reference_audio_path=ref_wav.name if ref_wav else None,
        reference_audio_sha256=sha256_file(ref_wav) if ref_wav else None,
        consent=_consent(),
        provider_config=cfg,
    )


def test_mock_voice_provider_and_bubble_avatar_provider(tmp_path: Path) -> None:
    voice_pack = _make_voice_pack(provider="mock", voice_name="Aoede")
    mock_voice = MockVoiceProvider(use_macos_say=False)
    out_wav = tmp_path / "out.wav"
    res = mock_voice.synthesize(
        "Welcome to the workspace walkthrough, let us inspect live metrics.",
        voice_pack,
        out_wav,
        fps=30,
    )
    assert res.audio_path == out_wav
    assert res.provider_used == "mock"
    assert res.duration_sec >= 1.5
    assert len(res.amplitude_envelope) == int(round(res.duration_sec * 30))
    assert max(res.amplitude_envelope) > 0.5
    assert min(res.amplitude_envelope) < 0.2

    av_pack, av_dir = _make_avatar_pack(tmp_path, provider="bubble")
    bubble = BubbleAvatarProvider()
    av_res = bubble.prepare_presenter(
        av_pack,
        out_wav,
        tmp_path / "av_out",
        duration_sec=res.duration_sec,
        pack_dir=av_dir,
    )
    assert av_res.mode == "bubble"
    assert av_res.media_type == "image"
    assert av_res.asset_path.is_file()


def test_auto_provider_fails_loudly_when_keys_or_urls_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for var in (
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "ELEVENLABS_API_KEY",
        "HEDRA_API_KEY",
        "HEYGEN_API_KEY",
        "TUTORIAL_CRAFT_AVATAR_WORKER_URL",
        "TUTORIAL_CRAFT_LOCAL_TTS_URL",
        "TUTORIAL_CRAFT_LOCAL_TTS_CMD",
        "TUTORIAL_CRAFT_API_BASE_URL",
    ):
        monkeypatch.delenv(var, raising=False)

    with pytest.raises(ProviderError, match="GEMINI_API_KEY"):
        get_voice_provider("auto", _make_voice_pack(provider="gemini"))
    with pytest.raises(ProviderError, match="OPENAI_API_KEY"):
        get_voice_provider("auto", _make_voice_pack(provider="cloud", vendor="openai"))
    with pytest.raises(ProviderError, match="ELEVENLABS_API_KEY"):
        get_voice_provider("auto", _make_voice_pack(provider="cloud", vendor="elevenlabs"))
    with pytest.raises(ProviderError, match="TUTORIAL_CRAFT_LOCAL_TTS"):
        get_voice_provider("auto", _make_voice_pack(provider="local"))

    av_hedra, _ = _make_avatar_pack(tmp_path / "h", provider="cloud", vendor="hedra")
    av_heygen, _ = _make_avatar_pack(tmp_path / "g", provider="cloud", vendor="heygen")
    av_worker, _ = _make_avatar_pack(tmp_path / "w", provider="http_worker")
    with pytest.raises(ProviderError, match="HEDRA_API_KEY"):
        get_avatar_provider("auto", av_hedra)
    with pytest.raises(ProviderError, match="HEYGEN_API_KEY"):
        get_avatar_provider("auto", av_heygen)
    with pytest.raises(ProviderError, match="TUTORIAL_CRAFT_AVATAR_WORKER_URL"):
        get_avatar_provider("auto", av_worker)

    # Explicit "mock" succeeds without any keys
    assert isinstance(
        get_voice_provider("mock", _make_voice_pack(provider="gemini")),
        MockVoiceProvider,
    )


def test_http_providers_end_to_end_and_secret_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wav_sample = make_pcm_wav(tmp_path / "sample.wav", duration_sec=1.2)
    mp3_sample = make_mp3(tmp_path / "sample.mp3", duration_sec=1.2)
    mp4_sample = make_mp4(tmp_path / "sample.mp4", duration_sec=1.5)
    pcm_raw = wav_sample.read_bytes()[44:]  # standard 44-byte WAV header

    gemini_calls = {"count": 0}
    requests_seen: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length)
            requests_seen.append(("POST", self.path))

            if self.path.startswith("/v1beta/models/"):
                gemini_calls["count"] += 1
                if gemini_calls["count"] == 1:
                    self.send_response(429)
                    self.end_headers()
                    self.wfile.write(b"rate limited")
                    return
                if "fail-auth" in body.decode("utf-8", errors="ignore"):
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b"unauthorized")
                    return
                payload = {
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {
                                        "inlineData": {
                                            "mimeType": "audio/L16;rate=24000",
                                            "data": base64.b64encode(pcm_raw).decode("ascii"),
                                        }
                                    }
                                ]
                            }
                        }
                    ]
                }
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                return

            if self.path == "/v1/audio/speech":
                data = wav_sample.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "audio/wav")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if self.path.startswith("/v1/text-to-speech/"):
                data = mp3_sample.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "audio/mpeg")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if self.path == "/synthesize":
                data = wav_sample.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "audio/wav")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if self.path == "/v1/characters":
                payload = {"job_id": "hedra-job-1"}
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                return

            if self.path == "/v2/video/generate":
                payload = {"data": {"video_url": "/media/heygen.mp4"}}
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                return

            if self.path == "/lipsync":
                data = mp4_sample.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "video/mp4")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            self.send_error(404)

        def do_GET(self) -> None:  # noqa: N802
            requests_seen.append(("GET", self.path))
            if self.path == "/v1/projects/hedra-job-1":
                payload = {"status": "completed", "video_url": "/media/hedra.mp4"}
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                return
            if self.path in {"/media/hedra.mp4", "/media/heygen.mp4"}:
                data = mp4_sample.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "video/mp4")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_error(404)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    monkeypatch.setattr("tutorial_craft.providers.base.time.sleep", lambda _s: None)

    try:
        # 1. GeminiVoiceProvider (retries 429 once then succeeds)
        fake_gem_key = "AIza" + "FakeGeminiKeyValueForTesting1234567"
        gem = GeminiVoiceProvider(api_key=fake_gem_key, base_url=base_url)
        gem_res = gem.synthesize(
            "Hello from Gemini",
            _make_voice_pack(provider="gemini"),
            tmp_path / "gem.wav",
            fps=24,
        )
        assert gemini_calls["count"] == 2
        assert len(gem_res.amplitude_envelope) == int(round(gem_res.duration_sec * 24))

        # Verify secret redaction if Gemini errors
        with pytest.raises(ProviderError) as exc_info:
            gem_bad = GeminiVoiceProvider(api_key=fake_gem_key, base_url="http://169.254.169.254")
            gem_bad.synthesize("test", _make_voice_pack(provider="gemini"), tmp_path / "x.wav")
        assert fake_gem_key not in str(exc_info.value)

        # 2. CloudVoiceProvider (openai & elevenlabs)
        fake_oai_key = "sk-" + "FakeOpenAIKeyForTest123456"
        oai = CloudVoiceProvider("openai", api_key=fake_oai_key, base_url=base_url)
        oai_res = oai.synthesize(
            "Hello from OpenAI",
            _make_voice_pack(provider="cloud", vendor="openai"),
            tmp_path / "oai.wav",
        )
        assert oai_res.provider_used == "cloud:openai"

        el = CloudVoiceProvider("elevenlabs", api_key="el-test-key", base_url=base_url)
        el_res = el.synthesize(
            "Hello from ElevenLabs",
            _make_voice_pack(provider="cloud", vendor="elevenlabs"),
            tmp_path / "el.wav",
        )
        assert el_res.provider_used == "cloud:elevenlabs"

        # 3. LocalVoiceProvider HTTP bridge with 6s cloning ref clip
        local_pack_dir = tmp_path / "local_v"
        local_pack_dir.mkdir()
        ref_6s = make_pcm_wav(local_pack_dir / "ref.wav", duration_sec=6.0)
        local_vp = _make_voice_pack(provider="local", ref_wav=ref_6s, pack_dir=local_pack_dir)
        local_prov = LocalVoiceProvider(local_url=base_url)
        local_res = local_prov.synthesize(
            "Zero shot local voice test",
            local_vp,
            tmp_path / "local.wav",
            pack_dir=local_pack_dir,
        )
        assert local_res.provider_used == "local"

        # 4. CloudAvatarProvider (hedra & heygen)
        av_pack, av_dir = _make_avatar_pack(tmp_path / "av", provider="cloud", vendor="hedra")
        hedra = CloudAvatarProvider("hedra", api_key="hedra-secret", base_url=base_url, poll_interval_sec=0.01)
        hedra_res = hedra.prepare_presenter(
            av_pack, wav_sample, tmp_path / "hedra_out", duration_sec=1.5, pack_dir=av_dir
        )
        assert hedra_res.mode == "video"
        assert hedra_res.asset_path.is_file()

        heygen = CloudAvatarProvider("heygen", api_key="heygen-secret", base_url=base_url)
        heygen_res = heygen.prepare_presenter(
            av_pack, wav_sample, tmp_path / "heygen_out", duration_sec=1.5, pack_dir=av_dir
        )
        assert heygen_res.mode == "video"
        assert heygen_res.asset_path.is_file()

        # 5. HttpWorkerAvatarProvider (/lipsync)
        worker = HttpWorkerAvatarProvider(worker_url=base_url)
        worker_res = worker.prepare_presenter(
            av_pack, wav_sample, tmp_path / "worker_out", duration_sec=1.5, pack_dir=av_dir
        )
        assert worker_res.mode == "video"
        assert worker_res.asset_path.is_file()

    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_local_voice_cli_allowlist_and_exec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Unlisted CLI rejected
    bad = LocalVoiceProvider(local_cmd="python3")
    with pytest.raises(ProviderError, match="Disallowed"):
        bad.validate_config()

    # Allowlisted CLI wrapper in temp PATH
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    kokoro = bin_dir / "kokoro"
    wav_source = make_pcm_wav(tmp_path / "seed.wav", duration_sec=1.0)
    kokoro.write_text(
        f"#!{sys.executable}\n"
        "import shutil, sys\n"
        "out = sys.argv[sys.argv.index('--output') + 1]\n"
        f"shutil.copyfile({str(wav_source)!r}, out)\n",
        encoding="utf-8",
    )
    kokoro.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")

    local = LocalVoiceProvider(local_cmd="kokoro")
    res = local.synthesize(
        "Allowlisted CLI synthesis",
        _make_voice_pack(provider="local"),
        tmp_path / "cli_out.wav",
    )
    assert res.provider_used == "local"
    assert res.audio_path.is_file()


def test_http_request_bytes_streaming_max_bytes_cap() -> None:
    from tutorial_craft.providers.base import http_request_bytes

    class BigHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/declared-big":
                payload = b"A" * 4096
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path == "/chunked-big":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                chunk = b"B" * 1024
                for _ in range(4):
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                return
            self.send_error(404)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), BigHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(ProviderError, match="Content-Length"):
            http_request_bytes(
                f"http://127.0.0.1:{port}/declared-big",
                max_bytes=1024,
                max_retries=0,
            )
        with pytest.raises(ProviderError, match="exceeded limit"):
            http_request_bytes(
                f"http://127.0.0.1:{port}/chunked-big",
                max_bytes=1024,
                max_retries=0,
            )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_http_request_bytes_dns_rebinding_ip_pinning() -> None:
    from tutorial_craft.providers.base import http_request_bytes

    seen_hosts: list[str] = []

    class PinHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            seen_hosts.append(self.headers.get("Host", ""))
            body = b"pinned-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), PinHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        # Unresolvable synthetic hostname succeeds when pinned_ips=["127.0.0.1"], proving socket connects to pinned IP
        status, _, body = http_request_bytes(
            f"http://rebinding-check.invalid:{port}/ok",
            pinned_ips=("127.0.0.1",),
            max_retries=0,
        )
        assert status == 200
        assert body == b"pinned-ok"
        assert seen_hosts == [f"rebinding-check.invalid:{port}"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_resolve_assets_reject_unconfined_absolute_and_symlink_paths(tmp_path: Path) -> None:
    from pydantic import ValidationError

    from tutorial_craft.providers.base import resolve_avatar_asset, resolve_voice_reference

    outside_png = make_clean_png(tmp_path / "outside.png")
    outside_wav = make_pcm_wav(tmp_path / "outside.wav", duration_sec=6.0)

    # Absolute path in pack manifest is rejected at model validation
    with pytest.raises(ValidationError):
        AvatarPack(
            id="avatar-abs",
            name="Abs",
            provider="bubble",
            asset_path=str(outside_png),
            asset_sha256=sha256_file(outside_png),
            media_type="image",
            consent=_consent(),
        )

    # Symlink inside pack_dir is rejected by resolve_avatar_asset / resolve_voice_reference
    pack_dir = tmp_path / "pack"
    pack_dir.mkdir()
    sym_png = pack_dir / "portrait.png"
    os.symlink(outside_png, sym_png)
    av_pack = AvatarPack(
        id="avatar-sym",
        name="Sym",
        provider="bubble",
        asset_path="portrait.png",
        asset_sha256=sha256_file(outside_png),
        media_type="image",
        consent=_consent(),
    )
    with pytest.raises(ProviderError, match="Symlink"):
        resolve_avatar_asset(av_pack, pack_dir=pack_dir)

    sym_wav = pack_dir / "ref.wav"
    os.symlink(outside_wav, sym_wav)
    vo_pack = VoicePack(
        id="voice-sym",
        name="SymVoice",
        provider="local",
        voice_name="kokoro",
        reference_audio_path="ref.wav",
        reference_audio_sha256=sha256_file(outside_wav),
        consent=_consent(),
    )
    with pytest.raises(ProviderError, match="Symlink"):
        resolve_voice_reference(vo_pack, pack_dir=pack_dir)


def test_allowed_service_origins_env_canonical_and_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tutorial_craft.providers.base import parse_service_allowed_origins_env

    monkeypatch.delenv("TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS", raising=False)
    monkeypatch.delenv("TUTORIAL_CRAFT_ALLOWED_WORKER_ORIGINS", raising=False)
    assert parse_service_allowed_origins_env() is None

    monkeypatch.setenv("TUTORIAL_CRAFT_ALLOWED_WORKER_ORIGINS", "https://worker.example.com")
    assert parse_service_allowed_origins_env() == ["https://worker.example.com"]

    monkeypatch.setenv("TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS", "https://service.example.com")
    assert parse_service_allowed_origins_env() == ["https://service.example.com"]


def test_worker_and_local_tts_bearer_auth_and_cross_origin_omission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wav_sample = make_pcm_wav(tmp_path / "sample.wav", duration_sec=1.0)
    mp4_sample = make_mp4(tmp_path / "sample.mp4", duration_sec=1.5)
    seen_auth: list[tuple[str, str | None]] = []

    class CdnHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            seen_auth.append(("cdn", self.headers.get("Authorization")))
            data = mp4_sample.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "video/mp4")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    cdn_srv = ThreadingHTTPServer(("127.0.0.1", 0), CdnHandler)
    cdn_port = cdn_srv.server_address[1]
    threading.Thread(target=cdn_srv.serve_forever, daemon=True).start()

    class WorkerHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            seen_auth.append((self.path, self.headers.get("Authorization")))
            if self.path == "/synthesize":
                data = wav_sample.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "audio/wav")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if self.path == "/lipsync":
                payload = json.dumps({"video_url": f"http://127.0.0.1:{cdn_port}/out.mp4"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_error(404)

    worker_srv = ThreadingHTTPServer(("127.0.0.1", 0), WorkerHandler)
    worker_port = worker_srv.server_address[1]
    threading.Thread(target=worker_srv.serve_forever, daemon=True).start()

    try:
        worker_token = "tok-worker-secret-9999"
        tts_token = "tok-local-tts-secret-8888"
        monkeypatch.setenv("TUTORIAL_CRAFT_WORKER_AUTH_TOKEN", worker_token)
        monkeypatch.setenv("TUTORIAL_CRAFT_LOCAL_TTS_AUTH_TOKEN", tts_token)
        monkeypatch.setenv("TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS", f"http://127.0.0.1:{cdn_port}")

        local_prov = LocalVoiceProvider(local_url=f"http://127.0.0.1:{worker_port}")
        local_prov.synthesize("Auth check", _make_voice_pack(provider="local"), tmp_path / "l.wav")

        av_pack, av_dir = _make_avatar_pack(tmp_path / "av", provider="http_worker")
        worker_prov = HttpWorkerAvatarProvider(worker_url=f"http://127.0.0.1:{worker_port}")
        worker_prov.prepare_presenter(
            av_pack, wav_sample, tmp_path / "w_out", duration_sec=1.5, pack_dir=av_dir
        )

        assert ("/synthesize", f"Bearer {tts_token}") in seen_auth
        assert ("/lipsync", f"Bearer {worker_token}") in seen_auth
        # Cross-origin video download must NOT receive worker bearer token
        assert ("cdn", None) in seen_auth

        # Invalid worker URL error must redact auth token
        monkeypatch.setenv("TUTORIAL_CRAFT_AVATAR_WORKER_URL", f"http://169.254.169.254/?t={worker_token}")
        with pytest.raises(ProviderError) as exc_info:
            HttpWorkerAvatarProvider().validate_config()
        assert worker_token not in str(exc_info.value)
    finally:
        worker_srv.shutdown()
        worker_srv.server_close()
        cdn_srv.shutdown()
        cdn_srv.server_close()


def test_voice_local_cli_argument_injection_and_sanitized_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    kokoro = bin_dir / "kokoro"
    wav_source = make_pcm_wav(tmp_path / "seed.wav", duration_sec=1.0)
    captured_json = tmp_path / "captured_cli.json"
    kokoro.write_text(
        f"#!{sys.executable}\n"
        "import json, os, shutil, sys\n"
        f"open({str(captured_json)!r}, 'w').write(json.dumps({{'argv': sys.argv[1:], 'stdin_tty': sys.stdin.isatty(), 'has_gem': 'GEMINI_API_KEY' in os.environ, 'has_oai': 'OPENAI_API_KEY' in os.environ}}))\n"
        "out = sys.argv[sys.argv.index('--output') + 1]\n"
        f"shutil.copyfile({str(wav_source)!r}, out)\n",
        encoding="utf-8",
    )
    kokoro.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setenv("GEMINI_API_KEY", "AIza" + "ShouldBeStripped1234567890123")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-" + "ShouldBeStripped1234567890123")

    local = LocalVoiceProvider(local_cmd="kokoro")
    with pytest.raises(ProviderError, match="voice_name"):
        local.synthesize("hello", _make_voice_pack(provider="local", voice_name="--evil"), tmp_path / "o1.wav")
    with pytest.raises(ProviderError, match="style_prompt"):
        vp_bad_style = _make_voice_pack(provider="local")
        vp_bad_style = vp_bad_style.model_copy(update={"style_prompt": "--inject"})
        local.synthesize("hello", vp_bad_style, tmp_path / "o2.wav")

    vp_ok = _make_voice_pack(provider="local").model_copy(update={"style_prompt": "clear"})
    local.synthesize("--leading-dash-narration", vp_ok, tmp_path / "o3.wav")
    info = json.loads(captured_json.read_text(encoding="utf-8"))
    text_arg = info["argv"][info["argv"].index("--text") + 1]
    assert text_arg.startswith(" ")
    assert info["has_gem"] is False
    assert info["has_oai"] is False


def test_cloud_synthesis_circuit_breaker_and_audit_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tutorial_craft.providers.base import reset_cloud_call_budget

    wav_sample = make_pcm_wav(tmp_path / "s.wav", duration_sec=1.0)
    pcm_raw = wav_sample.read_bytes()[44:]

    class GemHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            _ = self.rfile.read(int(self.headers.get("Content-Length") or "0"))
            payload = {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "inlineData": {
                                        "mimeType": "audio/L16;rate=24000",
                                        "data": base64.b64encode(pcm_raw).decode("ascii"),
                                    }
                                }
                            ]
                        }
                    }
                ]
            }
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), GemHandler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("TUTORIAL_CRAFT_AUDIT_LOG", str(audit_path))
    monkeypatch.setenv("TUTORIAL_CRAFT_MAX_CLOUD_CALLS", "2")
    reset_cloud_call_budget()

    try:
        gem_key = "AIza" + "FakeGeminiKeyCircuitBreaker123456"
        gem = GeminiVoiceProvider(api_key=gem_key, base_url=f"http://127.0.0.1:{port}")
        vp = _make_voice_pack(provider="gemini")
        gem.synthesize("One", vp, tmp_path / "c1.wav")
        gem.synthesize("Two", vp, tmp_path / "c2.wav")
        with pytest.raises(ProviderError, match="circuit breaker"):
            gem.synthesize("Three", vp, tmp_path / "c3.wav")

        reset_cloud_call_budget()
        gem.synthesize("Reset works", vp, tmp_path / "c4.wav")

        lines = audit_path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 3
        for line in lines:
            assert gem_key not in line
            rec = json.loads(line)
            assert rec["event"] == "cloud_voice_synthesis"
    finally:
        reset_cloud_call_budget()
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.parametrize("bad_rate", [4000, 384000])
def test_gemini_rejects_out_of_bounds_pcm_rate(
    tmp_path: Path, bad_rate: int
) -> None:
    class BadRateHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            _ = self.rfile.read(int(self.headers.get("Content-Length") or "0"))
            payload = {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "inlineData": {
                                        "mimeType": f"audio/L16;rate={bad_rate}",
                                        "data": base64.b64encode(b"\x00\x00" * 100).decode("ascii"),
                                    }
                                }
                            ]
                        }
                    }
                ]
            }
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), BadRateHandler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        gem = GeminiVoiceProvider(api_key="AIza" + "DummyRateCheckKey12345678901", base_url=f"http://127.0.0.1:{port}")
        with pytest.raises(ProviderError, match="out-of-bounds"):
            gem.synthesize("Rate test", _make_voice_pack(provider="gemini"), tmp_path / "rate.wav")
    finally:
        httpd.shutdown()
        httpd.server_close()
