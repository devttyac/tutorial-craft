"""Self-hosted GPU HTTP worker avatar provider."""

from __future__ import annotations

import json
import mimetypes
import os
import urllib.parse
from pathlib import Path

from tutorial_craft.models import AvatarPack
from tutorial_craft.providers.base import (
    AvatarProvider,
    AvatarResult,
    ProviderError,
    build_multipart_form_data,
    http_request_bytes,
    parse_service_allowed_origins_env,
    resolve_avatar_asset,
    sanitize_error_message,
)
from tutorial_craft.security import (
    SecurityError,
    safe_resolve_under,
    validate_audio_file,
    validate_service_url_with_ips,
    validate_video_file,
)

_MAX_WORKER_HTTP_BYTES = 50 * 1024 * 1024  # 50 MiB


def _normalized_origin(url: str) -> tuple[str, str, int]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, port)


class HttpWorkerAvatarProvider(AvatarProvider):
    """Posts avatar asset + narration audio to a self-hosted POST <base>/lipsync worker."""

    name = "http_worker"

    def __init__(
        self,
        *,
        worker_url: str | None = None,
        timeout_sec: float = 120.0,
    ) -> None:
        self._explicit_worker_url = worker_url
        self.timeout_sec = timeout_sec

    def _resolve_worker_url(self) -> tuple[str, tuple[str, ...], list[str] | None, str]:
        raw_url = (
            self._explicit_worker_url
            or os.environ.get("TUTORIAL_CRAFT_AVATAR_WORKER_URL")
            or os.environ.get("TUTORIAL_CRAFT_API_BASE_URL")
            or ""
        ).strip()
        if not raw_url:
            raise ProviderError(
                "http_worker avatar provider requires TUTORIAL_CRAFT_AVATAR_WORKER_URL"
            )

        auth_token = os.environ.get("TUTORIAL_CRAFT_WORKER_AUTH_TOKEN", "").strip()
        secrets_list = [auth_token] if auth_token else ()
        allowed_origins = parse_service_allowed_origins_env()
        try:
            validated, pinned_ips = validate_service_url_with_ips(
                raw_url,
                default_https_hosts=(),
                allow_loopback=True,
                allowed_origins=allowed_origins,
            )
        except SecurityError as exc:
            raise ProviderError(
                sanitize_error_message(f"Invalid avatar worker URL: {exc}", secrets_list)
            ) from exc
        return validated, pinned_ips, allowed_origins, auth_token

    def validate_config(self) -> None:
        self._resolve_worker_url()

    def prepare_presenter(
        self,
        avatar_pack: AvatarPack,
        audio_path: Path,
        out_dir: Path,
        *,
        duration_sec: float,
        pack_dir: Path | None = None,
    ) -> AvatarResult:
        if duration_sec <= 0:
            raise ProviderError(f"duration_sec must be positive, got {duration_sec}")

        base_url, pinned_ips, allowed_origins, auth_token = self._resolve_worker_url()
        secrets_list = [auth_token] if auth_token else ()
        src_asset = resolve_avatar_asset(avatar_pack, pack_dir=pack_dir)
        try:
            validate_audio_file(audio_path)
        except SecurityError as exc:
            raise ProviderError(f"Invalid narration audio for worker lipsync: {exc}") from exc

        asset_mime = mimetypes.guess_type(src_asset.name)[0] or "application/octet-stream"
        audio_mime = mimetypes.guess_type(audio_path.name)[0] or "audio/wav"
        fields = {
            "avatar_id": avatar_pack.id,
            "duration_sec": f"{duration_sec:.3f}",
        }
        worker_profile = avatar_pack.provider_config.get("worker_profile")
        if isinstance(worker_profile, str) and worker_profile.strip():
            fields["worker_profile"] = worker_profile.strip()

        content_type, body = build_multipart_form_data(
            fields=fields,
            files=[
                ("avatar", src_asset.name, asset_mime, src_asset.read_bytes()),
                ("audio", audio_path.name, audio_mime, audio_path.read_bytes()),
            ],
        )

        req_headers = {"Content-Type": content_type}
        if auth_token:
            req_headers["Authorization"] = f"Bearer {auth_token}"

        _, resp_headers, resp_body = http_request_bytes(
            f"{base_url}/lipsync",
            method="POST",
            data=body,
            headers=req_headers,
            timeout=self.timeout_sec,
            max_retries=2,
            max_bytes=_MAX_WORKER_HTTP_BYTES,
            pinned_ips=pinned_ips,
            secrets_to_redact=secrets_list,
            vendor_label="avatar-http-worker",
        )

        ctype = resp_headers.get("content-type", "").lower()
        if ctype.startswith("video/") or ctype.startswith("application/octet-stream"):
            video_bytes = resp_body
        else:
            try:
                payload = json.loads(resp_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProviderError(
                    sanitize_error_message(f"Invalid response from avatar worker: {exc}", secrets_list)
                ) from exc
            if not isinstance(payload, dict) or not isinstance(payload.get("video_url"), str):
                raise ProviderError("Avatar worker JSON response must include 'video_url'")

            dl_url = urllib.parse.urljoin(base_url + "/", payload["video_url"])
            base_parts = urllib.parse.urlsplit(base_url)
            base_is_loopback = (base_parts.hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}
            dl_origins = list(allowed_origins or [])
            if base_parts.scheme == "https":
                dl_origins.append(f"{base_parts.scheme}://{base_parts.netloc}")
            try:
                validated_dl, dl_ips = validate_service_url_with_ips(
                    dl_url,
                    default_https_hosts=(),
                    allow_loopback=base_is_loopback,
                    allowed_origins=dl_origins or None,
                )
            except SecurityError as exc:
                raise ProviderError(
                    sanitize_error_message(f"Blocked avatar worker video_url: {exc}", secrets_list)
                ) from exc

            dl_headers: dict[str, str] = {}
            if auth_token and _normalized_origin(validated_dl) == _normalized_origin(base_url):
                dl_headers["Authorization"] = f"Bearer {auth_token}"

            _, _, video_bytes = http_request_bytes(
                validated_dl,
                method="GET",
                headers=dl_headers,
                timeout=self.timeout_sec,
                max_retries=2,
                max_bytes=_MAX_WORKER_HTTP_BYTES,
                pinned_ips=dl_ips,
                secrets_to_redact=secrets_list,
                vendor_label="avatar-http-worker-download",
            )

        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            out_video = safe_resolve_under(out_dir, f"{avatar_pack.id}-worker.mp4", must_exist=False)
        except SecurityError as exc:
            raise ProviderError(f"Invalid worker output path: {exc}") from exc

        out_video.write_bytes(video_bytes)
        try:
            meta = validate_video_file(out_video, max_duration_sec=300.0)
        except SecurityError as exc:
            out_video.unlink(missing_ok=True)
            raise ProviderError(f"Downloaded worker video failed validation: {exc}") from exc

        return AvatarResult(
            mode="video",
            asset_path=out_video,
            media_type="video",
            duration_sec=float(meta["duration_sec"]),
        )
