"""Cloud lip-sync avatar provider supporting Hedra and HeyGen."""

from __future__ import annotations

import json
import mimetypes
import os
import time
import urllib.parse
from pathlib import Path
from typing import Literal

from tutorial_craft.models import AvatarPack
from tutorial_craft.providers.base import (
    AvatarProvider,
    AvatarResult,
    ProviderError,
    build_multipart_form_data,
    check_and_increment_cloud_call_budget,
    http_request_bytes,
    parse_allowed_origins_env,
    resolve_avatar_asset,
    sanitize_error_message,
)
from tutorial_craft.security import (
    SecurityError,
    emit_audit_event,
    safe_resolve_under,
    validate_audio_file,
    validate_service_url_with_ips,
    validate_video_file,
)

_MAX_POLL_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB
_MAX_VIDEO_HTTP_BYTES = 50 * 1024 * 1024  # 50 MiB

CloudAvatarVendor = Literal["hedra", "heygen"]

_VENDOR_CONFIG: dict[CloudAvatarVendor, dict[str, object]] = {
    "hedra": {
        "key_env": "HEDRA_API_KEY",
        "url_env": "HEDRA_API_BASE_URL",
        "default_base_url": "https://api.hedra.com",
        "default_hosts": ("api.hedra.com", "cdn.hedra.com"),
    },
    "heygen": {
        "key_env": "HEYGEN_API_KEY",
        "url_env": "HEYGEN_API_BASE_URL",
        "default_base_url": "https://api.heygen.com",
        "default_hosts": ("api.heygen.com", "files.heygen.ai", "resource.heygen.ai", "resource2.heygen.ai"),
    },
}


class CloudAvatarProvider(AvatarProvider):
    """Managed cloud lip-sync video provider for Hedra and HeyGen."""

    name = "cloud"

    def __init__(
        self,
        vendor: CloudAvatarVendor,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_sec: float = 60.0,
        poll_interval_sec: float = 2.0,
        max_poll_sec: float = 180.0,
    ) -> None:
        if vendor not in _VENDOR_CONFIG:
            raise ProviderError(f"Unsupported cloud avatar vendor: {vendor!r}")
        self.vendor: CloudAvatarVendor = vendor
        self._explicit_api_key = api_key
        self._explicit_base_url = base_url
        self.timeout_sec = timeout_sec
        self.poll_interval_sec = poll_interval_sec
        self.max_poll_sec = max_poll_sec

    def _resolve_credentials(self) -> tuple[str, str, tuple[str, ...], tuple[str, ...]]:
        cfg = _VENDOR_CONFIG[self.vendor]
        key_env = str(cfg["key_env"])
        url_env = str(cfg["url_env"])
        default_base = str(cfg["default_base_url"])
        default_hosts = tuple(cfg["default_hosts"])  # type: ignore[arg-type]

        api_key = (self._explicit_api_key or os.environ.get(key_env, "")).strip()
        if not api_key:
            raise ProviderError(
                f"{self.vendor} avatar provider requires {key_env} environment variable"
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

        return api_key, validated_base, pinned_ips, default_hosts

    def validate_config(self) -> None:
        self._resolve_credentials()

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

        api_key, base_url, pinned_ips, default_hosts = self._resolve_credentials()
        src_asset = resolve_avatar_asset(avatar_pack, pack_dir=pack_dir)
        try:
            validate_audio_file(audio_path)
        except SecurityError as exc:
            raise ProviderError(f"Invalid narration audio for avatar sync: {exc}") from exc

        call_num = check_and_increment_cloud_call_budget(f"avatar:{self.vendor}")
        emit_audit_event(
            "cloud_avatar_synthesis",
            provider="cloud",
            vendor=self.vendor,
            avatar_id=avatar_pack.id,
            media_type=avatar_pack.media_type,
            subject_type=avatar_pack.consent.subject_type,
            call_number=call_num,
        )

        out_dir.mkdir(parents=True, exist_ok=True)
        if self.vendor == "hedra":
            video_bytes = self._run_hedra(
                api_key, base_url, pinned_ips, default_hosts, avatar_pack, src_asset, audio_path
            )
        else:
            video_bytes = self._run_heygen(
                api_key, base_url, pinned_ips, default_hosts, avatar_pack, src_asset, audio_path
            )

        try:
            out_video = safe_resolve_under(out_dir, f"{avatar_pack.id}-{self.vendor}.mp4", must_exist=False)
        except SecurityError as exc:
            raise ProviderError(f"Invalid cloud avatar output path: {exc}") from exc

        out_video.write_bytes(video_bytes)
        try:
            meta = validate_video_file(out_video, max_duration_sec=300.0)
        except SecurityError as exc:
            out_video.unlink(missing_ok=True)
            raise ProviderError(f"Downloaded {self.vendor} avatar video failed validation: {exc}") from exc

        return AvatarResult(
            mode="video",
            asset_path=out_video,
            media_type="video",
            duration_sec=float(meta["duration_sec"]),
        )

    def _run_hedra(
        self,
        api_key: str,
        base_url: str,
        pinned_ips: tuple[str, ...],
        default_hosts: tuple[str, ...],
        avatar_pack: AvatarPack,
        src_asset: Path,
        audio_path: Path,
    ) -> bytes:
        auth_headers = {"X-API-Key": api_key}
        asset_mime = mimetypes.guess_type(src_asset.name)[0] or "application/octet-stream"
        audio_mime = mimetypes.guess_type(audio_path.name)[0] or "audio/wav"

        content_type, body = build_multipart_form_data(
            fields={
                "avatar_id": str(avatar_pack.provider_config.get("cloud_avatar_id") or avatar_pack.id),
                "aspect_ratio": str(avatar_pack.provider_config.get("aspect_ratio") or "1:1"),
            },
            files=[
                ("avatar_image", src_asset.name, asset_mime, src_asset.read_bytes()),
                ("audio", audio_path.name, audio_mime, audio_path.read_bytes()),
            ],
        )
        _, resp_headers, resp_body = http_request_bytes(
            f"{base_url}/v1/characters",
            method="POST",
            data=body,
            headers={**auth_headers, "Content-Type": content_type},
            timeout=self.timeout_sec,
            max_retries=2,
            max_bytes=_MAX_VIDEO_HTTP_BYTES,
            pinned_ips=pinned_ips,
            secrets_to_redact=[api_key],
            vendor_label="hedra",
        )
        if resp_headers.get("content-type", "").startswith("video/"):
            return resp_body

        payload = _parse_json_object(resp_body, "hedra", api_key)
        direct_url = payload.get("video_url") or payload.get("url")
        if isinstance(direct_url, str) and direct_url:
            return self._download_video(direct_url, base_url, default_hosts, auth_headers, api_key)

        job_id = payload.get("job_id") or payload.get("id")
        if not isinstance(job_id, str) or not job_id:
            raise ProviderError("hedra response missing job_id or video_url")

        return self._poll_for_video(
            f"{base_url}/v1/projects/{urllib.parse.quote(job_id, safe='')}",
            base_url=base_url,
            pinned_ips=pinned_ips,
            default_hosts=default_hosts,
            headers=auth_headers,
            api_key=api_key,
            vendor="hedra",
        )

    def _run_heygen(
        self,
        api_key: str,
        base_url: str,
        pinned_ips: tuple[str, ...],
        default_hosts: tuple[str, ...],
        avatar_pack: AvatarPack,
        src_asset: Path,
        audio_path: Path,
    ) -> bytes:
        auth_headers = {"X-Api-Key": api_key}
        audio_mime = mimetypes.guess_type(audio_path.name)[0] or "audio/wav"
        asset_mime = mimetypes.guess_type(src_asset.name)[0] or "application/octet-stream"

        content_type, body = build_multipart_form_data(
            fields={
                "avatar_id": str(avatar_pack.provider_config.get("cloud_avatar_id") or avatar_pack.id),
            },
            files=[
                ("avatar_asset", src_asset.name, asset_mime, src_asset.read_bytes()),
                ("audio", audio_path.name, audio_mime, audio_path.read_bytes()),
            ],
        )
        _, resp_headers, resp_body = http_request_bytes(
            f"{base_url}/v2/video/generate",
            method="POST",
            data=body,
            headers={**auth_headers, "Content-Type": content_type},
            timeout=self.timeout_sec,
            max_retries=2,
            max_bytes=_MAX_VIDEO_HTTP_BYTES,
            pinned_ips=pinned_ips,
            secrets_to_redact=[api_key],
            vendor_label="heygen",
        )
        if resp_headers.get("content-type", "").startswith("video/"):
            return resp_body

        payload = _parse_json_object(resp_body, "heygen", api_key)
        data_obj = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        direct_url = data_obj.get("video_url") or data_obj.get("url")
        if isinstance(direct_url, str) and direct_url:
            return self._download_video(direct_url, base_url, default_hosts, auth_headers, api_key)

        video_id = data_obj.get("video_id") or data_obj.get("job_id") or data_obj.get("id")
        if not isinstance(video_id, str) or not video_id:
            raise ProviderError("heygen response missing video_id or video_url")

        return self._poll_for_video(
            f"{base_url}/v1/video_status.get?video_id={urllib.parse.quote(video_id, safe='')}",
            base_url=base_url,
            pinned_ips=pinned_ips,
            default_hosts=default_hosts,
            headers=auth_headers,
            api_key=api_key,
            vendor="heygen",
        )

    def _poll_for_video(
        self,
        status_url: str,
        *,
        base_url: str,
        pinned_ips: tuple[str, ...],
        default_hosts: tuple[str, ...],
        headers: dict[str, str],
        api_key: str,
        vendor: str,
    ) -> bytes:
        deadline = time.monotonic() + self.max_poll_sec
        while True:
            _, _, body = http_request_bytes(
                status_url,
                method="GET",
                headers=headers,
                timeout=min(30.0, self.timeout_sec),
                max_retries=2,
                max_bytes=_MAX_POLL_JSON_BYTES,
                pinned_ips=pinned_ips,
                secrets_to_redact=[api_key],
                vendor_label=vendor,
            )
            payload = _parse_json_object(body, vendor, api_key)
            data_obj = payload.get("data") if isinstance(payload.get("data"), dict) else payload
            status = str(data_obj.get("status") or "").strip().lower()
            if status in {"failed", "error", "canceled", "cancelled"}:
                raise ProviderError(f"{vendor} avatar synthesis job failed (status={status})")
            video_url = data_obj.get("video_url") or data_obj.get("url") or data_obj.get("download_url")
            if status in {"completed", "complete", "done", "succeeded"} or (
                not status and isinstance(video_url, str) and video_url
            ):
                if not isinstance(video_url, str) or not video_url:
                    raise ProviderError(f"{vendor} completed job without video_url")
                return self._download_video(video_url, base_url, default_hosts, headers, api_key)
            if time.monotonic() >= deadline:
                raise ProviderError(f"{vendor} avatar synthesis timed out after {self.max_poll_sec}s")
            time.sleep(self.poll_interval_sec)

    def _download_video(
        self,
        raw_url: str,
        base_url: str,
        default_hosts: tuple[str, ...],
        headers: dict[str, str],
        api_key: str,
    ) -> bytes:
        joined = urllib.parse.urljoin(base_url + "/", raw_url)
        extra_origins = parse_allowed_origins_env("TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS") or []
        base_parts = urllib.parse.urlsplit(base_url)
        base_origin = f"{base_parts.scheme}://{base_parts.netloc}"
        base_is_loopback = (base_parts.hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}
        allowed = [*extra_origins]
        if base_parts.scheme == "https":
            allowed.append(base_origin)
        try:
            validated_url, dl_ips = validate_service_url_with_ips(
                joined,
                default_https_hosts=default_hosts,
                allow_loopback=base_is_loopback,
                allowed_origins=allowed or None,
            )
        except SecurityError as exc:
            raise ProviderError(
                sanitize_error_message(f"Blocked {self.vendor} video download URL: {exc}", [api_key])
            ) from exc

        # Only send vendor auth header back to the configured API origin, never to 3rd-party CDNs
        dl_parts = urllib.parse.urlsplit(validated_url)
        dl_origin = f"{dl_parts.scheme}://{dl_parts.netloc}"
        dl_headers = headers if dl_origin == base_origin else {}

        _, _, video_bytes = http_request_bytes(
            validated_url,
            method="GET",
            headers=dl_headers,
            timeout=self.timeout_sec,
            max_retries=2,
            max_bytes=_MAX_VIDEO_HTTP_BYTES,
            pinned_ips=dl_ips,
            secrets_to_redact=[api_key],
            vendor_label=f"{self.vendor}-download",
        )
        return video_bytes


def _parse_json_object(raw: bytes, vendor: str, api_key: str) -> dict[str, object]:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProviderError(
            sanitize_error_message(f"Invalid JSON from {vendor}: {exc}", [api_key])
        ) from exc
    if not isinstance(parsed, dict):
        raise ProviderError(f"Expected JSON object from {vendor}")
    return parsed
