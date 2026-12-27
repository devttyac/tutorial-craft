"""Zero-GPU local presenter bubble avatar provider."""

from __future__ import annotations

import shutil
from pathlib import Path

from tutorial_craft.models import AvatarPack
from tutorial_craft.providers.base import (
    AvatarProvider,
    AvatarResult,
    ProviderError,
    resolve_avatar_asset,
)
from tutorial_craft.security import SecurityError, safe_resolve_under, validate_video_file


class BubbleAvatarProvider(AvatarProvider):
    """Default presenter adapter that pins an image or idle video for Remotion bubble rendering."""

    name = "bubble"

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
        if not audio_path.is_file():
            raise ProviderError(f"Narration audio file does not exist: {audio_path}")

        src_asset = resolve_avatar_asset(avatar_pack, pack_dir=pack_dir)
        result_duration = duration_sec
        if avatar_pack.media_type == "video":
            try:
                meta = validate_video_file(src_asset)
            except SecurityError as exc:
                raise ProviderError(
                    f"Invalid video avatar asset for {avatar_pack.id!r}: {exc}"
                ) from exc
            result_duration = float(meta["duration_sec"])

        out_dir.mkdir(parents=True, exist_ok=True)
        dest_name = f"{avatar_pack.id}{src_asset.suffix.lower()}"
        try:
            dst_asset = safe_resolve_under(out_dir, dest_name, must_exist=False)
        except SecurityError as exc:
            raise ProviderError(f"Invalid avatar output path: {exc}") from exc

        shutil.copyfile(src_asset, dst_asset)
        return AvatarResult(
            mode="bubble",
            asset_path=dst_asset,
            media_type=avatar_pack.media_type,
            duration_sec=result_duration,
        )
