"""End-to-end tutorial validation, scene preview, and render pipeline."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any, Sequence

from tutorial_craft.capture.playwright_runner import capture_scene
from tutorial_craft.models import (
    FocusBBox,
    PresenterRef,
    Scene,
    Storyboard,
    Timeline,
    TimelineChapter,
    TimelineIntro,
    TimelineOutro,
    TimelinePresenter,
    TimelineScene,
    aspect_ratio_dimensions,
    effective_intro_duration,
    effective_outro_duration,
    load_storyboard,
    resolve_scene_presenter,
)
from tutorial_craft.packs.registry import (
    ResolvedAvatarPack,
    ResolvedVoicePack,
    resolve_avatar_pack,
    resolve_packs_dir,
    resolve_voice_pack,
)
from tutorial_craft.providers import (
    get_avatar_provider,
    get_voice_provider,
    resample_envelope,
)
from tutorial_craft.providers.base import reset_cloud_call_budget
from tutorial_craft.render.captions import generate_caption_cues, write_webvtt
from tutorial_craft.render.manifest import publish_manifest
from tutorial_craft.render.remotion_bridge import extract_poster, render_timeline
from tutorial_craft.security import (
    SecurityError,
    enforce_owner_only_permissions,
    safe_resolve_under,
    validate_capture_url,
    validate_storage_state,
    validate_video_file,
)


def _resolve_workspace_input(
    path: Path | str,
    *,
    workspace_root: Path | str | None,
    must_exist: bool,
) -> Path:
    raw = Path(path)
    if workspace_root is not None:
        return safe_resolve_under(Path(workspace_root), raw, must_exist=must_exist)
    if os.path.islink(raw):
        raise SecurityError(f"Symlink path refused: {raw}")
    if must_exist and not raw.exists():
        raise FileNotFoundError(f"Path does not exist: {raw}")
    return raw.resolve()


def _enforce_staging_permissions(staging_dir: Path) -> None:
    if staging_dir.parent.name == ".staging" and staging_dir.parent.exists():
        enforce_owner_only_permissions(staging_dir.parent, is_dir=True)
    if not staging_dir.exists():
        return
    enforce_owner_only_permissions(staging_dir, is_dir=True)
    for root, dirs, files in os.walk(staging_dir, followlinks=False):
        root_path = Path(root)
        for dname in dirs:
            enforce_owner_only_permissions(root_path / dname, is_dir=True)
        for fname in files:
            enforce_owner_only_permissions(root_path / fname, is_dir=False)


def _cleanup_staging_dir(staging_dir: Path) -> None:
    if staging_dir.exists() or os.path.islink(staging_dir):
        shutil.rmtree(staging_dir, ignore_errors=True)
    staging_parent = staging_dir.parent
    if (
        staging_parent.name == ".staging"
        and staging_parent.is_dir()
        and not os.path.islink(staging_parent)
    ):
        try:
            if not any(staging_parent.iterdir()):
                staging_parent.rmdir()
        except OSError:
            pass


def _resolve_workspace_out_dir(
    out_dir: Path | str,
    *,
    workspace_root: Path | str | None,
) -> Path:
    resolved = _resolve_workspace_input(out_dir, workspace_root=workspace_root, must_exist=False)
    if os.path.islink(resolved):
        raise SecurityError(f"Output directory must not be a symlink: {resolved}")
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def validate_storyboard_file(
    storyboard_path: Path | str,
    *,
    packs_dir: Path | str | None = None,
    allowed_origins: Sequence[str] | None = None,
    workspace_root: Path | str | None = None,
    allow_file_roots: Sequence[Path] | None = None,
    storage_state: Path | str | None = None,
) -> dict[str, Any]:
    """Validate storyboard schema, referenced avatar/voice packs (with SHA-256), and capture URLs."""
    sb_path = _resolve_workspace_input(
        storyboard_path, workspace_root=workspace_root, must_exist=True
    )
    if not sb_path.is_file():
        raise SecurityError(f"Storyboard path must be a regular file: {sb_path}")

    storyboard = load_storyboard(sb_path)
    packs_root = resolve_packs_dir(packs_dir)

    if storage_state is not None:
        roots = [Path(workspace_root)] if workspace_root is not None else [sb_path.parent]
        validate_storage_state(storage_state, roots, allowed_origins=allowed_origins)

    avatar_cache: dict[str, ResolvedAvatarPack] = {}
    voice_cache: dict[str, ResolvedVoicePack] = {}

    def get_avatar(aid: str) -> ResolvedAvatarPack:
        if aid not in avatar_cache:
            avatar_cache[aid] = resolve_avatar_pack(aid, packs_dir=packs_root)
        return avatar_cache[aid]

    def get_voice(vid: str) -> ResolvedVoicePack:
        if vid not in voice_cache:
            voice_cache[vid] = resolve_voice_pack(vid, packs_dir=packs_root)
        return voice_cache[vid]

    get_avatar(storyboard.presenter.avatar_id)
    get_voice(storyboard.presenter.voice_id)

    scene_summaries: list[dict[str, Any]] = []
    for scene in storyboard.scenes:
        eff = resolve_scene_presenter(storyboard, scene)
        get_avatar(eff.avatar_id)
        get_voice(eff.voice_id)

        if scene.url is not None:
            validate_capture_url(
                scene.url,
                allowed_origins=allowed_origins,
                allow_file_roots=allow_file_roots,
            )
            source_type = "url"
        elif scene.source_video is not None:
            video_path = _resolve_workspace_input(
                scene.source_video,
                workspace_root=workspace_root if workspace_root is not None else sb_path.parent,
                must_exist=True,
            )
            validate_video_file(video_path, max_duration_sec=300.0)
            source_type = "source_video"
        else:
            raise ValueError(f"Scene {scene.id!r} missing url and source_video")

        scene_summaries.append(
            {
                "id": scene.id,
                "title": scene.title,
                "avatar_id": eff.avatar_id,
                "voice_id": eff.voice_id,
                "source_type": source_type,
                "dock": scene.dock,
            }
        )

    width, height = aspect_ratio_dimensions(storyboard.aspect_ratio)
    return {
        "valid": True,
        "storyboard_path": str(sb_path),
        "slug": storyboard.slug,
        "title": storyboard.title,
        "aspect_ratio": storyboard.aspect_ratio,
        "width": width,
        "height": height,
        "fps": storyboard.fps,
        "default_presenter": storyboard.presenter.model_dump(),
        "scenes": scene_summaries,
    }


def _pad_scene_envelope(
    speech_envelope: Sequence[float],
    speech_duration_sec: float,
    total_duration_sec: float,
    fps: int,
) -> list[float]:
    speech_frames = max(1, int(round(speech_duration_sec * fps)))
    total_frames = max(speech_frames, int(round(total_duration_sec * fps)))
    resampled_speech = resample_envelope(speech_envelope, speech_frames)
    if total_frames > len(resampled_speech):
        resampled_speech.extend([0.0] * (total_frames - len(resampled_speech)))
    return resampled_speech[:total_frames]


def _build_scene_assets(
    storyboard: Storyboard,
    scene: Scene,
    *,
    start_sec: float,
    staging_dir: Path,
    packs_root: Path,
    width: int,
    height: int,
    voice_provider: str,
    avatar_provider: str,
    use_macos_say: bool,
    allowed_origins: Sequence[str] | None,
    allow_file_roots: Sequence[Path] | None,
    storage_state: Path | None,
    auth_hook: str | None,
    allowed_auth_hooks: Sequence[str] | None,
    workspace_root: Path | None,
) -> TimelineScene:
    eff_presenter = resolve_scene_presenter(storyboard, scene)
    resolved_avatar = resolve_avatar_pack(eff_presenter.avatar_id, packs_dir=packs_root)
    resolved_voice = resolve_voice_pack(eff_presenter.voice_id, packs_dir=packs_root)

    audio_dir = staging_dir / "audio"
    clips_dir = staging_dir / "clips"
    avatars_root = staging_dir / "avatars"
    avatars_dir = avatars_root / scene.id
    audio_dir.mkdir(parents=True, exist_ok=True)
    clips_dir.mkdir(parents=True, exist_ok=True)
    avatars_dir.mkdir(parents=True, exist_ok=True)
    enforce_owner_only_permissions(audio_dir, is_dir=True)
    enforce_owner_only_permissions(clips_dir, is_dir=True)
    enforce_owner_only_permissions(avatars_root, is_dir=True)
    enforce_owner_only_permissions(avatars_dir, is_dir=True)

    v_prov = get_voice_provider(
        voice_provider,
        pack=resolved_voice.pack,
        use_macos_say=use_macos_say,
    )
    raw_wav = audio_dir / f"{scene.id}.wav"
    voice_res = v_prov.synthesize(
        scene.narration,
        resolved_voice.pack,
        raw_wav,
        style_prompt=resolved_voice.pack.style_prompt,
        fps=storyboard.fps,
        pack_dir=resolved_voice.pack_dir,
    )

    speech_dur = float(voice_res.duration_sec)
    floor_dur = float(scene.duration_sec) if scene.duration_sec is not None else 0.0
    scene_dur = round(max(floor_dur, speech_dur + 0.6), 3)

    envelope = _pad_scene_envelope(
        voice_res.amplitude_envelope,
        speech_dur,
        scene_dur,
        storyboard.fps,
    )

    a_prov = get_avatar_provider(avatar_provider, pack=resolved_avatar.pack)
    avatar_res = a_prov.prepare_presenter(
        resolved_avatar.pack,
        voice_res.audio_path,
        avatars_dir,
        duration_sec=scene_dur,
        pack_dir=resolved_avatar.pack_dir,
    )

    # Copy base avatar asset into staging if video provider returned a generated video
    if avatar_res.mode == "video":
        base_avatar_name = f"{resolved_avatar.pack.id}_base{resolved_avatar.asset_path.suffix.lower()}"
        base_avatar_dest = safe_resolve_under(avatars_dir, base_avatar_name, must_exist=False)
        if not base_avatar_dest.exists():
            shutil.copyfile(resolved_avatar.asset_path, base_avatar_dest)
        avatar_asset_rel = base_avatar_dest.resolve().relative_to(staging_dir.resolve()).as_posix()
        avatar_video_rel: str | None = (
            avatar_res.asset_path.resolve().relative_to(staging_dir.resolve()).as_posix()
        )
    else:
        avatar_asset_rel = (
            avatar_res.asset_path.resolve().relative_to(staging_dir.resolve()).as_posix()
        )
        avatar_video_rel = None

    capture_res = capture_scene(
        scene,
        out_dir=clips_dir,
        width=width,
        height=height,
        target_duration_sec=scene_dur,
        allowed_origins=allowed_origins,
        allow_file_roots=allow_file_roots,
        storage_state=storage_state,
        auth_hook=auth_hook,
        allowed_auth_hooks=allowed_auth_hooks,
        workspace_root=workspace_root,
        fps=storyboard.fps,
    )

    focus_bboxes: list[FocusBBox] = []
    for box in getattr(capture_res, "focus_bboxes", []) or []:
        if isinstance(box, FocusBBox):
            focus_bboxes.append(box)
        elif isinstance(box, dict):
            focus_bboxes.append(FocusBBox.model_validate(box))
    if not focus_bboxes and scene.focus_bbox is not None:
        fx, fy, fw, fh = scene.focus_bbox
        focus_bboxes.append(FocusBBox(t_sec=0.0, x=fx, y=fy, w=fw, h=fh))

    cues = generate_caption_cues(scene.narration, speech_dur)

    accent_color = resolved_avatar.pack.accent_color or storyboard.theme.accent_color
    bubble_style = resolved_avatar.pack.bubble_shape or storyboard.theme.bubble_style

    clip_rel = capture_res.clip_path.resolve().relative_to(staging_dir.resolve()).as_posix()
    audio_rel = voice_res.audio_path.resolve().relative_to(staging_dir.resolve()).as_posix()
    _enforce_staging_permissions(staging_dir)

    avatar_provider_label = (
        f"cloud:{a_prov.vendor}"
        if a_prov.name == "cloud" and getattr(a_prov, "vendor", None)
        else a_prov.name
    )
    avatar_video_duration_sec = (
        avatar_res.duration_sec if avatar_res.media_type == "video" else None
    )

    return TimelineScene(
        id=scene.id,
        title=scene.title,
        start_sec=round(start_sec, 3),
        duration_sec=scene_dur,
        clip_path=clip_rel,
        audio_path=audio_rel,
        audio_duration_sec=round(speech_dur, 3),
        amplitude_envelope=envelope,
        focus_bboxes=focus_bboxes,
        zoom_scale=scene.zoom_scale,
        callout=scene.callout,
        dock=scene.dock,
        presenter=TimelinePresenter(
            avatar_id=resolved_avatar.pack.id,
            avatar_name=resolved_avatar.pack.name,
            avatar_media_type=resolved_avatar.pack.media_type,
            avatar_asset_path=avatar_asset_rel,
            avatar_video_path=avatar_video_rel,
            voice_id=resolved_voice.pack.id,
            accent_color=accent_color,
            bubble_style=bubble_style,
            avatar_subject_type=resolved_avatar.pack.consent.subject_type,
            voice_subject_type=resolved_voice.pack.consent.subject_type,
            avatar_provider=avatar_provider_label,
            voice_provider=voice_res.provider_used,
            avatar_video_duration_sec=avatar_video_duration_sec,
        ),
        caption_cues=cues,
    )


def preview_scene(
    storyboard_path: Path | str,
    scene_id: str,
    out_dir: Path | str,
    *,
    voice_provider: str = "auto",
    avatar_provider: str = "auto",
    renderer: str = "auto",
    packs_dir: Path | str | None = None,
    allowed_origins: Sequence[str] | None = None,
    storage_state: Path | str | None = None,
    auth_hook: str | None = None,
    allowed_auth_hooks: Sequence[str] | None = None,
    workspace_root: Path | str | None = None,
    allow_file_roots: Sequence[Path] | None = None,
    use_macos_say: bool = False,
    remotion_dir: Path | str | None = None,
    keep_staging: bool = False,
) -> dict[str, Any]:
    """Render a standalone single-scene preview MP4 + poster JPG without intro/outro."""
    sb_path = _resolve_workspace_input(
        storyboard_path, workspace_root=workspace_root, must_exist=True
    )
    storyboard = load_storyboard(sb_path)
    matching = [s for s in storyboard.scenes if s.id == scene_id]
    if not matching:
        raise ValueError(f"Scene {scene_id!r} not found in storyboard {storyboard.slug!r}")
    scene = matching[0]

    packs_root = resolve_packs_dir(packs_dir)
    out_root = _resolve_workspace_out_dir(out_dir, workspace_root=workspace_root)
    ws_root = Path(workspace_root).resolve() if workspace_root is not None else sb_path.parent.resolve()

    validated_storage: Path | None = None
    if storage_state is not None:
        validated_storage = validate_storage_state(
            storage_state, [ws_root], allowed_origins=allowed_origins
        )

    preview_slug = f"{storyboard.slug}-{scene.id}-preview"
    staging_dir = safe_resolve_under(out_root, f".staging/{preview_slug}", must_exist=False)
    if staging_dir.exists():
        shutil.rmtree(staging_dir)

    reset_cloud_call_budget()
    try:
        staging_dir.mkdir(parents=True, exist_ok=True)
        _enforce_staging_permissions(staging_dir)

        width, height = aspect_ratio_dimensions(storyboard.aspect_ratio)
        tl_scene = _build_scene_assets(
            storyboard,
            scene,
            start_sec=0.0,
            staging_dir=staging_dir,
            packs_root=packs_root,
            width=width,
            height=height,
            voice_provider=voice_provider,
            avatar_provider=avatar_provider,
            use_macos_say=use_macos_say,
            allowed_origins=allowed_origins,
            allow_file_roots=allow_file_roots,
            storage_state=validated_storage,
            auth_hook=auth_hook,
            allowed_auth_hooks=allowed_auth_hooks,
            workspace_root=ws_root,
        )

        timeline = Timeline(
            title=f"{storyboard.title} — {scene.title}",
            slug=preview_slug,
            width=width,
            height=height,
            fps=storyboard.fps,
            renderer="remotion" if renderer == "remotion" else "ffmpeg",
            total_duration_sec=tl_scene.duration_sec,
            theme=storyboard.theme,
            intro=TimelineIntro(enabled=False, title=storyboard.title, subtitle="", duration_sec=0.0),
            outro=TimelineOutro(enabled=False, headline="", cta="", duration_sec=0.0),
            default_presenter=PresenterRef(
                avatar_id=tl_scene.presenter.avatar_id,
                voice_id=tl_scene.presenter.voice_id,
            ),
            scenes=[tl_scene],
            chapters=[
                TimelineChapter(
                    scene_id=tl_scene.id,
                    title=tl_scene.title,
                    start_sec=0.0,
                    end_sec=tl_scene.duration_sec,
                )
            ],
        )

        mp4_path = safe_resolve_under(out_root, f"{preview_slug}.mp4", must_exist=False)
        poster_path = safe_resolve_under(out_root, f"{preview_slug}.poster.jpg", must_exist=False)
        rdir = Path(remotion_dir) if remotion_dir is not None else None
        rendered_mp4, actual_renderer = render_timeline(
            timeline,
            mp4_path,
            staging_dir,
            renderer=renderer,
            remotion_dir=rdir,
        )
        extract_poster(rendered_mp4, poster_path, timeline.total_duration_sec)
    finally:
        reset_cloud_call_budget()
        if not keep_staging:
            _cleanup_staging_dir(staging_dir)

    return {
        "slug": preview_slug,
        "scene_id": scene.id,
        "renderer": actual_renderer,
        "duration_sec": timeline.total_duration_sec,
        "mp4_path": str(rendered_mp4),
        "poster_path": str(poster_path),
    }


def render_tutorial(
    storyboard_path: Path | str,
    out_dir: Path | str,
    *,
    voice_provider: str = "auto",
    avatar_provider: str = "auto",
    renderer: str = "auto",
    packs_dir: Path | str | None = None,
    allowed_origins: Sequence[str] | None = None,
    storage_state: Path | str | None = None,
    auth_hook: str | None = None,
    allowed_auth_hooks: Sequence[str] | None = None,
    workspace_root: Path | str | None = None,
    allow_file_roots: Sequence[Path] | None = None,
    use_macos_say: bool = False,
    remotion_dir: Path | str | None = None,
    auto_publish: bool = True,
    keep_staging: bool = False,
) -> dict[str, Any]:
    """Run the full tutorial-craft render pipeline and emit MP4, VTT, poster, timeline, and manifest."""
    sb_path = _resolve_workspace_input(
        storyboard_path, workspace_root=workspace_root, must_exist=True
    )
    storyboard = load_storyboard(sb_path)
    packs_root = resolve_packs_dir(packs_dir)
    out_root = _resolve_workspace_out_dir(out_dir, workspace_root=workspace_root)
    ws_root = Path(workspace_root).resolve() if workspace_root is not None else sb_path.parent.resolve()

    validated_storage: Path | None = None
    if storage_state is not None:
        validated_storage = validate_storage_state(
            storage_state, [ws_root], allowed_origins=allowed_origins
        )

    # Validate storyboard, packs, and URLs upfront before invoking synthesis/capture.
    validate_storyboard_file(
        sb_path,
        packs_dir=packs_root,
        allowed_origins=allowed_origins,
        workspace_root=workspace_root,
        allow_file_roots=allow_file_roots,
        storage_state=validated_storage,
    )

    staging_dir = safe_resolve_under(out_root, f".staging/{storyboard.slug}", must_exist=False)
    if staging_dir.exists():
        shutil.rmtree(staging_dir)

    reset_cloud_call_budget()
    try:
        staging_dir.mkdir(parents=True, exist_ok=True)
        _enforce_staging_permissions(staging_dir)

        width, height = aspect_ratio_dimensions(storyboard.aspect_ratio)
        intro_dur = effective_intro_duration(storyboard)
        outro_dur = effective_outro_duration(storyboard)

        cursor = intro_dur
        tl_scenes: list[TimelineScene] = []
        chapters: list[TimelineChapter] = []

        for scene in storyboard.scenes:
            tl_scene = _build_scene_assets(
                storyboard,
                scene,
                start_sec=cursor,
                staging_dir=staging_dir,
                packs_root=packs_root,
                width=width,
                height=height,
                voice_provider=voice_provider,
                avatar_provider=avatar_provider,
                use_macos_say=use_macos_say,
                allowed_origins=allowed_origins,
                allow_file_roots=allow_file_roots,
                storage_state=validated_storage,
                auth_hook=auth_hook,
                allowed_auth_hooks=allowed_auth_hooks,
                workspace_root=ws_root,
            )
            tl_scenes.append(tl_scene)
            end_sec = round(cursor + tl_scene.duration_sec, 3)
            chapters.append(
                TimelineChapter(
                    scene_id=tl_scene.id,
                    title=tl_scene.title,
                    start_sec=round(cursor, 3),
                    end_sec=end_sec,
                )
            )
            cursor = end_sec

        total_duration_sec = round(cursor + outro_dur, 3)
        timeline = Timeline(
            title=storyboard.title,
            slug=storyboard.slug,
            width=width,
            height=height,
            fps=storyboard.fps,
            renderer="remotion" if renderer == "remotion" else "ffmpeg",
            total_duration_sec=total_duration_sec,
            theme=storyboard.theme,
            intro=TimelineIntro(
                enabled=storyboard.intro.enabled,
                title=storyboard.title,
                subtitle=storyboard.intro.subtitle,
                duration_sec=intro_dur,
            ),
            outro=TimelineOutro(
                enabled=storyboard.outro.enabled,
                headline=storyboard.outro.headline,
                cta=storyboard.outro.cta,
                duration_sec=outro_dur,
            ),
            default_presenter=storyboard.presenter,
            scenes=tl_scenes,
            chapters=chapters,
        )

        mp4_path = safe_resolve_under(out_root, f"{storyboard.slug}.mp4", must_exist=False)
        vtt_path = safe_resolve_under(out_root, f"{storyboard.slug}.vtt", must_exist=False)
        poster_path = safe_resolve_under(out_root, f"{storyboard.slug}.poster.jpg", must_exist=False)
        timeline_path = safe_resolve_under(
            out_root, f"{storyboard.slug}.timeline.json", must_exist=False
        )

        write_webvtt(timeline, vtt_path)

        rdir = Path(remotion_dir) if remotion_dir is not None else None
        rendered_mp4, actual_renderer = render_timeline(
            timeline,
            mp4_path,
            staging_dir,
            renderer=renderer,
            remotion_dir=rdir,
        )

        final_timeline = timeline.model_copy(
            update={"renderer": "remotion" if actual_renderer == "remotion" else "ffmpeg"}
        )
        timeline_path.write_text(
            json.dumps(final_timeline.model_dump(), indent=2) + "\n",
            encoding="utf-8",
        )

        extract_poster(rendered_mp4, poster_path, final_timeline.total_duration_sec)

        manifest_path: str | None = None
        if auto_publish:
            publish_manifest(out_root)
            manifest_path = str(safe_resolve_under(out_root, "tutorials-manifest.json", must_exist=True))
    finally:
        reset_cloud_call_budget()
        if not keep_staging:
            _cleanup_staging_dir(staging_dir)

    return {
        "slug": final_timeline.slug,
        "title": final_timeline.title,
        "renderer": actual_renderer,
        "duration_sec": final_timeline.total_duration_sec,
        "width": final_timeline.width,
        "height": final_timeline.height,
        "fps": final_timeline.fps,
        "mp4_path": str(rendered_mp4),
        "vtt_path": str(vtt_path),
        "poster_path": str(poster_path),
        "timeline_path": str(timeline_path),
        "manifest_path": manifest_path,
        "chapters": [c.model_dump() for c in final_timeline.chapters],
    }
