export type BubbleStyle = 'circle' | 'pill';

export type SubjectType = 'self' | 'licensed' | 'synthetic';

export type AvatarProviderKind = 'bubble' | 'cloud' | 'http_worker';

export type VoiceProviderKind = 'gemini' | 'local' | 'cloud' | 'mock';

export type DockPosition =
  | 'bottom-right'
  | 'bottom-left'
  | 'top-right'
  | 'top-left'
  | 'hidden';

export interface ThemeConfig {
  accent_color: string;
  background_color: string;
  surface_color: string;
  text_color: string;
  bubble_style: BubbleStyle;
}

export interface TimelineIntro {
  enabled: boolean;
  title: string;
  subtitle: string;
  duration_sec: number;
}

export interface TimelineOutro {
  enabled: boolean;
  headline: string;
  cta: string;
  duration_sec: number;
}

export interface FocusBBox {
  t_sec: number;
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface CaptionCue {
  start_sec: number;
  end_sec: number;
  text: string;
}

export interface TimelinePresenter {
  avatar_id: string;
  avatar_name: string;
  avatar_media_type: 'image' | 'video';
  avatar_asset_path: string;
  avatar_video_path: string | null;
  avatar_video_duration_sec?: number | null;
  avatar_subject_type?: SubjectType;
  voice_subject_type?: SubjectType;
  avatar_provider?: AvatarProviderKind | string;
  voice_provider?: VoiceProviderKind | string;
  voice_id: string;
  accent_color: string;
  bubble_style: BubbleStyle;
}

export interface TimelineScene {
  id: string;
  title: string;
  start_sec: number;
  duration_sec: number;
  clip_path: string;
  audio_path: string;
  audio_duration_sec: number;
  amplitude_envelope: number[];
  focus_bboxes: FocusBBox[];
  zoom_scale: number;
  callout: string | null;
  dock: DockPosition;
  presenter: TimelinePresenter;
  caption_cues: CaptionCue[];
}

export interface TimelineChapter {
  scene_id: string | null;
  title: string;
  start_sec: number;
  end_sec: number;
}

export interface TimelineProps extends Record<string, unknown> {
  schema_version: '1.0';
  title: string;
  slug: string;
  width: number;
  height: number;
  fps: number;
  renderer: 'remotion' | 'ffmpeg';
  total_duration_sec: number;
  theme: ThemeConfig;
  intro: TimelineIntro;
  outro: TimelineOutro;
  default_presenter?: {
    avatar_id: string;
    voice_id: string;
  } | null;
  scenes: TimelineScene[];
  chapters: TimelineChapter[];
}
