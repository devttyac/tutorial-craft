import React from 'react';
import {
  AbsoluteFill,
  Audio,
  OffthreadVideo,
  Sequence,
  spring,
  useCurrentFrame,
  useVideoConfig,
} from 'remotion';
import { CalloutOverlay } from './components/CalloutOverlay';
import { CaptionsOverlay } from './components/CaptionsOverlay';
import { LivePresenterBubble } from './components/LivePresenterBubble';
import { ProgressBar } from './components/ProgressBar';
import { TitleCard } from './components/TitleCard';
import { FocusBBox, ThemeConfig, TimelineProps, TimelineScene } from './types';
import { sanitizeHexColor, sanitizeMediaSrc } from './utils/security';

interface SceneViewProps {
  scene: TimelineScene;
  sceneIndex: number;
  totalScenes: number;
  previousDock: TimelineScene['dock'];
  width: number;
  height: number;
  totalDurationSec: number;
  theme: ThemeConfig;
}

function selectFocusBBox(
  bboxes: FocusBBox[],
  sceneTimeSec: number
): FocusBBox | null {
  if (!bboxes || bboxes.length === 0) {
    return null;
  }
  let chosen = bboxes[0];
  for (const box of bboxes) {
    if (box.t_sec <= sceneTimeSec) {
      chosen = box;
    } else {
      break;
    }
  }
  return chosen;
}

const SceneView: React.FC<SceneViewProps> = ({
  scene,
  sceneIndex,
  totalScenes,
  previousDock,
  width,
  height,
  totalDurationSec,
  theme,
}) => {
  const frameInScene = useCurrentFrame();
  const { fps, durationInFrames } = useVideoConfig();
  const sceneTimeSec = frameInScene / fps;

  const activeBBox = selectFocusBBox(scene.focus_bboxes, sceneTimeSec);
  const targetZoom =
    activeBBox && scene.zoom_scale > 1.0 ? scene.zoom_scale : 1.0;

  const zoomEase = spring({
    frame: frameInScene,
    fps,
    config: { damping: 22, stiffness: 110, mass: 1 },
  });

  const currentScale = 1 + (targetZoom - 1) * zoomEase;

  let tx = 0;
  let ty = 0;
  if (activeBBox && currentScale > 1.001) {
    const cx = activeBBox.x + activeBBox.w / 2;
    const cy = activeBBox.y + activeBBox.h / 2;
    const rawTx = width / 2 - cx * currentScale;
    const rawTy = height / 2 - cy * currentScale;
    const minTx = width * (1 - currentScale);
    const minTy = height * (1 - currentScale);
    tx = Math.max(minTx, Math.min(0, rawTx));
    ty = Math.max(minTy, Math.min(0, rawTy));
  }

  const safeTheme: ThemeConfig = {
    ...theme,
    accent_color: sanitizeHexColor(theme.accent_color, '#2563eb'),
    background_color: sanitizeHexColor(theme.background_color, '#0f172a'),
    surface_color: sanitizeHexColor(theme.surface_color, '#1e293b'),
    text_color: sanitizeHexColor(theme.text_color, '#f8fafc'),
  };
  const safeClipSrc = sanitizeMediaSrc(scene.clip_path);
  const safeAudioSrc = sanitizeMediaSrc(scene.audio_path);

  const globalTimeSec = scene.start_sec + sceneTimeSec;
  const overallProgress =
    totalDurationSec > 0 ? globalTimeSec / totalDurationSec : 0;
  const sceneProgress =
    durationInFrames > 0 ? frameInScene / durationInFrames : 0;

  return (
    <AbsoluteFill style={{ backgroundColor: safeTheme.background_color }}>
      {/* Zoomed camera container: clip + CalloutOverlay share exact coordinate transform */}
      <div
        style={{
          position: 'absolute',
          left: 0,
          top: 0,
          width,
          height,
          transformOrigin: '0 0',
          transform: `translate(${tx.toFixed(2)}px, ${ty.toFixed(2)}px) scale(${currentScale.toFixed(4)})`,
        }}
      >
        {safeClipSrc ? (
          <OffthreadVideo
            src={safeClipSrc}
            muted
            style={{
              width: '100%',
              height: '100%',
              objectFit: 'cover',
            }}
          />
        ) : null}

        <CalloutOverlay
          callout={scene.callout}
          focusBBox={activeBBox}
          width={width}
          height={height}
          theme={safeTheme}
        />
      </div>

      {/* Sole audio source for scene narration */}
      {safeAudioSrc ? <Audio src={safeAudioSrc} /> : null}

      <ProgressBar
        sceneIndex={sceneIndex}
        totalScenes={totalScenes}
        sceneTitle={scene.title}
        sceneProgress={sceneProgress}
        overallProgress={overallProgress}
        theme={safeTheme}
      />

      <CaptionsOverlay
        cues={scene.caption_cues}
        sceneTimeSec={sceneTimeSec}
        theme={safeTheme}
      />

      <LivePresenterBubble
        presenter={scene.presenter}
        dock={scene.dock}
        previousDock={previousDock}
        frameInScene={frameInScene}
        amplitudeEnvelope={scene.amplitude_envelope}
        canvasWidth={width}
        canvasHeight={height}
        theme={safeTheme}
      />
    </AbsoluteFill>
  );
};

export const TutorialComposition: React.FC<TimelineProps> = (props) => {
  const { width, height, fps, total_duration_sec, theme, intro, outro, scenes } =
    props;

  const safeTheme: ThemeConfig = {
    ...theme,
    accent_color: sanitizeHexColor(theme.accent_color, '#2563eb'),
    background_color: sanitizeHexColor(theme.background_color, '#0f172a'),
    surface_color: sanitizeHexColor(theme.surface_color, '#1e293b'),
    text_color: sanitizeHexColor(theme.text_color, '#f8fafc'),
  };

  const introFrames = intro.enabled
    ? Math.max(1, Math.round(intro.duration_sec * fps))
    : 0;
  const outroFrames = outro.enabled
    ? Math.max(1, Math.round(outro.duration_sec * fps))
    : 0;

  let prevEndFrame = introFrames;
  const scenePlacements = scenes.map((scene) => {
    const sceneStartFrame = prevEndFrame;
    const nextBoundaryFrame = Math.max(
      sceneStartFrame + 1,
      Math.round((scene.start_sec + scene.duration_sec) * fps)
    );
    const durationInFrames = nextBoundaryFrame - sceneStartFrame;
    prevEndFrame = nextBoundaryFrame;
    return {
      scene,
      fromFrame: sceneStartFrame,
      durationInFrames,
    };
  });

  const outroStartFrame = prevEndFrame;

  return (
    <AbsoluteFill style={{ backgroundColor: safeTheme.background_color }}>
      {intro.enabled && introFrames > 0 ? (
        <Sequence from={0} durationInFrames={introFrames} name="Intro">
          <TitleCard
            mode="intro"
            headline={intro.title}
            subline={intro.subtitle}
            theme={safeTheme}
          />
        </Sequence>
      ) : null}

      {scenePlacements.map(({ scene, fromFrame, durationInFrames }, index) => {
        const previousDock = index > 0 ? scenes[index - 1].dock : scene.dock;

        return (
          <Sequence
            key={scene.id}
            from={fromFrame}
            durationInFrames={durationInFrames}
            name={`Scene-${scene.id}`}
          >
            <SceneView
              scene={scene}
              sceneIndex={index}
              totalScenes={scenes.length}
              previousDock={previousDock}
              width={width}
              height={height}
              totalDurationSec={total_duration_sec}
              theme={safeTheme}
            />
          </Sequence>
        );
      })}

      {outro.enabled && outroFrames > 0 ? (
        <Sequence
          from={outroStartFrame}
          durationInFrames={outroFrames}
          name="Outro"
        >
          <TitleCard
            mode="outro"
            headline={outro.headline}
            subline={outro.cta}
            theme={safeTheme}
          />
        </Sequence>
      ) : null}
    </AbsoluteFill>
  );
};
