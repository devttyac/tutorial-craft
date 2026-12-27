import React from 'react';
import {
  Img,
  Loop,
  OffthreadVideo,
  interpolate,
  spring,
  useCurrentFrame,
  useVideoConfig,
} from 'remotion';
import { DockPosition, ThemeConfig, TimelinePresenter } from '../types';
import { sanitizeHexColor, sanitizeMediaSrc } from '../utils/security';

interface LivePresenterBubbleProps {
  presenter: TimelinePresenter;
  dock: DockPosition;
  previousDock: DockPosition;
  frameInScene: number;
  amplitudeEnvelope: number[];
  canvasWidth: number;
  canvasHeight: number;
  theme: ThemeConfig;
}

const MARGIN_X = 28;
const MARGIN_Y = 28;
const WAVE_BARS = 20;

function bubbleDimensions(
  style: 'circle' | 'pill',
  canvasWidth: number,
  canvasHeight: number
): { width: number; height: number } {
  const minDim = Math.min(canvasWidth, canvasHeight);
  if (style === 'pill') {
    const h = Math.round(Math.max(120, Math.min(168, minDim * 0.21)));
    const w = Math.round(h * 1.45);
    return { width: w, height: h };
  }
  const size = Math.round(Math.max(128, Math.min(176, minDim * 0.22)));
  return { width: size, height: size };
}

function dockCoords(
  dock: DockPosition,
  bubbleW: number,
  bubbleH: number,
  canvasWidth: number,
  canvasHeight: number
): { x: number; y: number; visible: number } {
  const topY = MARGIN_Y + 42;
  const bottomY = canvasHeight - bubbleH - MARGIN_Y - 24;
  const leftX = MARGIN_X;
  const rightX = canvasWidth - bubbleW - MARGIN_X;

  switch (dock) {
    case 'top-left':
      return { x: leftX, y: topY, visible: 1 };
    case 'top-right':
      return { x: rightX, y: topY, visible: 1 };
    case 'bottom-left':
      return { x: leftX, y: bottomY, visible: 1 };
    case 'bottom-right':
      return { x: rightX, y: bottomY, visible: 1 };
    case 'hidden':
    default:
      return { x: rightX, y: bottomY + 18, visible: 0 };
  }
}

export const LivePresenterBubble: React.FC<LivePresenterBubbleProps> = ({
  presenter,
  dock,
  previousDock,
  frameInScene,
  amplitudeEnvelope,
  canvasWidth,
  canvasHeight,
  theme,
}) => {
  const globalFrame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const effectiveStyle = presenter.bubble_style || theme.bubble_style || 'circle';
  const safeThemeAccent = sanitizeHexColor(theme.accent_color, '#2563eb');
  const safeThemeSurface = sanitizeHexColor(theme.surface_color, '#1e293b');
  const accent = sanitizeHexColor(presenter.accent_color, safeThemeAccent);
  const { width: bubbleW, height: bubbleH } = bubbleDimensions(
    effectiveStyle,
    canvasWidth,
    canvasHeight
  );

  const clampedIdx = Math.max(
    0,
    Math.min(Math.max(0, amplitudeEnvelope.length - 1), frameInScene)
  );
  const amplitude =
    amplitudeEnvelope.length > 0 ? Math.max(0, Math.min(1, amplitudeEnvelope[clampedIdx])) : 0;

  const transition = spring({
    frame: frameInScene,
    fps,
    config: { damping: 20, stiffness: 135, mass: 0.9 },
  });

  const fromPos = dockCoords(
    previousDock === 'hidden' ? dock : previousDock,
    bubbleW,
    bubbleH,
    canvasWidth,
    canvasHeight
  );
  const toPos = dockCoords(dock, bubbleW, bubbleH, canvasWidth, canvasHeight);

  const x =
    previousDock === 'hidden' || dock === previousDock
      ? toPos.x
      : interpolate(transition, [0, 1], [fromPos.x, toPos.x]);
  const y =
    previousDock === 'hidden' || dock === previousDock
      ? toPos.y
      : interpolate(transition, [0, 1], [fromPos.y, toPos.y]);

  const opacity =
    dock === 'hidden'
      ? interpolate(transition, [0, 1], [previousDock === 'hidden' ? 0 : 1, 0])
      : previousDock === 'hidden'
      ? transition
      : 1;

  const isSpeaking = amplitude > 0.08;
  const haloAngle = isSpeaking ? (globalFrame * 5.2) % 360 : (globalFrame * 0.8) % 360;
  const haloScale = 1 + amplitude * 0.055;
  const borderRadius = effectiveStyle === 'circle' ? '50%' : `${Math.round(bubbleH / 2)}px`;

  const videoSrc = sanitizeMediaSrc(presenter.avatar_video_path);
  const fallbackSrc = sanitizeMediaSrc(presenter.avatar_asset_path);
  const useVideo = Boolean(videoSrc) || presenter.avatar_media_type === 'video';
  const mediaSrc = videoSrc || fallbackSrc;

  const avatarVideoDurationSec =
    typeof presenter.avatar_video_duration_sec === 'number' &&
    Number.isFinite(presenter.avatar_video_duration_sec) &&
    presenter.avatar_video_duration_sec > 0
      ? presenter.avatar_video_duration_sec
      : null;

  const shouldLoopIdleVideo =
    presenter.avatar_media_type === 'video' &&
    (!presenter.avatar_video_path || presenter.avatar_provider === 'bubble') &&
    avatarVideoDurationSec !== null;

  const ringSizePad = 14;
  const svgW = bubbleW + ringSizePad * 2;
  const svgH = bubbleH + ringSizePad * 2;
  const cx = svgW / 2;
  const cy = svgH / 2;
  const rx = bubbleW / 2 + 5;
  const ry = bubbleH / 2 + 5;

  return (
    <div
      style={{
        position: 'absolute',
        left: x,
        top: y,
        width: bubbleW,
        height: bubbleH,
        opacity,
        pointerEvents: 'none',
        zIndex: 30,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
      }}
    >
      {/* Audio-reactive radial SVG waveform ring */}
      <svg
        width={svgW}
        height={svgH}
        viewBox={`0 0 ${svgW} ${svgH}`}
        style={{
          position: 'absolute',
          left: -ringSizePad,
          top: -ringSizePad,
          overflow: 'visible',
          pointerEvents: 'none',
        }}
      >
        {Array.from({ length: WAVE_BARS }).map((_, idx) => {
          const theta = (idx / WAVE_BARS) * Math.PI * 2 - Math.PI / 2;
          const harmonic =
            0.55 +
            0.45 * Math.sin(globalFrame * 0.35 + idx * 0.9);
          const barLen = 2.5 + amplitude * 11 * harmonic;
          const x1 = cx + Math.cos(theta) * rx;
          const y1 = cy + Math.sin(theta) * ry;
          const x2 = cx + Math.cos(theta) * (rx + barLen);
          const y2 = cy + Math.sin(theta) * (ry + barLen);
          return (
            <line
              key={idx}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              stroke={idx % 2 === 0 ? accent : '#38bdf8'}
              strokeWidth={2.4}
              strokeLinecap="round"
              strokeOpacity={0.28 + amplitude * 0.72}
            />
          );
        })}
      </svg>

      {/* Multi-stop Google-Live conic-gradient speaking halo */}
      <div
        style={{
          width: bubbleW,
          height: bubbleH,
          borderRadius,
          padding: 4,
          transform: `scale(${haloScale.toFixed(4)})`,
          background: `conic-gradient(from ${haloAngle.toFixed(1)}deg, ${accent}, #38bdf8, #818cf8, #2dd4bf, ${accent})`,
          boxShadow: isSpeaking
            ? `0 12px 32px rgba(0, 0, 0, 0.45), 0 0 ${14 + Math.round(amplitude * 22)}px ${accent}99`
            : '0 10px 26px rgba(0, 0, 0, 0.38)',
        }}
      >
        <div
          style={{
            width: '100%',
            height: '100%',
            borderRadius,
            overflow: 'hidden',
            backgroundColor: safeThemeSurface,
            border: '2px solid rgba(255, 255, 255, 0.22)',
          }}
        >
          {!mediaSrc ? null : useVideo ? (
            shouldLoopIdleVideo && avatarVideoDurationSec !== null ? (
              <Loop
                durationInFrames={Math.max(
                  1,
                  Math.round(avatarVideoDurationSec * fps)
                )}
                layout="none"
              >
                <OffthreadVideo
                  src={mediaSrc}
                  muted
                  style={{
                    width: '100%',
                    height: '100%',
                    objectFit: 'cover',
                  }}
                />
              </Loop>
            ) : (
              <OffthreadVideo
                src={mediaSrc}
                muted
                style={{
                  width: '100%',
                  height: '100%',
                  objectFit: 'cover',
                }}
              />
            )
          ) : (
            <Img
              src={mediaSrc}
              style={{
                width: '100%',
                height: '100%',
                objectFit: 'cover',
              }}
            />
          )}
        </div>
      </div>

      {/* Presenter name pill */}
      <div
        style={{
          marginTop: -12,
          padding: '3px 12px',
          borderRadius: 999,
          backgroundColor: 'rgba(15, 23, 42, 0.92)',
          border: `1px solid ${accent}aa`,
          color: '#f8fafc',
          fontSize: 13,
          fontWeight: 650,
          letterSpacing: '0.01em',
          boxShadow: '0 4px 12px rgba(0, 0, 0, 0.35)',
          whiteSpace: 'nowrap',
          fontFamily:
            'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
        }}
      >
        {presenter.avatar_name}
      </div>
    </div>
  );
};
