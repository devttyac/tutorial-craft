import React from 'react';
import {
  AbsoluteFill,
  interpolate,
  spring,
  useCurrentFrame,
  useVideoConfig,
} from 'remotion';
import { ThemeConfig } from '../types';
import { sanitizeHexColor } from '../utils/security';

interface TitleCardProps {
  mode: 'intro' | 'outro';
  headline: string;
  subline: string;
  theme: ThemeConfig;
}

export const TitleCard: React.FC<TitleCardProps> = ({
  mode,
  headline,
  subline,
  theme,
}) => {
  const frame = useCurrentFrame();
  const { fps, durationInFrames } = useVideoConfig();

  const accentColor = sanitizeHexColor(theme.accent_color, '#2563eb');
  const backgroundColor = sanitizeHexColor(theme.background_color, '#0f172a');
  const surfaceColor = sanitizeHexColor(theme.surface_color, '#1e293b');
  const textColor = sanitizeHexColor(theme.text_color, '#f8fafc');

  const enter = spring({
    frame,
    fps,
    config: { damping: 18, stiffness: 120, mass: 0.9 },
  });

  const exitOpacity =
    durationInFrames > 14
      ? interpolate(
          frame,
          [durationInFrames - 10, durationInFrames - 1],
          [1, 0],
          { extrapolateLeft: 'clamp', extrapolateRight: 'clamp' }
        )
      : 1;

  const opacity = Math.min(enter, exitOpacity);
  const translateY = interpolate(enter, [0, 1], [24, 0]);

  return (
    <AbsoluteFill
      style={{
        background: `radial-gradient(circle at 22% 20%, ${accentColor}33 0%, ${backgroundColor} 60%)`,
        backgroundColor,
        color: textColor,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '64px',
        fontFamily:
          'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
      }}
    >
      <div
        style={{
          opacity,
          transform: `translateY(${translateY}px)`,
          maxWidth: '82%',
          textAlign: 'center',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          gap: '18px',
        }}
      >
        <div
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            padding: '6px 16px',
            borderRadius: '999px',
            backgroundColor: `${surfaceColor}e6`,
            border: `1px solid ${accentColor}66`,
            fontSize: 16,
            fontWeight: 600,
            letterSpacing: '0.06em',
            textTransform: 'uppercase',
            color: textColor,
          }}
        >
          <span
            style={{
              width: 8,
              height: 8,
              borderRadius: '50%',
              backgroundColor: accentColor,
              display: 'inline-block',
            }}
          />
          {mode === 'intro' ? 'Guided Walkthrough' : 'Walkthrough Complete'}
        </div>

        <h1
          style={{
            margin: 0,
            fontSize: 54,
            lineHeight: 1.12,
            fontWeight: 750,
            letterSpacing: '-0.025em',
            color: textColor,
          }}
        >
          {headline}
        </h1>

        {subline ? (
          <p
            style={{
              margin: 0,
              fontSize: 24,
              lineHeight: 1.4,
              fontWeight: 500,
              color: `${textColor}cc`,
              maxWidth: '760px',
            }}
          >
            {subline}
          </p>
        ) : null}
      </div>
    </AbsoluteFill>
  );
};
