import React from 'react';
import { ThemeConfig } from '../types';
import { sanitizeHexColor } from '../utils/security';

interface ProgressBarProps {
  sceneIndex: number;
  totalScenes: number;
  sceneTitle: string;
  sceneProgress: number;
  overallProgress: number;
  theme: ThemeConfig;
}

export const ProgressBar: React.FC<ProgressBarProps> = ({
  sceneIndex,
  totalScenes,
  sceneTitle,
  overallProgress,
  theme,
}) => {
  const clamped = Math.max(0, Math.min(1, overallProgress));
  const accentColor = sanitizeHexColor(theme.accent_color, '#2563eb');
  const backgroundColor = sanitizeHexColor(theme.background_color, '#0f172a');
  const surfaceColor = sanitizeHexColor(theme.surface_color, '#1e293b');
  const textColor = sanitizeHexColor(theme.text_color, '#f8fafc');

  return (
    <div
      style={{
        position: 'absolute',
        top: 16,
        left: 24,
        right: 24,
        display: 'flex',
        flexDirection: 'column',
        gap: 8,
        pointerEvents: 'none',
        zIndex: 20,
        fontFamily:
          'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
        }}
      >
        <div
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 10,
            padding: '6px 14px',
            borderRadius: 999,
            backgroundColor: `${backgroundColor}d9`,
            border: `1px solid ${surfaceColor}`,
            backdropFilter: 'blur(8px)',
            color: textColor,
            fontSize: 15,
            fontWeight: 600,
            boxShadow: '0 6px 18px rgba(0, 0, 0, 0.25)',
          }}
        >
          <span
            style={{
              padding: '2px 8px',
              borderRadius: 999,
              backgroundColor: accentColor,
              color: '#ffffff',
              fontSize: 12,
              fontWeight: 700,
            }}
          >
            {sceneIndex + 1}/{totalScenes}
          </span>
          <span>{sceneTitle}</span>
        </div>
      </div>

      <div
        style={{
          width: '100%',
          height: 4,
          borderRadius: 999,
          backgroundColor: `${surfaceColor}b3`,
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            width: `${(clamped * 100).toFixed(2)}%`,
            height: '100%',
            borderRadius: 999,
            background: `linear-gradient(90deg, ${accentColor}, #38bdf8)`,
          }}
        />
      </div>
    </div>
  );
};
