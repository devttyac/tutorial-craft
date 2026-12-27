import React from 'react';
import { CaptionCue, ThemeConfig } from '../types';
import { sanitizeHexColor } from '../utils/security';

interface CaptionsOverlayProps {
  cues: CaptionCue[];
  sceneTimeSec: number;
  theme: ThemeConfig;
}

export const CaptionsOverlay: React.FC<CaptionsOverlayProps> = ({
  cues,
  sceneTimeSec,
  theme,
}) => {
  const activeCue = cues.find(
    (cue) => sceneTimeSec >= cue.start_sec && sceneTimeSec <= cue.end_sec + 0.08
  );

  if (!activeCue || !activeCue.text.trim()) {
    return null;
  }

  const surfaceColor = sanitizeHexColor(theme.surface_color, '#1e293b');
  const textColor = sanitizeHexColor(theme.text_color, '#f8fafc');

  return (
    <div
      style={{
        position: 'absolute',
        left: 0,
        right: 0,
        bottom: 24,
        display: 'flex',
        justifyContent: 'center',
        padding: '0 140px',
        pointerEvents: 'none',
        zIndex: 25,
        fontFamily:
          'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
      }}
    >
      <div
        style={{
          backgroundColor: 'rgba(15, 23, 42, 0.86)',
          color: textColor,
          border: `1px solid ${surfaceColor}`,
          borderRadius: 12,
          padding: '10px 18px',
          fontSize: 20,
          lineHeight: 1.35,
          fontWeight: 550,
          textAlign: 'center',
          maxWidth: '820px',
          boxShadow: '0 8px 24px rgba(0, 0, 0, 0.35)',
        }}
      >
        {activeCue.text}
      </div>
    </div>
  );
};
