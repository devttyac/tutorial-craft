import React from 'react';
import { spring, useCurrentFrame, useVideoConfig } from 'remotion';
import { FocusBBox, ThemeConfig } from '../types';
import { sanitizeHexColor } from '../utils/security';

interface CalloutOverlayProps {
  callout: string | null;
  focusBBox: FocusBBox | null;
  width: number;
  height: number;
  theme: ThemeConfig;
}

export const CalloutOverlay: React.FC<CalloutOverlayProps> = ({
  callout,
  focusBBox,
  width,
  height,
  theme,
}) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  if (!callout || !callout.trim()) {
    return null;
  }

  const accentColor = sanitizeHexColor(theme.accent_color, '#2563eb');

  const pop = spring({
    frame,
    fps,
    config: { damping: 16, stiffness: 150, mass: 0.8 },
  });

  const badgeWidth = Math.min(340, Math.max(170, callout.length * 10 + 42));
  const badgeHeight = 42;

  let left = Math.round((width - badgeWidth) / 2);
  let top = 74;

  if (focusBBox) {
    const centerX = focusBBox.x + focusBBox.w / 2;
    left = Math.round(
      Math.max(16, Math.min(width - badgeWidth - 16, centerX - badgeWidth / 2))
    );
    const preferredAbove = focusBBox.y - badgeHeight - 12;
    if (preferredAbove >= 56) {
      top = Math.round(preferredAbove);
    } else {
      top = Math.round(
        Math.min(height - badgeHeight - 72, focusBBox.y + focusBBox.h + 12)
      );
    }
  }

  return (
    <>
      {focusBBox ? (
        <div
          style={{
            position: 'absolute',
            left: focusBBox.x,
            top: focusBBox.y,
            width: focusBBox.w,
            height: focusBBox.h,
            borderRadius: 10,
            border: `2.5px solid ${accentColor}`,
            boxShadow: `0 0 0 3px ${accentColor}33`,
            pointerEvents: 'none',
            opacity: pop,
          }}
        />
      ) : null}

      <div
        style={{
          position: 'absolute',
          left,
          top,
          minWidth: 140,
          maxWidth: 360,
          padding: '8px 16px',
          borderRadius: 999,
          backgroundColor: accentColor,
          color: '#ffffff',
          fontSize: 16,
          fontWeight: 650,
          lineHeight: 1.25,
          textAlign: 'center',
          boxShadow: '0 10px 24px rgba(0, 0, 0, 0.32)',
          transform: `scale(${0.92 + 0.08 * pop})`,
          opacity: pop,
          pointerEvents: 'none',
          whiteSpace: 'nowrap',
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          fontFamily:
            'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
        }}
      >
        {callout}
      </div>
    </>
  );
};
