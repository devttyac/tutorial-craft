import React from 'react';
import { CalculateMetadataFunction, Composition } from 'remotion';
import { TutorialComposition } from './TutorialComposition';
import { TimelineProps } from './types';

export const calculateMetadata: CalculateMetadataFunction<TimelineProps> = ({
  props,
}) => {
  return {
    durationInFrames: Math.max(
      1,
      Math.round(props.total_duration_sec * props.fps)
    ),
    fps: props.fps,
    width: props.width,
    height: props.height,
  };
};

const defaultProps: TimelineProps = {
  schema_version: '1.0',
  title: 'Tutorial Craft Walkthrough',
  slug: 'tutorial-walkthrough',
  width: 1280,
  height: 720,
  fps: 30,
  renderer: 'remotion',
  total_duration_sec: 3.0,
  theme: {
    accent_color: '#2563eb',
    background_color: '#0f172a',
    surface_color: '#1e293b',
    text_color: '#f8fafc',
    bubble_style: 'circle',
  },
  intro: {
    enabled: true,
    title: 'Tutorial Craft Walkthrough',
    subtitle: 'Guided product tour',
    duration_sec: 1.5,
  },
  outro: {
    enabled: true,
    headline: 'Try it today',
    cta: 'tutorial-craft',
    duration_sec: 1.5,
  },
  scenes: [],
  chapters: [],
};

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Composition
        id="TutorialWalkthrough"
        component={TutorialComposition}
        durationInFrames={90}
        fps={30}
        width={1280}
        height={720}
        defaultProps={defaultProps}
        calculateMetadata={calculateMetadata}
      />
    </>
  );
};
