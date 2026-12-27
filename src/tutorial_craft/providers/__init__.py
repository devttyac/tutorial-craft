"""Avatar and voice provider adapters for tutorial-craft."""

from __future__ import annotations

from tutorial_craft.providers.avatar_bubble import BubbleAvatarProvider
from tutorial_craft.providers.avatar_cloud import CloudAvatarProvider
from tutorial_craft.providers.avatar_http_worker import HttpWorkerAvatarProvider
from tutorial_craft.providers.base import (
    AvatarProvider,
    AvatarResult,
    ProviderError,
    VoiceProvider,
    VoiceResult,
    compute_amplitude_envelope,
    get_avatar_provider,
    get_voice_provider,
    resample_envelope,
)
from tutorial_craft.providers.voice_cloud import CloudVoiceProvider
from tutorial_craft.providers.voice_gemini import GeminiVoiceProvider
from tutorial_craft.providers.voice_local import LocalVoiceProvider
from tutorial_craft.providers.voice_mock import MockVoiceProvider

__all__ = [
    "AvatarProvider",
    "AvatarResult",
    "BubbleAvatarProvider",
    "CloudAvatarProvider",
    "CloudVoiceProvider",
    "GeminiVoiceProvider",
    "HttpWorkerAvatarProvider",
    "LocalVoiceProvider",
    "MockVoiceProvider",
    "ProviderError",
    "VoiceProvider",
    "VoiceResult",
    "compute_amplitude_envelope",
    "get_avatar_provider",
    "get_voice_provider",
    "resample_envelope",
]
