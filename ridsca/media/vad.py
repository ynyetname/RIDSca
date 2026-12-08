"""Windowing for spoof scoring. Energy gating only; real voice-activity detection is Phase 1."""

from .quality import SILENCE_RMS, rms

WINDOW_SECONDS = 4
STRIDE_SECONDS = 2


def windows(clip):
    """Yield (start_sample, window) pairs: 4 s windows every 2 s, skipping quiet windows."""
    samples, rate = clip.samples, clip.sample_rate
    size, stride, minimum = WINDOW_SECONDS * rate, STRIDE_SECONDS * rate, rate // 2
    for start in range(0, max(1, len(samples) - minimum), stride):
        window = samples[start : start + size]
        if len(window) < minimum or rms(window) < SILENCE_RMS:
            continue
        yield start, window
        if start + size >= len(samples):
            break
