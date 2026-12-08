"""Audio quality measurements. Not an SNR or reliability calibration yet (Phase 1)."""

import numpy as np

from ridsca.core.schema import Check

SILENCE_RMS = 0.002
CLIPPING_LEVEL = 0.99


def rms(samples):
    return float(np.sqrt(np.mean(samples**2)))


def measure(samples):
    level = rms(samples)
    return {
        "rms": level,
        "clipping": float(np.mean(abs(samples) > CLIPPING_LEVEL)),
        "near_silent": level < SILENCE_RMS,
    }


def quality_checks(clip):
    if not clip.usable:
        return [
            Check(
                component="Audio quality",
                status="partial",
                source=clip.source,
                detail="Near-silence; speech recognition and spoof scoring withheld.",
            )
        ]
    q = clip.quality
    return [
        Check(
            component="Audio quality",
            status="partial" if q["clipping"] > 0.01 else "complete",
            source=clip.source,
            detail=f"RMS={q['rms']:.4f}; clipping fraction={q['clipping']:.4f}. Not an SNR or reliability calibration.",
        )
    ]
