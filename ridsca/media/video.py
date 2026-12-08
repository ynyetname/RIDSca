"""Video analysis: sampled-frame scores only. Face alignment, temporal modelling and
lip-sync are Phase 2."""

import io

from ridsca.core.config import MAX_MEDIA_SECONDS
from ridsca.core.schema import Check, MediaSignal
from .decode import extract_frame

FRAMES = 6


def score_frames(path, parsed, models):
    signals, checks = [], []
    duration = min(float(parsed.metadata.get("duration", 0)), MAX_MEDIA_SECONDS)
    for n in range(FRAMES):
        timestamp = duration * (n + 0.5) / FRAMES
        try:
            from PIL import Image

            with Image.open(io.BytesIO(extract_frame(path, timestamp))) as im:
                score = models.image_score(im.convert("RGB"))
            signals.append(
                MediaSignal(
                    source=parsed.source,
                    modality="video_frame",
                    model=models.s.image_model,
                    raw_score=score,
                    start=round(timestamp, 2),
                )
            )
        except Exception:
            checks.append(
                Check(
                    component="Video frame classifier",
                    status="unavailable",
                    source=parsed.source,
                    detail="Frame extraction or model failed; no whole-video authenticity conclusion.",
                )
            )
            break
    checks.append(
        Check(
            component="Video forensic coverage",
            status="partial",
            source=parsed.source,
            detail="Up to 6 sampled frame scores only. Temporal face-swap detection, lip-sync analysis, face alignment and localization are not implemented.",
        )
    )
    return signals, checks
