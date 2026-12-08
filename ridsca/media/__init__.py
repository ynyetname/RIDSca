"""Media track (owner: Priyanshu): audio/video decoding, quality, voice activity, and
audio / video / image manipulation detection.

Must not import from ridsca.text; the tracks meet only through ridsca.core.schema.
"""

from .audio import prepare_audio, analyze
from .decode import staged_file
from .image import analyze_image

__all__ = ["analyze", "analyze_image", "prepare_audio", "skipped_check", "coverage_checks", "staged_file"]


def skipped_check(parsed):
    from ridsca.core.schema import Check

    return Check(
        component="Media models",
        status="skipped",
        source=parsed.source,
        detail="Baseline mode: no media authenticity model or speech recognition was run.",
    )


def coverage_checks(parsed):
    from ridsca.core.config import MAX_MEDIA_SECONDS
    from ridsca.core.schema import Check

    if parsed.metadata.get("duration", 0) > MAX_MEDIA_SECONDS:
        return [
            Check(
                component="Media coverage",
                status="partial",
                source=parsed.source,
                detail=f"Only the first {MAX_MEDIA_SECONDS}s were analyzed.",
            )
        ]
    return []
