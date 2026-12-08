"""Image manipulation detection. Whole-image classifier only; forensic branches and
localization masks are Phase 2."""

import io

from ridsca.core.schema import Check, MediaResult, MediaSignal


def analyze_image(data, parsed, models):
    try:
        from PIL import Image

        with Image.open(io.BytesIO(data)) as im:
            score = models.image_score(im.convert("RGB"))
        return MediaResult(
            signals=[
                MediaSignal(source=parsed.source, modality="image", model=models.s.image_model, raw_score=score)
            ],
            checks=[
                Check(
                    component="Image detector",
                    status="partial",
                    source=parsed.source,
                    detail="Whole-image synthetic-content classifier; not a face-swap detector, edit localizer, or authenticity certification.",
                )
            ],
        )
    except Exception:
        return MediaResult(
            checks=[
                Check(
                    component="Image detector",
                    status="unavailable",
                    source=parsed.source,
                    detail="Model could not produce a score; authenticity remains unknown.",
                )
            ]
        )
