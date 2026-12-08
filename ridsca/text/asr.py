"""Speech-to-text: AudioClip (from the media track) -> Transcript."""

from ridsca.core.schema import Check, Transcript, TranscriptSegment


def transcribe(clip, models):
    """Returns (Transcript or None, checks). Timestamps use the clip's clock."""
    try:
        segments, language = models.transcribe(clip.samples)
        transcript = Transcript(
            source=clip.source,
            language=language,
            segments=[TranscriptSegment(**segment) for segment in segments],
        )
        return transcript, [
            Check(
                component="Speech recognition",
                status="partial",
                source=clip.source,
                detail=f"Whisper transcript; detected language {language}. May mishear names, numbers or speech.",
            )
        ]
    except Exception:
        return None, [
            Check(
                component="Speech recognition",
                status="unavailable",
                source=clip.source,
                detail="Whisper unavailable; no transcript inferred.",
            )
        ]


def render(transcript):
    """Timestamped plain text used for rules, retrieval and LLM analysis."""
    return "\n".join(f"[{s.start:.1f}-{s.end:.1f}s] {s.text}" for s in transcript.segments)
