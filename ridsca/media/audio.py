"""Audio preparation and spoof scoring for voice notes and video soundtracks."""

from ridsca.core.schema import Check, MediaResult, MediaSignal
from .decode import decode_audio
from .quality import quality_checks
from .vad import windows
from .video import score_frames


def prepare_audio(path, parsed):
    """Decode the input's audio track. Returns (AudioClip or None, checks).

    The clip is handed to the text track for speech-to-text and back to `analyze` for
    spoof scoring, so both use the same samples and the same clock.
    """
    if not parsed.metadata.get("has_audio"):
        return None, [
            Check(component="Audio stream", status="skipped", source=parsed.source, detail="No audio stream found.")
        ]
    try:
        clip = decode_audio(path, parsed.source)
    except Exception:
        return None, [
            Check(
                component="Audio decoding",
                status="failed",
                source=parsed.source,
                detail="Unable to obtain usable bounded audio.",
            )
        ]
    return clip, quality_checks(clip)


def score_audio(clip, models):
    signals, scored = [], 0
    try:
        for start, window in windows(clip):
            signals.append(
                MediaSignal(
                    source=clip.source,
                    modality="audio",
                    model=models.s.audio_model,
                    raw_score=models.audio_score(window),
                    start=start / clip.sample_rate,
                    end=(start + len(window)) / clip.sample_rate,
                )
            )
            scored += 1
        check = Check(
            component="Audio spoof detector",
            status="partial",
            source=clip.source,
            detail=f"Scored {scored} windows. Uncalibrated Wav2Vec2 classifier; real-world and language generalization unverified.",
        )
    except Exception:
        check = Check(
            component="Audio spoof detector",
            status="unavailable",
            source=clip.source,
            detail="Detector failed; any completed windows are partial only.",
        )
    return signals, [check]


def analyze(path, clip, parsed, models):
    """Spoof-score the clip (if usable) and, for video, the sampled frames."""
    result = MediaResult()
    if clip is not None and clip.usable:
        signals, checks = score_audio(clip, models)
        result.signals += signals
        result.checks += checks
    if parsed.kind == "video":
        signals, checks = score_frames(path, parsed, models)
        result.signals += signals
        result.checks += checks
    return result
