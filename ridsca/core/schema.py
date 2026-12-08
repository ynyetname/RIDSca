"""Shared data contracts between the text and media tracks.

Change a contract only through a GitHub issue labelled `contract`, agreed by both owners,
merged in its own pull request before the feature work that depends on it.
"""

from dataclasses import dataclass, field
from typing import Literal

import numpy as np
from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Finding(Strict):
    id: str
    category: str
    source: str
    title: str
    detail: str
    excerpt: str = ""
    weight: int = Field(default=0, ge=0, le=100)
    method: str = "rule"


class Check(Strict):
    component: str
    status: Literal["complete", "partial", "unavailable", "skipped", "failed"]
    detail: str
    source: str = "case"


class MediaSignal(Strict):
    """Media track -> fusion / UI. One detector score for one input, window or frame."""

    source: str
    modality: Literal["audio", "image", "video_frame", "av_sync"]
    model: str
    raw_score: float = Field(ge=0, le=1)  # higher = more likely manipulated
    start: float | None = None  # seconds, same clock as AudioClip
    end: float | None = None
    reliability: float | None = Field(default=None, ge=0, le=1)  # quality-weighted
    reason: str | None = None  # e.g. "TTS suspected", "lip-sync mismatch"
    calibrated: bool = False
    label: str = "experimental synthetic-content score; not a probability of fraud"


class MediaResult(Strict):
    """Media track -> service: everything a media input produced except the transcript."""

    signals: list[MediaSignal] = Field(default_factory=list)
    checks: list[Check] = Field(default_factory=list)


@dataclass(frozen=True)
class AudioClip:
    """Media track -> text track (in memory, never serialized). Decoded audio of a voice
    note or of a video's audio track. All timestamps in the system are seconds from the
    start of this clip."""

    source: str
    samples: np.ndarray  # float32, mono, 16 kHz
    duration: float  # seconds
    quality: dict  # rms, clipping, near_silent; later snr_db, codec, bitrate, speech_ratio
    speech: list[tuple[float, float]] = field(default_factory=list)  # voice-activity regions
    sample_rate: int = 16000

    @property
    def usable(self):
        """False when the audio is too quiet for speech recognition or spoof scoring."""
        return not self.quality.get("near_silent", False)


class TranscriptSegment(Strict):
    start: float  # seconds, same clock as AudioClip
    end: float
    text: str
    confidence: float | None = None


class Transcript(Strict):
    """Text track: speech-to-text output for one AudioClip."""

    source: str
    language: str | None = None
    segments: list[TranscriptSegment] = Field(default_factory=list)


class Reference(Strict):
    id: str
    title: str
    text: str
    url: str
    score: float = 0
    reviewed_on: str


class ParsedInput(Strict):
    source: str
    kind: str
    text: str = ""
    qr: list[str] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)
    checks: list[Check] = Field(default_factory=list)

    def add_check(self, component, status, detail):
        self.checks.append(Check(component=component, status=status, detail=detail, source=self.source))


class Report(Strict):
    case_id: str
    created_at: str
    mode: str
    risk_score: int | None = None
    risk_band: str = "Inconclusive"
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    checks: list[Check] = Field(default_factory=list)
    media: list[MediaSignal] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    inputs: list[dict] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class SemanticFinding(Strict):
    category: Literal[
        "credentials", "urgency", "remote_access", "advance_fee", "guaranteed_returns", "apk_install"
    ]
    quote: str = Field(min_length=3, max_length=350)


class SemanticResponse(Strict):
    findings: list[SemanticFinding] = Field(default_factory=list, max_length=6)


class ChatSelection(Strict):
    topic: Literal["findings", "actions", "media", "limits", "sources", "out_of_scope"]
    finding_ids: list[str] = Field(default_factory=list, max_length=6)


class EvidenceAudit(Strict):
    supported: bool
