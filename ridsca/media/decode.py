"""Media decoding with ffprobe/ffmpeg. Local files and pipes only; no remote protocols."""

from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import tempfile

import numpy as np

from ridsca.core.config import MAX_MEDIA_SECONDS
from ridsca.core.schema import AudioClip
from .quality import measure

SAMPLE_RATE = 16000


@contextmanager
def staged_file(data, ext):
    """Write upload bytes to a private temporary file that is removed afterwards."""
    with tempfile.TemporaryDirectory(prefix="ridsca-media-") as directory:
        path = Path(directory) / ("input" + ext)
        path.write_bytes(data)
        yield path


def probe(path, parsed, kind):
    """Parser-worker step: read container metadata into the ParsedInput."""
    parsed.kind = kind
    proc = subprocess.run(
        [
            "ffprobe",
            "-v",
            "error",
            "-protocol_whitelist",
            "file,pipe",
            "-show_entries",
            "format=duration:stream=codec_type,width,height",
            "-of",
            "json",
            str(path),
        ],
        capture_output=True,
        timeout=10,
        check=True,
    )
    meta = json.loads(proc.stdout)
    streams = meta.get("streams", [])
    duration = float(meta.get("format", {}).get("duration", 0))
    if duration <= 0 or duration > 3600:
        raise ValueError("Invalid duration or media longer than one hour")
    for s in streams:
        if s.get("width", 0) * s.get("height", 0) > 8_300_000:
            raise ValueError("Video exceeds supported resolution")
    parsed.metadata = {"duration": duration, "has_audio": any(s.get("codec_type") == "audio" for s in streams)}
    parsed.add_check("Media container", "complete", f"Container decoded; duration {duration:.1f}s.")


def decode_audio(path, source):
    """Decode the first MAX_MEDIA_SECONDS of audio to 16 kHz mono float32.

    Raises on failure or when there is not enough usable audio.
    """
    result = subprocess.run(
        [
            "ffmpeg",
            "-v",
            "error",
            "-nostdin",
            "-protocol_whitelist",
            "file,pipe",
            "-i",
            str(path),
            "-t",
            str(MAX_MEDIA_SECONDS),
            "-vn",
            "-ac",
            "1",
            "-ar",
            str(SAMPLE_RATE),
            "-f",
            "f32le",
            "pipe:1",
        ],
        capture_output=True,
        timeout=30,
        check=True,
    )
    samples = np.frombuffer(result.stdout, dtype=np.float32).copy()
    if len(samples) < 8000 or not np.isfinite(samples).all():
        raise ValueError("Insufficient usable audio")
    return AudioClip(
        source=source,
        samples=samples,
        duration=len(samples) / SAMPLE_RATE,
        quality=measure(samples),
        sample_rate=SAMPLE_RATE,
    )


def extract_frame(path, timestamp):
    """Return one PNG-encoded frame at `timestamp` seconds, scaled before raster decode."""
    result = subprocess.run(
        [
            "ffmpeg",
            "-v",
            "error",
            "-nostdin",
            "-protocol_whitelist",
            "file,pipe",
            "-ss",
            str(timestamp),
            "-i",
            str(path),
            "-frames:v",
            "1",
            "-vf",
            "scale=640:-2",
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "pipe:1",
        ],
        capture_output=True,
        timeout=15,
        check=True,
    )
    return result.stdout
