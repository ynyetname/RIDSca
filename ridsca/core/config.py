from dataclasses import dataclass, field
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 40 * 1024 * 1024
MAX_FILES = 5
MAX_TEXT = 16000
MAX_CASE_TEXT = 48000


@dataclass(frozen=True)
class Settings:
    mode: str = "baseline"
    threads: int = 2
    llm_repo: str = "Qwen/Qwen3-4B-GGUF"
    llm_file: str = "Qwen3-4B-Q4_K_M.gguf"
    llm_revision: str = "main"
    embed_model: str = "intfloat/multilingual-e5-small"
    rerank_model: str = "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1"
    guard_model: str = "protectai/deberta-v3-base-prompt-injection-v2"
    # Fast scan: a small JSON classifier over embed_model vectors, made by
    # scripts/train_fast_scan.py (e.g. data/fast_scan_head.json). Empty = off.
    fast_scan_head: str = ""
    llm_chunks: int = 3  # ~5,000-character chunks the LLM reads per input (up to ~90 s each on CPU)
    url_index: str = "local_data/url_reputation.csv"
    apk_index: str = "local_data/apk_metadata.sqlite"
    session_ttl: int = 1800
    # Google Safe Browsing API key; empty = off. repr=False keeps it out of logs and errors.
    safe_browsing_key: str = field(default="", repr=False)
    # Tavily key for the search of official advisories; empty = off.
    web_search_key: str = field(default="", repr=False)

    @classmethod
    def from_env(cls):
        values = {}
        for name, spec in cls.__dataclass_fields__.items():
            raw = os.getenv("RIDSCA_" + name.upper(), spec.default)
            values[name] = int(raw) if name in {"threads", "session_ttl", "llm_chunks"} else raw
        if values["mode"] not in {"baseline", "local"}:
            raise ValueError("RIDSCA_MODE must be baseline or local")
        for key in ("safe_browsing_key", "web_search_key"):
            values[key] = values[key].strip()
        values["threads"] = max(1, min(values["threads"], 8))
        values["session_ttl"] = max(60, min(values["session_ttl"], 3600))
        values["llm_chunks"] = max(1, min(values["llm_chunks"], 10))
        return cls(**values)
