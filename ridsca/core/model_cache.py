"""Lazy, pinned model loading shared by both tracks. Local inference only; no paid API."""

import json
from .config import ROOT


class ModelCache:
    """Loads each model on first use and reuses it. Thread safety comes from the service lock."""

    def __init__(self, settings):
        self.s = settings
        self.cache = {}
        self.revisions = json.loads((ROOT / "data/models.lock.json").read_text())

    def revision(self, model):
        return self.revisions.get(model, {}).get("revision", "main")

    def _get(self, name, factory):
        if self.s.mode != "local":
            raise RuntimeError("Local models disabled in baseline mode")
        if name not in self.cache:
            self.cache[name] = factory()
        return self.cache[name]

    def _torch(self):
        import torch

        torch.set_num_threads(self.s.threads)
        return torch
