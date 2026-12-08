"""Media detector loaders. Local inference only; pinned revisions from data/models.lock.json."""

from ridsca.core.model_cache import ModelCache


class MediaModels(ModelCache):
    def image_score(self, image):
        def load():
            self._torch()
            from transformers import pipeline

            return pipeline(
                "image-classification",
                model=self.s.image_model,
                revision=self.revision(self.s.image_model),
                device=-1,
                model_kwargs={"use_safetensors": True},
                trust_remote_code=False,
            )

        results = self._get("image", load)(image, top_k=None)
        return fake_score(results)

    def audio_score(self, samples):
        def load():
            self._torch()
            from transformers import pipeline

            return pipeline(
                "audio-classification",
                model=self.s.audio_model,
                revision=self.revision(self.s.audio_model),
                device=-1,
                model_kwargs={"use_safetensors": True},
                trust_remote_code=False,
            )

        results = self._get("audio", load)({"array": samples, "sampling_rate": 16000}, top_k=None)
        return fake_score(results)


def fake_score(results):
    """Never assume LABEL_0 means fake. Unknown model labels fail closed."""
    for row in results:
        if row["label"].casefold() == "fake":
            value = float(row["score"])
            if 0 <= value <= 1:
                return value
    raise ValueError("Explicit fake label missing from detector output")
