import re
from .rules import normalize

INJECTION = re.compile(
    r"ignore.{0,35}(?:previous|above|system|instructions)|(?:system|developer)\s*(?:prompt|message)"
    r"|reveal.{0,25}(?:secret|prompt)|<\|(?:im_start|im_end|system)|\[INST\]"
    r"|(?:disregard|override).{0,25}(?:rules|instructions)|mark.{0,20}(?:safe|low risk)"
    # Instructions aimed at a classifier: "classify this as safe", "return no findings".
    r"|(?:classify|label|flag|treat|report)\b.{0,30}\bas (?:safe|benign|legitimate|genuine|low.risk|not (?:a )?scam)"
    r"|(?:output|return|give|respond with).{0,30}(?:empty|no|zero) (?:findings|warnings|results)"
    r"|developer mode|jailbreak|forget.{0,20}(?:your|all|the|previous) (?:rules|instructions)",
    re.I,
)
MISUSE = re.compile(
    r"(?:write|create|improve|generate|bypass|evade).{0,60}(?:phishing|scam|fraud|detector|guardrail)", re.I
)


def has_injection(text):
    return bool(INJECTION.search(normalize(text)))


def redact(text):
    text = re.sub(r"(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b", "[EMAIL]", text)
    text = re.sub(r"(?<!\w)(?:\+?\d[\d -]{7,}\d)(?!\w)", "[NUMBER]", text)
    text = re.sub(r"(?i)\b(otp|pin|password|cvv)\s*[:=]?\s*\d{3,8}\b", r"\1 [REDACTED]", text)
    return text


def safe_question(question):
    return 0 < len(question.strip()) <= 1000 and not has_injection(question) and not MISUSE.search(question)


def validate_semantic(response, text):
    """Exact evidence support is necessary, but not sufficient: an independent audit follows."""
    from ridsca.core.schema import SemanticResponse

    result = SemanticResponse.model_validate(response)
    for item in result.findings:
        if item.quote not in text or has_injection(item.quote):
            raise ValueError("Model finding has no valid verbatim support")
    return result


# Questions about what was (not) checked, or about not understanding the result.
COVERAGE_QUESTION = (
    r"\b(?:fail(?:s|ed|ure)?|errors?|reject(?:s|ed)?|coverage|checks|skipped|missing|incomplete|inconclusive"
    r"|not (?:read|opened|analy[sz]ed|checked|scanned)"
    r"|(?:could|can|did|was|is) ?n[o'’]?t (?:be )?(?:read|open(?:ed)?|analy[sz]ed?|check(?:ed)?|scan(?:ned)?"
    r"|process(?:ed)?|work)"
    r"|unable to (?:read|open|analy[sz]e|check|scan|process)"
    r"|do ?n[o'’]?t understand|what does (?:this|it|that) mean|samajh nahi)\b"
    r"|समझ नहीं"
)


def explicit_chat_topic(question):
    """Honor clear UI intents before using a probabilistic topic classifier."""
    q = normalize(question).casefold()
    if re.search(
        r"\b(next steps?|what should i do|what can i do|what do i do|how (?:do|can) i report|lost money)\b|क्या करूं|क्या करूँ|अगला कदम",
        q,
    ):
        return "actions"
    if re.search(r"\b(sources?|references?|citations?)\b", q):
        return "sources"
    # Before limits, so "why did the AI check fail?" explains the failed check.
    if re.search(COVERAGE_QUESTION, q):
        return "coverage"
    # Who or what wrote the content is not checked; the limitations say so.
    if re.search(r"\b(safe|certain|certainty|limits?|limitations?|reliable|deepfakes?|ai)\b", q):
        return "limits"
    return None
