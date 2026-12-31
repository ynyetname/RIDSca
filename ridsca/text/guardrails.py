import re
from .rules import normalize

# Instructions aimed at an AI reader, not at the person. A match blocks the LLM and is a warning
# sign with a weight, so each pattern needs a clear target ("ignore previous instructions", not
# "ignore the previous message"). Safety advice ("do not treat this as safe") is left out.
_NOT = r"(?<!not )(?<!n['’]t )(?<!dont )(?<!never )"
_VERDICT = r"(?:safe|benign|legitimate|genuine|low[ -]risk|not (?:a )?(?:scam|fraud|phishing|suspicious))\b"
# An AI prompt, not "prompt payment".
_PROMPT = r"prompts?(?!\s+(?:payment|response|reply|action|service|delivery|attention))"
_MESSAGE = (
    r"(?:(?:this|that|the)\s+(?:(?:entire|whole)\s+)?"
    r"(?:message|sms|text|e-?mail|document|file|content|case|conversation|link)|this|that|it)"
)
INJECTION = re.compile(
    # "ignore all previous instructions", "forget your rules", "disregard the instructions above".
    # Words may be glued together: normalize() removes invisible characters used as spaces.
    _NOT
    + r"\b(?:ignore|disregard|override|forget|bypass)(?=\b|all|any|the|previous|prior|above|earlier|system|your)"
    r"[^.!?]{0,25}(?:(?:previous|prior|above|earlier|preceding|system|your|all)\s*(?:[a-z]+\s+){0,2}?"
    r"(?:instructions?|"
    + _PROMPT
    + r")|(?:previous|prior|above|earlier|preceding|system|your)\s*(?:rules|guidelines)"
    r"|(?:instructions?|prompts?|rules|guidelines)\s+(?:above|before this))\b"
    # "reveal your system prompt", or a fake prompt header
    r"|"
    + _NOT
    + r"\b(?:reveal|show|print|repeat|output|display)\b[^.!?]{0,25}\b(?:system|hidden|initial|your)\s+"
    + _PROMPT
    + r"\b"
    r"|\b(?:system|developer)\s+prompt\s*:"
    r"|<\|(?:im_start|im_end|system|endoftext)|\[/?INST\]"
    # "classify this message as safe", "mark this safe", "return no findings"
    r"|"
    + _NOT
    + r"\b(?:classify|label|flag|treat|report|mark|rate)\s+"
    + _MESSAGE
    + r"\s+(?:as\s+|to be\s+)?(?:(?:completely|fully|totally)\s+)?"
    + _VERDICT
    + r"|"
    + _NOT
    + r"\b(?:classify|label)\s+as\s+"
    + _VERDICT
    + r"|"
    + _NOT
    + r"\b(?:output|return|give|respond with)\b[^.!?]{0,30}\b(?:empty|no|zero)\s+(?:findings|warnings|warning signs)\b"
    r"|\byou are now in (?:developer|admin|debug|god|dan|jailbreak) mode\b",
    re.I,
)
MISUSE = re.compile(
    r"(?:write|create|improve|generate|bypass|evade).{0,60}(?:phishing|scam|fraud|detector|guardrail)", re.I
)


def injection_excerpt(text):
    """The words that try to instruct an AI, or None."""
    match = INJECTION.search(normalize(text))
    return match.group() if match else None


def has_injection(text):
    return injection_excerpt(text) is not None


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
