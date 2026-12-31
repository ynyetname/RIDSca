"""Per-text analysis: warning rules, URL checks, and guarded LLM classification."""

from ridsca.core.schema import Check
from . import chunking
from .guardrails import has_injection, injection_excerpt
from .rules import finding, scan
from .urls import analyze_url, extract_urls


# The fast scan head is trained on short English SMS (UCI, Mendeley). Longer or mostly
# non-Latin text always goes to the LLM. E5 is multilingual, so the Latin rule can be
# dropped once the Devanagari rows of data/fast_scan_india.jsonl show the exit is safe there.
FAST_SCAN_MAX_CHARS = 1000
FAST_SCAN_MIN_LATIN = 0.9


def has_hits(source, body):
    """True when the rules, the injection guard or the URL extractor find anything in the text."""
    return bool(scan(body, source) or has_injection(body) or extract_urls(body))


def analyze_text(source, body, references, settings, models, case_flagged=False):
    """Returns (findings, checks) for one piece of text from one input.
    case_flagged: another input of the same case already has a warning sign."""
    findings, checks = scan(body, source), []
    urls = extract_urls(body)
    for url in urls:
        fs, cs = analyze_url(url, source, settings.url_index)
        findings.extend(fs)
        checks.extend(cs)
    hits = case_flagged or bool(findings or urls)
    fs, cs = guarded_llm(source, body, references, settings, models, hits=hits)
    return findings + fs, checks + cs


def mostly_latin(text):
    letters = [c for c in text if c.isalpha()]
    return not letters or sum(c.isascii() for c in letters) / len(letters) >= FAST_SCAN_MIN_LATIN


def fast_scan_gate(source, body, settings, models):
    """Early exit for clearly low-risk short messages (deck slide 12). Returns (skip_llm, checks).

    Only called when the case has no rule, link, PDF or APK warning sign. The fast scan never
    creates a finding or changes the score; it can only skip the LLM, and says so in a Check.
    Off unless RIDSCA_FAST_SCAN_HEAD is set."""
    if not settings.fast_scan_head or len(body) > FAST_SCAN_MAX_CHARS or not mostly_latin(body):
        return False, []
    try:
        score, threshold = models.fast_scan(body)
    except Exception:
        return False, [
            Check(
                component="Fast scan",
                status="unavailable",
                source=source,
                detail="Fast-scan model unavailable; full semantic analysis ran instead.",
            )
        ]
    if score < threshold:
        return True, [
            Check(
                component="Semantic analysis",
                status="skipped",
                source=source,
                detail=f"Fast scan scored this short message {score:.2f} (exit below {threshold:.2f}) and no rule, "
                "link or file warning sign was found in the case, so the LLM was not run. The fast scan is a "
                "triage filter trained on public English SMS data, not evidence that the message is safe.",
            )
        ]
    return False, [
        Check(
            component="Fast scan",
            status="complete",
            source=source,
            detail=f"Score {score:.2f} (exit below {threshold:.2f}); full semantic analysis ran.",
        )
    ]


def guarded_llm(source, body, references, settings, models, hits=True):
    """Two guards with different jobs.

    The regex guard matches explicit instructions to an AI ("ignore previous instructions",
    "classify this as safe"); a match blocks the LLM and is itself a warning sign, so switching
    the LLM off never comes free. The DeBERTa guard
    model only warns: it also flags most ordinary OTP, KYC and remote-access messages,
    i.e. the commonest scams, so blocking on it would skip the LLM exactly where it is needed.
    Letting flagged text through is bounded: the LLM can only add findings (fixed categories,
    verbatim quotes, an audit pass), so injected text can at most hide model findings and
    can never lower the rule-based score."""
    findings, checks = [], []
    trick = injection_excerpt(body)
    if trick:
        findings.append(finding("ai_manipulation", source, trick, "injection guard"))
        checks.append(
            Check(
                component="Input guardrail",
                status="partial",
                source=source,
                detail="This text tries to give instructions to an AI (prompt injection), so the language model "
                "was not run on it. The warning rules and link checks still ran.",
            )
        )
    elif settings.mode == "local":
        if not hits:
            skip, cs = fast_scan_gate(source, body, settings, models)
            checks += cs
            if skip:
                return findings, checks
        try:
            flagged = models.injection(body)
        except Exception:
            checks.append(
                Check(
                    component="Input guard model",
                    status="unavailable",
                    source=source,
                    detail="Guard model unavailable; the regex guard still ran.",
                )
            )
        else:
            if flagged:
                checks.append(
                    Check(
                        component="Input guard model",
                        status="partial",
                        source=source,
                        detail="The injection classifier flagged this text. It also flags many ordinary OTP and "
                        "banking messages, so semantic analysis still ran with the text treated as data. "
                        "Injected text could hide model findings: an empty model result is not evidence of safety.",
                    )
                )
        fs, cs = chunked_llm(source, body, references, settings, models)
        findings += fs
        checks += cs
    elif settings.mode == "baseline":
        checks.append(
            Check(
                component="Semantic analysis",
                status="skipped",
                source=source,
                detail="Baseline mode: transparent rules only; local LLM and model guard disabled.",
            )
        )
    return findings, checks


def chunked_llm(source, body, references, settings, models):
    """LLM classification over semantic chunks. Up to settings.llm_chunks chunks are read;
    chunks with rule or link hits go first, so a long document is not judged by its opening only."""
    findings = []
    # References come from the bundled, reviewed advisory corpus, so only the regex guard is
    # applied: the guard model flags the RBI OTP and remote-access advisories themselves.
    safe_refs = [r for r in references if not has_injection(r.text)]
    chunks, method = chunking.chunk(body, models.embed)
    order = sorted(range(len(chunks)), key=lambda i: (not (scan(chunks[i], source) or extract_urls(chunks[i])), i))
    selected = sorted(order[: settings.llm_chunks])
    failed = 0
    for i in selected:
        try:
            response = models.semantic(chunks[i], safe_refs)
        except Exception:
            failed += 1
            continue
        for f in response.findings:
            findings.append(finding(f.category, source, f.quote, "local-LLM + evidence audit"))
    if failed == len(selected):
        return [], [
            Check(
                component="Semantic analysis",
                status="unavailable",
                source=source,
                detail="Model unavailable or output rejected; no semantic findings added.",
            )
        ]
    read = len(selected) - failed
    if len(chunks) == 1:
        coverage = f"Whole text read ({len(body):,} characters)."
    else:
        coverage = (
            f"Long text split into {len(chunks)} {method} chunks of up to {chunking.MAX_CHARS:,} characters; "
            f"{read} read, chunks with rule or link hits first."
        )
        if len(chunks) > read:
            coverage += f" {len(chunks) - read} chunk(s) not read by the model; rules and URL checks still covered them."
    return findings, [
        Check(
            component="Semantic analysis",
            status="partial",
            source=source,
            detail="Local Qwen classifications checked for verbatim support and audited. "
            "Model can still misinterpret context. " + coverage,
        )
    ]
