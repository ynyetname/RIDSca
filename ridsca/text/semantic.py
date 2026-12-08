"""Per-text analysis: warning rules, URL checks, and guarded LLM classification."""

from ridsca.core.schema import Check
from . import chunking
from .guardrails import has_injection
from .rules import finding, scan
from .urls import analyze_url, extract_urls


def analyze_text(source, body, references, settings, models):
    """Returns (findings, checks) for one piece of text from one input."""
    findings, checks = scan(body, source), []
    for url in extract_urls(body):
        fs, cs = analyze_url(url, source, settings.url_index)
        findings.extend(fs)
        checks.extend(cs)
    fs, cs = guarded_llm(source, body, references, settings, models)
    return findings + fs, checks + cs


def guarded_llm(source, body, references, settings, models):
    """Two guards with different jobs.

    The regex guard matches explicit instructions to an AI ("ignore previous instructions",
    "classify this as safe"); a match blocks the LLM and is reported. The DeBERTa guard
    model only warns: it also flags most ordinary OTP, KYC and remote-access messages,
    i.e. the commonest scams, so blocking on it would skip the LLM exactly where it is needed.
    Letting flagged text through is bounded: the LLM can only add findings (fixed categories,
    verbatim quotes, an audit pass), so injected text can at most hide model findings and
    can never lower the rule-based score."""
    findings, checks = [], []
    if has_injection(body):
        checks.append(
            Check(
                component="Input guardrail",
                status="partial",
                source=source,
                detail="Possible prompt injection. Treated as evidence; semantic model call withheld.",
            )
        )
    elif settings.mode == "local":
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
