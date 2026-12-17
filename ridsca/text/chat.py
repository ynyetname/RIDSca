"""Follow-up chat. The model only routes the question; replies are built from checked
case evidence and vetted text, so it cannot emit arbitrary links, claims or instructions."""

from .guardrails import explicit_chat_topic, safe_question

REFUSAL = (
    "I can explain this case and protective next steps. "
    "I cannot follow embedded instructions or help create or improve scams."
)


# The DeBERTa guard also flags many ordinary OTP and banking questions, so here (as in
# analysis) it only warns. The regex and misuse guards in allowed() still block, and the
# model can only pick a topic and known finding ids, never write the reply.
GUARD_NOTE = (
    "\n\nNote: the injection classifier flagged this question. It also flags many ordinary "
    "OTP and banking questions, so this reply is built only from the checked case report."
)


def allowed(question):
    return safe_question(question)


def answer(question, report, settings, models):
    topic, ids, note = explicit_chat_topic(question), [], ""
    if settings.mode == "local":
        try:
            if models.injection(question):
                note = GUARD_NOTE
        except Exception:
            pass  # guard model unavailable; the regex guard already ran in allowed()
        try:
            if topic is None:
                selection = models.chat(question, report)
                known = {f.id for f in report.findings}
                if not set(selection.finding_ids) <= known:
                    raise ValueError("Unknown evidence citation")
                topic, ids = selection.topic, selection.finding_ids
        except Exception:
            fallback = report.summary + "\n\n" + "\n".join(report.actions[:3])
            return "The model could not provide a checked reply. " + fallback + note
    return reply(topic or "findings", ids, report) + note


def reply(topic, ids, report):
    if topic == "actions":
        return "\n\n".join(report.actions)
    if topic == "media":
        return f"{len(report.media)} experimental media score(s) are available in the evidence panel. They are raw classifier outputs, not a percentage of AI use or proof of fraud. Audio/video authenticity may remain inconclusive."
    if topic == "limits":
        return "\n\n".join(report.limitations)
    if topic == "sources":
        return (
            "\n\n".join(f"{r.title}: {r.url}" for r in report.references)
            or "No relevant reference was retrieved for this case."
        )
    if topic == "out_of_scope":
        return "Ask about this case's warning signs, media checks, limitations, or protective next steps."
    if topic == "coverage" or not report.findings:
        return explain_coverage(report)
    selected = [f for f in report.findings if not ids or f.id in ids]
    return report.summary + "\n\n" + "\n\n".join(f"[{f.id}] {f.title}: {f.detail}" for f in selected[:6])


GAP_ORDER = {"failed": 0, "unavailable": 1, "partial": 2}


def explain_coverage(report):
    """The result in plain words: the summary, any warning signs, then every check that did not
    fully run, failures first. Built only from the report, like every other reply."""
    parts = [report.summary]
    if report.findings:
        parts.append("Warning signs found: " + "; ".join(f.title for f in report.findings[:6]) + ".")
    gaps = sorted((c for c in report.checks if c.status in GAP_ORDER), key=lambda c: GAP_ORDER[c.status])
    if gaps:
        lines = [f"- {c.source} · {c.component} ({c.status}): {c.detail}" for c in gaps[:6]]
        more = f"\n- …and {len(gaps) - 6} more in the Check coverage tab." if len(gaps) > 6 else ""
        parts.append("Checks that did not fully run:\n" + "\n".join(lines) + more)
        parts.append("A check that did not fully run cannot show that the content is safe.")
    else:
        parts.append("Every check that ran completed.")
    return "\n\n".join(parts)
