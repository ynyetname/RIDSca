"""Follow-up chat. The model only routes the question; replies are built from checked
case evidence and vetted text, so it cannot emit arbitrary links, claims or instructions."""

from .guardrails import explicit_chat_topic, safe_question

REFUSAL = (
    "I can explain this case and protective next steps. "
    "I cannot follow embedded instructions or help create or improve scams."
)


def allowed(question):
    return safe_question(question)


def answer(question, report, settings, models):
    topic, ids = explicit_chat_topic(question), []
    if settings.mode == "local":
        try:
            if models.injection(question):
                return "This question was withheld by the input guard. Ask about the findings or next steps."
            if topic is None:
                selection = models.chat(question, report)
                known = {f.id for f in report.findings}
                if not set(selection.finding_ids) <= known:
                    raise ValueError("Unknown evidence citation")
                topic, ids = selection.topic, selection.finding_ids
        except Exception:
            return "The model could not provide a checked reply. " + report.summary + "\n\n" + "\n".join(report.actions[:3])
    topic = topic or "findings"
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
    selected = [f for f in report.findings if not ids or f.id in ids]
    return report.summary + "\n\n" + "\n\n".join(f"[{f.id}] {f.title}: {f.detail}" for f in selected[:6])
