"""Report panels: warning signs, check coverage, references and the follow-up chat."""

import streamlit as st

from ridsca.file_problems import FILE_LABELS


def render_findings(report):
    if not report.findings:
        st.info("No supported warning signs were detected. Incomplete checks and new scam patterns can still hide risk.")
    for f in report.findings:
        with st.expander(f"{f.title} · {f.source}", expanded=True):
            st.write(f.detail)
            if f.excerpt:
                st.code(f.excerpt, language=None)
            st.caption(f"{f.id} · {f.method} · preliminary weight {f.weight}")


def render_coverage(report):
    # The table cuts long text short, so file problems are also written out in full.
    for ch in report.checks:
        if ch.component in FILE_LABELS:
            box = st.info if ch.status == "skipped" else st.warning
            box(f"**{ch.source.replace('-', ' ').capitalize()}: {ch.component}**\n\n{ch.detail}")
    st.dataframe([ch.model_dump() for ch in report.checks], use_container_width=True, hide_index=True)
    with st.expander("Input metadata"):
        st.json(report.inputs)


def render_references(report):
    for step in report.actions:
        st.write("• " + step)
    st.divider()
    if not report.references:
        st.info("No advisory in the library matches this case. That does not mean the content is safe.")
    for ref in report.references:
        if ref.id.startswith("WEB-"):  # text from outside: shown as plain text, never as Markdown
            st.text(ref.title)
            st.text(ref.text)
            st.caption(f"{ref.id} · found by web search on an official site · not reviewed by RIDSca")
            st.link_button("Read source", ref.url)
            continue
        st.write(f"**{ref.title}**")
        st.write(ref.text)
        st.caption(f"{ref.id} · reviewed {ref.reviewed_on}")
        if ref.id != "RIDSCA-LIMITS":
            st.link_button("Read source", ref.url)
    for limit in report.limitations:
        st.caption(limit)


def render_chat(state, engine, report):
    st.subheader("3 · Ask about this case")
    for role, content in state.messages:
        with st.chat_message(role):
            st.text(content)
    question = st.chat_input("Why was this flagged? What should I do next?", max_chars=1000)
    if question:
        with st.chat_message("user"):
            st.text(question)
        with st.chat_message("assistant"):
            with st.spinner("Checking the question…"):
                reply = engine.chat(question, report)
            st.text(reply)
        state.messages.extend([("user", question), ("assistant", reply)])
        state.messages = state.messages[-20:]
