"""Media-track panel: deepfake detector scores per input, window and frame."""

import streamlit as st


def render_media(report):
    if report.media:
        st.dataframe([m.model_dump() for m in report.media], use_container_width=True, hide_index=True)
    else:
        st.info("No media classifier scores are available for this case. This does not establish authenticity.")
    st.caption(
        "Scores are model outputs, not percentages of AI use. Video rows describe individual sampled frames, not a temporal or lip-sync detector."
    )
