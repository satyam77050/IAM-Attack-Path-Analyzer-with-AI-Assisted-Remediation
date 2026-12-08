"""Phase 5: Streamlit + PyVis interactive dashboard for IAM Attack-Path Analyzer."""

import streamlit as st

st.set_page_config(
    page_title="IAM Attack-Path Analyzer with AI-Assisted Remediation",
    layout="wide",
)

st.title("IAM Attack-Path Analyzer with AI-Assisted Remediation")
st.info(
    "Phase 1 scaffold is ready. Start LocalStack (`docker compose up -d`) and deploy "
    "`terraform/` before running Phase 2+ modules."
)
