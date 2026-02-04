import streamlit as st
import requests
import pandas as pd

API_BASE = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="AI-SOC Dashboard",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.title("🛡️ AI-SOC Security Operations Dashboard")
st.markdown("Real-time SOC visibility powered by AI")

# ---------------------------------------------------
# Helper
# ---------------------------------------------------
def fetch(endpoint):
    try:
        r = requests.get(f"{API_BASE}{endpoint}")
        if r.status_code == 200:
            return r.json()
    except:
        pass
    st.error(f"Failed to fetch {endpoint}")
    return None

# ---------------------------------------------------
# Load data
# ---------------------------------------------------
stats = fetch("/stats")
incidents_data = fetch("/incidents")

if not stats or not incidents_data:
    st.stop()

incidents = incidents_data["incidents"]

# ---------------------------------------------------
# METRICS
# ---------------------------------------------------
st.subheader("📊 SOC Overview")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Events", stats["total_events"])
c2.metric("Benign Alerts", stats["benign_count"])
c3.metric("Critical Alerts", stats["critical_count"])
c4.metric("Alert Reduction (%)", stats["alert_reduction_rate"])

# ---------------------------------------------------
# INCIDENT LIST
# ---------------------------------------------------
st.subheader("🚨 Detected Incidents")

if len(incidents) == 0:
    st.info("No incidents detected.")
    st.stop()

df = pd.DataFrame(incidents)

st.dataframe(
    df[[
        "incident_id",
        "pattern_name",
        "severity",
        "risk_score",
        "mitre_id",
        "user"
    ]],
    use_container_width=True
)

# ---------------------------------------------------
# INCIDENT DETAILS
# ---------------------------------------------------
st.subheader("🔍 Incident Details")

incident_id = st.selectbox(
    "Select Incident",
    df["incident_id"].tolist()
)

incident = fetch(f"/incident/{incident_id}")

if incident:
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("### Incident Summary")
        st.write(f"**Pattern:** {incident['pattern_name']}")
        st.write(f"**Severity:** {incident['severity']}")
        st.write(f"**Risk Score:** {incident['risk_score']}/100")
        st.write(f"**User:** {incident['user']}")
        st.write(f"**MITRE ID:** {incident['mitre_id']}")
        st.write(f"**Duration:** {incident['duration_minutes']:.1f} mins")

    with col2:
        st.markdown("### Recommended Response")
        st.write(incident["recommended_response"])

# ---------------------------------------------------
# AI COPILOT
# ---------------------------------------------------
st.subheader("🤖 AI SOC Copilot")

if st.button("Run AI Analysis"):
    response = requests.post(
        f"{API_BASE}/copilot/analyze",
        json={"incident_id": incident_id}
    )

    if response.status_code == 200:
        data = response.json()

        st.markdown("### Executive Summary")
        st.write(data["analysis"]["executive_summary"])

        st.markdown("### Investigation Steps")
        for step in data["analysis"]["investigation_steps"]:
            st.write(step)

        st.markdown("### Response Playbook")
        st.code(data["playbook"])
    else:
        st.error("Copilot analysis failed")
