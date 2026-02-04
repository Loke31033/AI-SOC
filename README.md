# 🔐 AI-SOC — Intelligent Security Operations Center

AI-SOC is an end-to-end **machine learning–powered Security Operations Center (SOC) platform** that automates alert triage, anomaly detection, attack correlation, and incident response.

This project simulates a **real SOC backend** using UEBA, ML classification, MITRE ATT&CK correlation, and an AI Copilot.

---

## 🚀 Features

- 🔍 **UEBA (User & Entity Behavior Analytics)**
- 🚨 **Alert Classification (Benign / Suspicious / Critical)**
- 🔗 **Attack Chain Correlation (MITRE ATT&CK)**
- 🤖 **AI SOC Copilot (LLM-based explanations)**
- 🌐 **FastAPI Backend**
- 📊 **Streamlit SOC Dashboard**
- 📉 **98% Alert Noise Reduction**

---

## 🧠 Architecture

Logs → Feature Engineering → UEBA → Alert Classifier
→ Attack Correlation → AI Copilot → Dashboard


---

## 🛠 Tech Stack

- Python 3.10+
- Scikit-learn
- XGBoost
- Pandas / NumPy
- FastAPI
- Streamlit
- Plotly
- MITRE ATT&CK Framework

---

## ▶️ How to Run

### 1️⃣ Install dependencies
```bash
pip install -r requirements.txt

2️⃣ Train models
python train_pipeline.py

3️⃣ Start API
uvicorn api.main:app --reload

4️⃣ Send logs to API
python scripts/send_logs_to_api.py

5️⃣ Launch Dashboard
streamlit run dashboard/app.py

📊 Sample Results

Total Events: 22,848

Benign Alerts: 98.4%

Incidents Detected: 23

Critical Chains: 6

🎯 Use Cases

SOC Analyst Training

Final Year Cybersecurity Project

Blue Team Simulation

Resume & Interview Demonstration

👤 Author

Lokeshwar V
Cybersecurity & SOC Analyst Aspirant
GitHub: https://github.com/Loke31033
