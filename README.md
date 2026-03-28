 🔍 AI-Powered Network Forensics Framework

##  Project Overview
This project detects hidden and encrypted communication in network traffic using:
- Steganography detection (entropy analysis)
- Encryption detection
- Timing covert channel detection
- Machine learning anomaly detection
- Threat scoring system
- Streamlit dashboard visualization

---

## 🚀 Features
- PCAP analysis using Scapy
- Flow-based traffic reconstruction
- Entropy-based steganography detection
- Isolation Forest anomaly detection
- Interactive dashboard (Streamlit + Plotly)
- AI-based forensic summary (Gemini / fallback)

---

##  Architecture
PCAP → Parsing → Flows → Features → Detection → ML → Threat Scoring → Dashboard

---

## ⚙️ Setup

```bash
git clone <your-repo-link>
cd cyber-forensics-project
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt