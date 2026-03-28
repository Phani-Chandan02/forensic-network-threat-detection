import streamlit as st
import pandas as pd
import plotly.express as px

import sys
import os

# Add src folder
sys.path.append(os.path.abspath("../src"))

from gemini_ai import generate_forensic_summary

from packet_parser import load_packets
from flow_reconstructor import reconstruct_flows
from feature_extractor import extract_features
from stego_detector import detect_steganography
from encryption_detector import detect_encryption
from timing_detector import detect_timing_stego
from threat_scoring import compute_threat_score, classify_threat
from ml_detector import train_model, predict

st.set_page_config(page_title="AI Network Forensics", layout="wide")

st.title("🔍 AI-Powered Network Forensics Dashboard")

# SESSION STORAGE
if "analysis_done" not in st.session_state:
    st.session_state.analysis_done = False

if "df" not in st.session_state:
    st.session_state.df = None

uploaded_file = st.file_uploader("Upload PCAP file", type=["pcap"])

if uploaded_file:

    packets = load_packets(uploaded_file)

    if st.button("Run Forensic Analysis"):

        flows = reconstruct_flows(packets)

        results = []

        for flow, pkts in flows.items():

            features = extract_features(pkts)
            stego_flag, entropy = detect_steganography(pkts)
            enc_flag = detect_encryption(pkts)
            timing_flag, variance = detect_timing_stego(pkts)

            results.append({
                "Flow": str(flow),
                "Packet_Count": features["packet_count"],
                "Avg_Size": features["avg_size"],
                "Duration": features["duration"],
                "Packet_Rate": features["packet_rate"],
                "Entropy": entropy,
                "Timing_Variance": variance,
                "Stego_Suspected": stego_flag,
                "Encrypted_Suspected": enc_flag,
                "Timing_Stego": timing_flag
            })

        df = pd.DataFrame(results)

        model = train_model(df)
        preds = predict(model, df[['Avg_Size','Entropy','Packet_Count']])
        
        df["ML_Anomaly"] = preds
        df["Threat_Score"] = df.apply(compute_threat_score, axis=1)
        df["Threat_Level"] = df["Threat_Score"].apply(classify_threat)

        st.session_state.df = df
        st.session_state.analysis_done = True

if st.session_state.analysis_done:

    df = st.session_state.df

    col1,col2,col3,col4 = st.columns(4)

    col1.metric("Total Flows", len(df))
    col2.metric("High Threat", len(df[df.Threat_Level=="HIGH"]))
    col3.metric("Medium Threat", len(df[df.Threat_Level=="MEDIUM"]))
    col4.metric("Low Threat", len(df[df.Threat_Level=="LOW"]))

    st.divider()

    st.subheader("Threat Distribution")

    fig = px.pie(df, names="Threat_Level")

    st.plotly_chart(fig, width="stretch")

    st.subheader("Entropy vs Packet Size")

    fig2 = px.scatter(
        df,
        x="Avg_Size",
        y="Entropy",
        color="Threat_Level",
        hover_data=["Flow"]
    )

    st.plotly_chart(fig2, width="stretch")

    st.subheader("Packet Rate Analysis")

    fig3 = px.histogram(
        df,
        x="Packet_Rate",
        color="Threat_Level",
        nbins=40
    )

    st.plotly_chart(fig3, width="stretch")

    st.subheader("Flow Investigation Table")

    threat_filter = st.selectbox(
        "Filter by Threat Level",
        ["ALL","HIGH","MEDIUM","LOW"]
    )

    filtered_df = df

    if threat_filter != "ALL":
        filtered_df = df[df.Threat_Level==threat_filter]

    st.dataframe(filtered_df, width="stretch")

    st.subheader("🤖 AI Investigation Summary")

    if st.button("Generate AI Summary"):

        if "ai_summary" not in st.session_state:

            with st.spinner("Generating AI forensic summary..."):

                suspicious = filtered_df[filtered_df["Threat_Level"] != "LOW"]
                st.session_state.ai_summary = generate_forensic_summary(suspicious)

        st.write(st.session_state.ai_summary)

    st.download_button(
        "Download Report",
        data=filtered_df.to_csv(index=False),
        file_name="forensic_report.csv"
    )