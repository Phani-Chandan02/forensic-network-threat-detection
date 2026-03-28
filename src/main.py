from packet_parser import load_packets
from flow_reconstructor import reconstruct_flows
from feature_extractor import extract_features
from stego_detector import detect_steganography
from encryption_detector import detect_encryption
from timing_detector import detect_timing_stego
from threat_scoring import compute_threat_score, classify_threat
import pandas as pd
from ml_detector import train_model, predict

PCAP_FILE = "../data/samples.pcap"
REPORT_FILE = "../reports/forensic_report.csv"
FLOWS_FILE = "../data/flows.csv"

def main():

    packets = load_packets(PCAP_FILE)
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

    df.to_csv(FLOWS_FILE, index=False)

    model = train_model(FLOWS_FILE)

    preds = predict(model, df[['Avg_Size','Entropy','Packet_Count']])
    df["ML_Anomaly"] = preds

    df["Threat_Score"] = df.apply(compute_threat_score, axis=1)
    df["Threat_Level"] = df["Threat_Score"].apply(classify_threat)

    df.to_csv(REPORT_FILE, index=False)

    print("Forensic Analysis Completed")

if __name__ == "__main__":
    main()