import numpy as np

def extract_features(flow_packets):
    sizes = []
    times = []

    for pkt in flow_packets:
        sizes.append(len(pkt))
        times.append(pkt.time)

    duration = 0
    packet_rate = 0

    if len(times) > 1:
        duration = max(times) - min(times)
        packet_rate = len(times) / duration if duration > 0 else 0

    return {
        "packet_count": len(sizes),
        "avg_size": np.mean(sizes),
        "max_size": np.max(sizes),
        "min_size": np.min(sizes),
        "duration": duration,
        "packet_rate": packet_rate
    }