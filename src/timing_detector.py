import numpy as np

def detect_timing_stego(flow_packets):

    # Convert timestamps to float to avoid Decimal issues
    times = [float(pkt.time) for pkt in flow_packets]

    if len(times) < 5:
        return False, 0

    delays = np.diff(times)

    if len(delays) == 0:
        return False, 0

    variance = float(np.var(delays))

    # Very regular packet timing may indicate covert channel
    suspicious = variance < 0.0001

    return suspicious, variance
