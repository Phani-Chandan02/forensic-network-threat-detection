import math

def calculate_entropy(data):
    if not data:
        return 0
    entropy = 0
    for x in set(data):
        p_x = data.count(x) / len(data)
        entropy -= p_x * math.log2(p_x)
    return entropy

def detect_steganography(flow_packets):
    payload_bytes = []
    for pkt in flow_packets:
        if pkt.haslayer('Raw'):
            payload_bytes.extend(list(pkt['Raw'].load))

    entropy = calculate_entropy(payload_bytes)
    suspicious = entropy > 7.5  # High randomness = possible hidden data
    return suspicious, entropy
