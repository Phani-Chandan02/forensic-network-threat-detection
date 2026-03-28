def detect_encryption(flow_packets):
    encrypted_count = 0
    for pkt in flow_packets:
        if pkt.haslayer('TCP') and pkt.haslayer('Raw'):
            payload = pkt['Raw'].load
            if len(payload) > 100:
                encrypted_count += 1

    return encrypted_count > 3

