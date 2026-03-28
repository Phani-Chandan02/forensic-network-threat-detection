from collections import defaultdict

def reconstruct_flows(packets):
    flows = defaultdict(list)
    for pkt in packets:
        if pkt.haslayer('IP'):
            src = pkt['IP'].src
            dst = pkt['IP'].dst
            proto = pkt['IP'].proto
            flow_key = (src, dst, proto)
            flows[flow_key].append(pkt)
    return flows
