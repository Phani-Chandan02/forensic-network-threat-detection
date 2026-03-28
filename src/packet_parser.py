from scapy.all import rdpcap

def load_packets(pcap_file):
    print("[*] Loading packets...")
    packets = rdpcap(pcap_file)
    return packets

