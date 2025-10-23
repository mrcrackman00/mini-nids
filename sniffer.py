# sniffer.py
import argparse
import time
from collections import defaultdict, deque
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, wrpcap
import logging
from logging.handlers import RotatingFileHandler
import os

# -------- Configuration / Defaults --------
TIME_WINDOW = 10           # seconds to evaluate counts
THRESHOLD_SCAN = 100       # packets from single IP in TIME_WINDOW -> suspicious
PCAP_DIR = "pcaps"
LOG_FILE = "logs/packet.log"
SUSPICIOUS_LOG = "logs/suspicious.log"

# Create dirs
os.makedirs(PCAP_DIR, exist_ok=True)
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

# -------- Logging setup (rotating) --------
logger = logging.getLogger("nids")
logger.setLevel(logging.INFO)
handler = RotatingFileHandler(LOG_FILE, maxBytes=2*1024*1024, backupCount=3)
fmt = logging.Formatter('%(asctime)s %(levelname)s %(message)s')
handler.setFormatter(fmt)
logger.addHandler(handler)

sus_logger = logging.getLogger("suspicious")
sus_logger.setLevel(logging.INFO)
sus_handler = RotatingFileHandler(SUSPICIOUS_LOG, maxBytes=1*1024*1024, backupCount=3)
sus_handler.setFormatter(fmt)
sus_logger.addHandler(sus_handler)

# -------- Globals to track state --------
packet_count = defaultdict(int)       # packets per src IP in current window
recent_packets = deque()              # storing (timestamp, src_ip, packet)
last_window_time = time.time()

# Optional: store suspicious packets for pcap
suspicious_packets = []

# -------- Detection functions --------
def mark_suspicious(src_ip, reason, captured_pkt=None):
    msg = f"[ALERT] {src_ip} - {reason}"
    print(msg)
    sus_logger.info(msg)
    if captured_pkt is not None:
        suspicious_packets.append(captured_pkt)

def evaluate_counts(time_window, threshold):
    # Called periodically to check counts for scanned IPs
    for ip, count in list(packet_count.items()):
        if count > threshold:
            mark_suspicious(ip, f"{count} packets in {time_window}s (possible scan)")
    # reset counts
    packet_count.clear()

def save_suspicious_pcap():
    if suspicious_packets:
        filename = os.path.join(PCAP_DIR, f"suspicious_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap")
        try:
            wrpcap(filename, list(suspicious_packets))
            sus_logger.info(f"Saved {len(suspicious_packets)} suspicious packets to {filename}")
            suspicious_packets.clear()
        except Exception as e:
            sus_logger.error(f"Error saving pcap: {e}")

# -------- Packet analysis --------
def analyze_packet(packet, args):
    global last_window_time

    now = time.time()
    # Every second add to queue for window calculation
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

        proto = "OTHER"
        sport = dport = None
        if TCP in packet:
            proto = "TCP"
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            flags = packet[TCP].flags
        elif UDP in packet:
            proto = "UDP"
            sport = packet[UDP].sport
            dport = packet[UDP].dport
        else:
            proto = packet.summary()

        # Log basic info
        line = f"{proto} | {src_ip}:{sport} -> {dst_ip}:{dport}"
        logger.info(line)
        if args.verbose:
            print(line)

        # Update counters
        packet_count[src_ip] += 1
        recent_packets.append((now, src_ip, packet))

        # Simple SYN flood detection: many SYN without ACK (TCP flag S)
        if TCP in packet:
            # flags often represented as integer/str; check 'S' presence and absence of 'A'
            if 'S' in str(packet[TCP].flags) and 'A' not in str(packet[TCP].flags):
                # mark quick if many SYN from same IP in short time
                syn_count = sum(1 for t, ip, _ in list(recent_packets) if ip == src_ip and (t > now - 5) and (TCP in _ and 'S' in str(_[TCP].flags)))
                if syn_count > (args.syn_threshold):
                    mark_suspicious(src_ip, f"SYN flood like behavior ({syn_count} SYNs in 5s)", packet)

    # Periodic window evaluation
    if now - last_window_time >= args.time_window:
        evaluate_counts(args.time_window, args.threshold)
        # save suspicious packets to pcap if any
        save_suspicious_pcap()
        # Trim old entries from recent_packets to keep memory small
        cutoff = now - max(args.time_window, 30)
        while recent_packets and recent_packets[0][0] < cutoff:
            recent_packets.popleft()
        last_window_time = now

# -------- CLI --------
def parse_args():
    p = argparse.ArgumentParser(description="Mini NIDS Packet Sniffer")
    p.add_argument("--iface", type=str, default=None, help="Interface to sniff (default: all)")
    p.add_argument("--time-window", type=int, default=TIME_WINDOW, help="Time window in seconds")
    p.add_argument("--threshold", type=int, default=THRESHOLD_SCAN, help="Packet count threshold per IP")
    p.add_argument("--syn-threshold", type=int, default=30, help="SYN count threshold in 5s for SYN flood detection")
    p.add_argument("--verbose", action="store_true", help="Print packets to console")
    return p.parse_args()

# -------- Main --------
def main():
    args = parse_args()
    print("🚀 Mini NIDS started")
    print(f"Monitoring (window={args.time_window}s, threshold={args.threshold})")
    sniff(prn=lambda pkt: analyze_packet(pkt, args), store=False, iface=args.iface)

if __name__ == "__main__":
    main()
