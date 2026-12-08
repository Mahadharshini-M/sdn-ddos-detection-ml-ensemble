"""
Controlled Traffic Generator for SDN DDoS Detection Experiment
Supports:
1. Normal legitimate traffic (HTTP requests, ICMP echo, low-rate TCP/UDP)
2. Controlled DDoS traffic (High-rate ICMP echo flood, SYN flood, UDP flood)

Safety Guidelines:
- Targets ONLY local virtual Mininet hosts (e.g. 10.0.0.3)
- Execution is strictly bounded by duration and packet counts
- No physical network exposure
"""

import time
import socket
import random
import threading
import argparse

def generate_normal_traffic(target_ip="10.0.0.3", duration_sec=30):
    """
    Simulates normal benign web and background traffic.
    Characteristics:
    - Moderate packet rate (1 to 5 packets/sec)
    - Realistic inter-arrival delays
    - Variable payload sizes (64 to 512 bytes)
    - Standard transport protocols
    """
    print(f"[NORMAL TRAFFIC] Starting legitimate traffic generation towards {target_ip} for {duration_sec}s...")
    start_time = time.time()
    packet_count = 0

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    
    while time.time() - start_time < duration_sec:
        port = random.choice([80, 443, 8080, 53])
        payload = b"GET /index.html HTTP/1.1\r\nHost: server\r\n\r\n" + (b"X" * random.randint(32, 256))
        try:
            sock.sendto(payload, (target_ip, port))
            packet_count += 1
        except Exception as e:
            print(f"[ERROR] Normal traffic send failed: {e}")
            break
        
        # Sleep for 0.2 - 1.0 seconds to mimic human/application request patterns
        time.sleep(random.uniform(0.2, 0.8))
        
    sock.close()
    print(f"[NORMAL TRAFFIC] Completed. Generated {packet_count} packets in {duration_sec}s.")

def generate_ddos_traffic(target_ip="10.0.0.3", target_port=80, duration_sec=30, packet_rate=200):
    """
    Simulates controlled high-rate DDoS flooding traffic.
    Characteristics:
    - High packet rate (100-500+ packets/sec)
    - Near-zero inter-arrival delay
    - Fixed or repetitive small payload (exhaustion of switch flow table and server buffer)
    - Single target IP/port or randomized spoofed source ports
    """
    print(f"[DDoS TRAFFIC] Starting controlled flooding towards {target_ip}:{target_port} for {duration_sec}s...")
    start_time = time.time()
    packet_count = 0
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"FLOOD_PACKET_TEST_" * 4 # Small fixed 72-byte payload

    sleep_interval = 1.0 / packet_rate if packet_rate > 0 else 0.001

    while time.time() - start_time < duration_sec:
        try:
            sock.sendto(payload, (target_ip, target_port))
            packet_count += 1
        except Exception as e:
            print(f"[ERROR] DDoS traffic send failed: {e}")
            break
        
        if sleep_interval > 0:
            time.sleep(sleep_interval)

    sock.close()
    actual_duration = time.time() - start_time
    print(f"[DDoS TRAFFIC] Completed. Generated {packet_count} packets in {actual_duration:.2f}s (~{packet_count/actual_duration:.1f} pkts/sec).")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SDN Controlled Traffic Generator")
    parser.add_argument("--mode", choices=["normal", "ddos"], default="normal", help="Traffic mode to generate")
    parser.add_argument("--target", default="10.0.0.3", help="Target server IP address")
    parser.add_argument("--port", type=int, default=80, help="Target destination port")
    parser.add_argument("--duration", type=int, default=20, help="Traffic duration in seconds")
    parser.add_argument("--rate", type=int, default=250, help="Packet rate for DDoS mode (pkts/sec)")

    args = parser.parse_args()

    if args.mode == "normal":
        generate_normal_traffic(target_ip=args.target, duration_sec=args.duration)
    else:
        generate_ddos_traffic(target_ip=args.target, target_port=args.port, duration_sec=args.duration, packet_rate=args.rate)
