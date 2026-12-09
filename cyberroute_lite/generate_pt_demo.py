"""Generate a 250-row Cisco Packet Tracer topology flow capture for CyberRoute Lite."""

from pathlib import Path
import numpy as np
import pandas as pd

from generate_dataset import COLUMNS, _compute_rates

BASE_DIR = Path(__file__).resolve().parent
OUTPUT_PATH = BASE_DIR / "data" / "packet_tracer_capture.csv"

# Cisco Packet Tracer topology IP mapping
SERVER_IP = "192.168.10.10"
IDS_MONITOR_IP = "192.168.10.20"
CLIENT_IPS = ["192.168.20.10", "192.168.20.11"]
ATTACKER_IP = "192.168.20.99"


def _pt_benign(rng: np.random.Generator, count: int) -> pd.DataFrame:
    """Normal HTTP (80), HTTPS (443), and DNS (53) flows from User-PC1 & User-PC2."""
    src_ips = rng.choice(CLIENT_IPS, size=count).tolist()
    dst_ips = [SERVER_IP] * count
    ports = rng.choice([80, 443, 53], size=count, p=[0.35, 0.45, 0.20])
    protocols = np.where(ports == 53, 17, 6)

    is_dns = ports == 53
    duration = np.where(
        is_dns,
        rng.integers(5_000, 120_000, size=count),
        rng.integers(80_000, 4_500_000, size=count),
    )
    fwd_pkts = np.where(
        is_dns,
        rng.integers(1, 5, size=count),
        rng.integers(6, 42, size=count),
    )
    bwd_pkts = np.where(
        is_dns,
        rng.integers(1, 5, size=count),
        rng.integers(5, 45, size=count),
    )
    pkt_len = np.where(
        is_dns,
        np.round(rng.uniform(48.0, 140.0, size=count), 2),
        np.round(rng.uniform(180.0, 920.0, size=count), 2),
    )
    syn_count = np.where(protocols == 6, 1, 0)
    ack_count = np.where(protocols == 6, rng.integers(1, 8, size=count), 0)

    flow_bytes_s, flow_packets_s = _compute_rates(duration, fwd_pkts + bwd_pkts, pkt_len)

    return pd.DataFrame(
        {
            "Src_IP": src_ips,
            "Dst_IP": dst_ips,
            "Destination_Port": ports,
            "Protocol": protocols,
            "Flow_Duration": duration,
            "Total_Fwd_Packets": fwd_pkts,
            "Total_Bwd_Packets": bwd_pkts,
            "Packet_Length_Mean": pkt_len,
            "Flow_Bytes_s": flow_bytes_s,
            "Flow_Packets_s": flow_packets_s,
            "SYN_Flag_Count": syn_count,
            "ACK_Flag_Count": ack_count,
            "Label": ["BENIGN"] * count,
        }
    )


def _pt_dos(rng: np.random.Generator, count: int) -> pd.DataFrame:
    """TCP SYN flood from Attacker-Laptop (192.168.20.99) to Server0:80."""
    ports = np.full(count, 80, dtype=int)
    protocols = np.full(count, 6, dtype=int)
    duration = rng.integers(4_000, 180_000, size=count)
    fwd_pkts = rng.integers(60, 450, size=count)
    bwd_pkts = rng.integers(0, 3, size=count)
    pkt_len = np.round(rng.uniform(54.0, 260.0, size=count), 2)
    syn_count = rng.integers(12, 95, size=count)
    ack_count = rng.integers(0, 3, size=count)

    flow_bytes_s, flow_packets_s = _compute_rates(duration, fwd_pkts + bwd_pkts, pkt_len)

    return pd.DataFrame(
        {
            "Src_IP": [ATTACKER_IP] * count,
            "Dst_IP": [SERVER_IP] * count,
            "Destination_Port": ports,
            "Protocol": protocols,
            "Flow_Duration": duration,
            "Total_Fwd_Packets": fwd_pkts,
            "Total_Bwd_Packets": bwd_pkts,
            "Packet_Length_Mean": pkt_len,
            "Flow_Bytes_s": flow_bytes_s,
            "Flow_Packets_s": flow_packets_s,
            "SYN_Flag_Count": syn_count,
            "ACK_Flag_Count": ack_count,
            "Label": ["DoS"] * count,
        }
    )


def _pt_portscan(rng: np.random.Generator, count: int) -> pd.DataFrame:
    """Sequential TCP SYN probes across ports 20-1024 from 192.168.20.99 to Server0."""
    ports = np.linspace(20, 1024, count, dtype=int)
    protocols = np.full(count, 6, dtype=int)
    duration = rng.integers(15, 450, size=count)
    fwd_pkts = rng.integers(1, 3, size=count)
    bwd_pkts = rng.integers(0, 2, size=count)
    pkt_len = np.round(rng.uniform(40.0, 64.0, size=count), 2)
    syn_count = np.ones(count, dtype=int)
    ack_count = np.zeros(count, dtype=int)

    flow_bytes_s, flow_packets_s = _compute_rates(duration, fwd_pkts + bwd_pkts, pkt_len)

    return pd.DataFrame(
        {
            "Src_IP": [ATTACKER_IP] * count,
            "Dst_IP": [SERVER_IP] * count,
            "Destination_Port": ports,
            "Protocol": protocols,
            "Flow_Duration": duration,
            "Total_Fwd_Packets": fwd_pkts,
            "Total_Bwd_Packets": bwd_pkts,
            "Packet_Length_Mean": pkt_len,
            "Flow_Bytes_s": flow_bytes_s,
            "Flow_Packets_s": flow_packets_s,
            "SYN_Flag_Count": syn_count,
            "ACK_Flag_Count": ack_count,
            "Label": ["PortScan"] * count,
        }
    )


def _pt_bruteforce(rng: np.random.Generator, count: int) -> pd.DataFrame:
    """Repeated SSH (22) and FTP (21) login attempts from 192.168.20.99 to Server0."""
    ports = rng.choice([22, 21], size=count, p=[0.6, 0.4])
    protocols = np.full(count, 6, dtype=int)
    duration = rng.integers(12_000, 160_000, size=count)
    fwd_pkts = rng.integers(8, 26, size=count)
    bwd_pkts = rng.integers(6, 20, size=count)
    pkt_len = np.round(rng.uniform(68.0, 210.0, size=count), 2)
    syn_count = np.ones(count, dtype=int)
    ack_count = rng.integers(2, 6, size=count)

    flow_bytes_s, flow_packets_s = _compute_rates(duration, fwd_pkts + bwd_pkts, pkt_len)

    return pd.DataFrame(
        {
            "Src_IP": [ATTACKER_IP] * count,
            "Dst_IP": [SERVER_IP] * count,
            "Destination_Port": ports,
            "Protocol": protocols,
            "Flow_Duration": duration,
            "Total_Fwd_Packets": fwd_pkts,
            "Total_Bwd_Packets": bwd_pkts,
            "Packet_Length_Mean": pkt_len,
            "Flow_Bytes_s": flow_bytes_s,
            "Flow_Packets_s": flow_packets_s,
            "SYN_Flag_Count": syn_count,
            "ACK_Flag_Count": ack_count,
            "Label": ["BruteForce"] * count,
        }
    )


def build_packet_tracer_capture(seed: int = 2026) -> pd.DataFrame:
    """Build a 250-row Packet Tracer topology flow dataset."""
    rng = np.random.default_rng(seed)
    frames = [
        _pt_benign(rng, 145),
        _pt_dos(rng, 40),
        _pt_portscan(rng, 40),
        _pt_bruteforce(rng, 25),
    ]
    df = pd.concat(frames, ignore_index=True)
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df[COLUMNS]


def main() -> None:
    """Generate data/packet_tracer_capture.csv and print summary."""
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    df = build_packet_tracer_capture()
    df.to_csv(OUTPUT_PATH, index=False)

    print(f"Generated {OUTPUT_PATH} ({len(df)} rows)")
    print("\nTraffic Label Distribution:")
    print(df["Label"].value_counts().to_string())
    print("\nSource IP Distribution:")
    print(df["Src_IP"].value_counts().to_string())


if __name__ == "__main__":
    main()
