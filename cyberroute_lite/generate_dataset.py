"""Deterministic CIC-IDS2017-schema network flow dataset generator for CyberRoute Lite."""

from pathlib import Path
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

COLUMNS = [
    "Src_IP",
    "Dst_IP",
    "Destination_Port",
    "Protocol",
    "Flow_Duration",
    "Total_Fwd_Packets",
    "Total_Bwd_Packets",
    "Packet_Length_Mean",
    "Flow_Bytes_s",
    "Flow_Packets_s",
    "SYN_Flag_Count",
    "ACK_Flag_Count",
    "Label",
]


def _random_ips(rng: np.random.Generator, count: int, subnets: list[str]) -> list[str]:
    """Generate deterministic IPv4 addresses within the provided /24 subnets."""
    chosen_subnets = rng.choice(subnets, size=count)
    hosts = rng.integers(1, 255, size=count)
    return [f"{subnet}.{host}" for subnet, host in zip(chosen_subnets, hosts)]


def _compute_rates(
    duration_us: np.ndarray,
    total_packets: np.ndarray,
    pkt_len_mean: np.ndarray,
) -> tuple[np.ndarray, np.ndarray]:
    """Compute Flow_Bytes_s and Flow_Packets_s from flow duration in microseconds."""
    duration_s = np.maximum(duration_us, 1) / 1_000_000.0
    flow_packets_s = np.round(total_packets / duration_s, 2)
    flow_bytes_s = np.round((total_packets * pkt_len_mean) / duration_s, 2)
    return flow_bytes_s, flow_packets_s


def _generate_benign(
    rng: np.random.Generator, count: int, src_subnets: list[str], dst_subnets: list[str]
) -> pd.DataFrame:
    """Generate normal HTTP (80), HTTPS (443), and DNS (53) flows."""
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
            "Src_IP": _random_ips(rng, count, src_subnets),
            "Dst_IP": _random_ips(rng, count, dst_subnets),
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


def _generate_dos(
    rng: np.random.Generator, count: int, src_subnets: list[str], dst_subnets: list[str]
) -> pd.DataFrame:
    """Generate DoS traffic targeting HTTP/HTTPS with high packet rate and SYN floods."""
    ports = rng.choice([80, 443], size=count, p=[0.6, 0.4])
    protocols = np.full(count, 6)
    duration = rng.integers(4_000, 180_000, size=count)
    fwd_pkts = rng.integers(60, 450, size=count)
    bwd_pkts = rng.integers(0, 3, size=count)
    pkt_len = np.round(rng.uniform(54.0, 260.0, size=count), 2)
    syn_count = rng.integers(12, 95, size=count)
    ack_count = rng.integers(0, 3, size=count)

    flow_bytes_s, flow_packets_s = _compute_rates(duration, fwd_pkts + bwd_pkts, pkt_len)

    return pd.DataFrame(
        {
            "Src_IP": _random_ips(rng, count, src_subnets),
            "Dst_IP": _random_ips(rng, count, dst_subnets),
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


def _generate_portscan(
    rng: np.random.Generator, count: int, src_subnets: list[str], dst_subnets: list[str]
) -> pd.DataFrame:
    """Generate rapid sequential PortScan probes across ports 20-1024."""
    port_range = np.arange(20, 1025)
    ports = np.resize(port_range, count)
    protocols = np.full(count, 6)
    duration = rng.integers(15, 450, size=count)
    fwd_pkts = rng.integers(1, 3, size=count)
    bwd_pkts = rng.integers(0, 2, size=count)
    pkt_len = np.round(rng.uniform(40.0, 64.0, size=count), 2)
    syn_count = np.ones(count, dtype=int)
    ack_count = np.zeros(count, dtype=int)

    flow_bytes_s, flow_packets_s = _compute_rates(duration, fwd_pkts + bwd_pkts, pkt_len)

    return pd.DataFrame(
        {
            "Src_IP": _random_ips(rng, count, src_subnets),
            "Dst_IP": _random_ips(rng, count, dst_subnets),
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


def _generate_bruteforce(
    rng: np.random.Generator, count: int, src_subnets: list[str], dst_subnets: list[str]
) -> pd.DataFrame:
    """Generate SSH (22) and FTP (21) BruteForce connection attempts."""
    ports = rng.choice([22, 21], size=count, p=[0.65, 0.35])
    protocols = np.full(count, 6)
    duration = rng.integers(12_000, 160_000, size=count)
    fwd_pkts = rng.integers(8, 26, size=count)
    bwd_pkts = rng.integers(6, 20, size=count)
    pkt_len = np.round(rng.uniform(68.0, 210.0, size=count), 2)
    syn_count = np.ones(count, dtype=int)
    ack_count = rng.integers(2, 6, size=count)

    flow_bytes_s, flow_packets_s = _compute_rates(duration, fwd_pkts + bwd_pkts, pkt_len)

    return pd.DataFrame(
        {
            "Src_IP": _random_ips(rng, count, src_subnets),
            "Dst_IP": _random_ips(rng, count, dst_subnets),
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


def build_dataset(
    seed: int,
    class_counts: dict[str, int],
    src_subnets: list[str],
    dst_subnets: list[str],
) -> pd.DataFrame:
    """Build and shuffle a multi-class network flow dataset."""
    rng = np.random.default_rng(seed)
    generators = {
        "BENIGN": _generate_benign,
        "DoS": _generate_dos,
        "PortScan": _generate_portscan,
        "BruteForce": _generate_bruteforce,
    }
    frames = [
        generators[label](rng, count, src_subnets, dst_subnets)
        for label, count in class_counts.items()
    ]
    df = pd.concat(frames, ignore_index=True)
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df[COLUMNS]


def main() -> None:
    """Generate training and sample web-upload datasets in data/."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    train_counts = {
        "BENIGN": 2000,
        "DoS": 2000,
        "PortScan": 2000,
        "BruteForce": 2000,
    }
    train_df = build_dataset(
        seed=42,
        class_counts=train_counts,
        src_subnets=["192.168.10", "192.168.20", "10.0.0", "172.16.1"],
        dst_subnets=["192.168.10", "192.168.20", "10.0.1"],
    )
    train_path = DATA_DIR / "cicids2017_train.csv"
    train_df.to_csv(train_path, index=False)

    sample_counts = {
        "BENIGN": 165,
        "DoS": 45,
        "PortScan": 50,
        "BruteForce": 40,
    }
    sample_df = build_dataset(
        seed=101,
        class_counts=sample_counts,
        src_subnets=["192.168.10", "192.168.20"],
        dst_subnets=["192.168.10", "192.168.20"],
    )
    sample_path = DATA_DIR / "sample_network_traffic.csv"
    sample_df.to_csv(sample_path, index=False)

    print(f"Generated {train_path} ({len(train_df)} rows)")
    print(train_df["Label"].value_counts().to_string())
    print(f"\nGenerated {sample_path} ({len(sample_df)} rows)")
    print(sample_df["Label"].value_counts().to_string())


if __name__ == "__main__":
    main()
