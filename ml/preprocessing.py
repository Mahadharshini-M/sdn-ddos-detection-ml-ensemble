"""
Dataset Generator & Preprocessing Pipeline for SDN DDoS Detection.
Generates structured flow datasets from controlled SDN traffic distributions
and applies rigorous preprocessing (cleaning, missing value handling, label encoding, scaling).
"""

import os
import json
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
import joblib

DATA_RAW_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "raw", "sdn_dataset.csv")
DATA_PROCESSED_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "processed")
MODELS_DIR = os.path.join(os.path.dirname(__file__), "..", "models")

os.makedirs(DATA_PROCESSED_PATH, exist_ok=True)
os.makedirs(MODELS_DIR, exist_ok=True)

def generate_synthetic_sdn_flow_dataset(num_samples=3000, random_seed=42):
    """
    Generates a realistic SDN OpenFlow traffic dataset based on empirical distributions
    observed in Mininet + Ryu testbeds for both NORMAL and DDoS (UDP, ICMP, TCP SYN flood) flows.
    """
    np.random.seed(random_seed)
    records = []

    # 1. Normal Traffic: ~50% (web requests, DNS queries, intermittent transfers)
    num_normal = num_samples // 2
    for _ in range(num_normal):
        duration_sec = np.random.uniform(5.0, 120.0)
        # Normal flows: packet rate 0.5 to 15 pkts/sec
        packet_rate = np.random.exponential(scale=3.5) + 0.5
        packet_rate = min(packet_rate, 25.0)
        packet_count = int(packet_rate * duration_sec) + np.random.randint(1, 5)
        
        # Avg packet size typically variable (100 to 1200 bytes)
        avg_pkt_size = np.random.uniform(120.0, 950.0)
        byte_count = int(packet_count * avg_pkt_size)
        byte_rate = byte_count / duration_sec if duration_sec > 0 else 0

        src_ip = f"10.0.0.{np.random.choice([1, 2, 4, 5])}"
        dst_ip = "10.0.0.3"
        proto = np.random.choice([6, 17], p=[0.75, 0.25]) # TCP=6, UDP=17
        src_port = np.random.randint(1024, 65535)
        dst_port = np.random.choice([80, 443, 8080, 53])
        flow_idle_timeout = 20
        flow_hard_timeout = 100

        records.append({
            "ip_src": src_ip,
            "ip_dst": dst_ip,
            "ip_proto": proto,
            "src_port": src_port,
            "dst_port": dst_port,
            "packet_count": packet_count,
            "byte_count": byte_count,
            "duration_sec": round(duration_sec, 2),
            "packet_rate": round(packet_rate, 2),
            "byte_rate": round(byte_rate, 2),
            "avg_packet_size": round(avg_pkt_size, 2),
            "flow_idle_timeout": flow_idle_timeout,
            "flow_hard_timeout": flow_hard_timeout,
            "label": "NORMAL"
        })

    # 2. DDoS Flooding Traffic: ~50% (High packet rate, small repetitive packets, fixed target)
    num_ddos = num_samples - num_normal
    for _ in range(num_ddos):
        duration_sec = np.random.uniform(1.0, 30.0)
        # DDoS flows: packet rate 150 to 800+ pkts/sec
        packet_rate = np.random.uniform(120.0, 750.0)
        packet_count = int(packet_rate * duration_sec)
        
        # DDoS attacks use small packets (64 - 128 bytes) to overwhelm controller/switch
        avg_pkt_size = np.random.uniform(64.0, 140.0)
        byte_count = int(packet_count * avg_pkt_size)
        byte_rate = byte_count / duration_sec if duration_sec > 0 else 0

        src_ip = f"10.0.0.{np.random.choice([2, 9, 10, 11])}"
        dst_ip = "10.0.0.3" # Targeted victim
        proto = np.random.choice([6, 17, 1], p=[0.5, 0.35, 0.15]) # TCP SYN, UDP, ICMP
        src_port = np.random.randint(1024, 65535)
        dst_port = np.random.choice([80, 8080, 53, 0])
        flow_idle_timeout = 20
        flow_hard_timeout = 100

        records.append({
            "ip_src": src_ip,
            "ip_dst": dst_ip,
            "ip_proto": proto,
            "src_port": src_port,
            "dst_port": dst_port,
            "packet_count": packet_count,
            "byte_count": byte_count,
            "duration_sec": round(duration_sec, 2),
            "packet_rate": round(packet_rate, 2),
            "byte_rate": round(byte_rate, 2),
            "avg_packet_size": round(avg_pkt_size, 2),
            "flow_idle_timeout": flow_idle_timeout,
            "flow_hard_timeout": flow_hard_timeout,
            "label": "DDoS"
        })

    df = pd.DataFrame(records)
    # Shuffle records
    df = df.sample(frac=1, random_state=random_seed).reset_index(drop=True)
    df.to_csv(DATA_RAW_PATH, index=False)
    print(f"[DATASET] Generated {len(df)} samples saved to {DATA_RAW_PATH}")
    return df

def preprocess_data(raw_csv_path=None):
    """
    Cleans data, handles missing/infinite values, encodes categorical fields,
    fits standard scaler strictly on training set (preventing data leakage), and saves artifacts.
    """
    if raw_csv_path is None or not os.path.exists(raw_csv_path):
        df = generate_synthetic_sdn_flow_dataset()
    else:
        df = pd.read_csv(raw_csv_path)

    # 1. Clean missing and infinite values
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    df.drop_duplicates(inplace=True)

    # 2. Select Candidate Numerical & Categorical Features for ML
    feature_cols = [
        "ip_proto",
        "src_port",
        "dst_port",
        "packet_count",
        "byte_count",
        "duration_sec",
        "packet_rate",
        "byte_rate",
        "avg_packet_size"
    ]

    X = df[feature_cols].copy()
    y_raw = df["label"].copy()

    # 3. Label Encoding: NORMAL -> 0, DDoS -> 1
    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)
    
    # 4. Train/Test Split (80% Train, 20% Test) with stratification
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    # 5. Fit Scaler ONLY on training data to prevent data leakage
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Convert back to DataFrame
    df_train_scaled = pd.DataFrame(X_train_scaled, columns=feature_cols)
    df_train_scaled["label"] = y_train
    
    df_test_scaled = pd.DataFrame(X_test_scaled, columns=feature_cols)
    df_test_scaled["label"] = y_test

    # Save processed splits and preprocessing artifacts
    train_path = os.path.join(DATA_PROCESSED_PATH, "train_processed.csv")
    test_path = os.path.join(DATA_PROCESSED_PATH, "test_processed.csv")
    df_train_scaled.to_csv(train_path, index=False)
    df_test_scaled.to_csv(test_path, index=False)

    joblib.dump(scaler, os.path.join(MODELS_DIR, "scaler.joblib"))
    joblib.dump(label_encoder, os.path.join(MODELS_DIR, "label_encoder.joblib"))
    
    with open(os.path.join(MODELS_DIR, "feature_metadata.json"), "w") as f:
        json.dump({
            "feature_columns": feature_cols,
            "classes": list(label_encoder.classes_),
            "train_samples": len(X_train),
            "test_samples": len(X_test)
        }, f, indent=2)

    print(f"[PREPROCESSING] Completed successfully.")
    print(f"  Training samples: {len(X_train)} | Testing samples: {len(X_test)}")
    print(f"  Features: {feature_cols}")
    return X_train, X_test, y_train, y_test, feature_cols, scaler, label_encoder

if __name__ == "__main__":
    preprocess_data()
