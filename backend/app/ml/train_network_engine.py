import os
import sys
import time
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
MODELS_DIR.mkdir(parents=True, exist_ok=True)

FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Mean",
    "Packet Length Std"
]

FEATURE_ALIASES = {
    "Destination Port": ["destination port", "dst port"],
    "Flow Duration": ["flow duration"],
    "Total Fwd Packets": ["total fwd packets", "tot fwd pkts"],
    "Total Backward Packets": ["total backward packets", "tot bwd pkts"],
    "Total Length of Fwd Packets": ["total length of fwd packets", "totlen fwd pkts"],
    "Total Length of Bwd Packets": ["total length of bwd packets", "totlen bwd pkts"],
    "Flow Bytes/s": ["flow bytes/s", "flow byts/s"],
    "Flow Packets/s": ["flow packets/s", "flow pkts/s"],
    "Packet Length Mean": ["packet length mean", "pkt len mean"],
    "Packet Length Std": ["packet length std", "pkt len std"]
}

LABEL_MAP = {
    "Normal": 0,
    "DoS Attack": 1,
    "Port Scan": 2,
    "Brute Force": 3,
    "Malware/Botnet": 4
}

CLASS_NAMES = {v: k for k, v in LABEL_MAP.items()}

def load_unsw_dataset(samples_per_class=8000):
    unsw_train_path = DATA_DIR / "UNSW_NB15_training-set.parquet"
    if not unsw_train_path.exists():
        print("[-] UNSW-NB15 dataset not found.")
        return None
        
    print(f"[*] Extracting UNSW-NB15 features from {unsw_train_path.name}...")
    df = pd.read_parquet(unsw_train_path)
    
    dur_sec = df['dur'].replace(0, 0.000001)
    
    unsw_df = pd.DataFrame()
    unsw_df["Destination Port"] = 80.0
    unsw_df["Flow Duration"] = (df['dur'] * 1_000_000).clip(lower=0, upper=1e8)
    unsw_df["Total Fwd Packets"] = df['spkts'].clip(lower=0)
    unsw_df["Total Backward Packets"] = df['dpkts'].clip(lower=0)
    unsw_df["Total Length of Fwd Packets"] = df['sbytes'].clip(lower=0)
    unsw_df["Total Length of Bwd Packets"] = df['dbytes'].clip(lower=0)
    unsw_df["Flow Bytes/s"] = ((df['sbytes'] + df['dbytes']) / dur_sec).clip(lower=0, upper=1e8)
    unsw_df["Flow Packets/s"] = df['rate'].clip(lower=0, upper=1e6)
    unsw_df["Packet Length Mean"] = df['smean'].clip(lower=0, upper=65535)
    unsw_df["Packet Length Std"] = (df['smean'] * 0.25).clip(lower=0, upper=65535)
    
    target_series = pd.Series(index=df.index, dtype=int)
    cat_lower = df['attack_cat'].astype(str).str.lower()
    target_series[cat_lower.str.contains('normal')] = 0
    target_series[cat_lower.str.contains('dos')] = 1
    target_series[cat_lower.str.contains('recon')] = 2
    target_series[cat_lower.str.contains('generic|fuzz|exploit')] = 3
    target_series[cat_lower.str.contains('backdoor|shellcode|worm')] = 4
    
    unmapped = target_series.isna()
    target_series[unmapped & (df['label'] == 0)] = 0
    target_series[unmapped & (df['label'] == 1)] = 1
    
    unsw_df["target"] = target_series.fillna(0).astype(int)
    
    sampled_frames = []
    for cid in range(5):
        sub = unsw_df[unsw_df["target"] == cid]
        if not sub.empty:
            take_n = min(len(sub), samples_per_class)
            sampled_frames.append(sub.sample(n=take_n, random_state=42))
            print(f"    - UNSW-NB15 Class {cid} ({CLASS_NAMES[cid]}): {take_n:,} samples")
            
    return pd.concat(sampled_frames, ignore_index=True)

def load_cic_datasets(samples_per_class=12000):
    print("[*] Gathering CIC-IDS2017 and CSE-CIC-IDS2018 records...")
    
    candidate_files = [
        DATA_DIR / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        DATA_DIR / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        DATA_DIR / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
        DATA_DIR / "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
        DATA_DIR / "Monday-WorkingHours.pcap_ISCX.csv",
        DATA_DIR / "02-14-2018.csv",
        DATA_DIR / "02-15-2018.csv",
        DATA_DIR / "02-16-2018.csv",
        DATA_DIR / "02-20-2018.csv",
        DATA_DIR / "02-21-2018.csv"
    ]
    
    class_buckets = {0: [], 1: [], 2: [], 3: [], 4: []}
    
    for fpath in candidate_files:
        if not fpath.exists():
            continue
        try:
            head = pd.read_csv(fpath, nrows=35000, encoding='latin-1', low_memory=False)
            norm_cols = {str(c).strip().lower(): c for c in head.columns}
            
            label_col = next((norm_cols[k] for k in ["label", "target", "class"] if k in norm_cols), None)
            if not label_col:
                continue
                
            matched_map = {}
            for canonical, aliases in FEATURE_ALIASES.items():
                for a in aliases:
                    if a in norm_cols:
                        matched_map[canonical] = norm_cols[a]
                        break
            if len(matched_map) != len(FEATURE_COLUMNS):
                continue
                
            sub_df = pd.DataFrame()
            for std_name in FEATURE_COLUMNS:
                sub_df[std_name] = pd.to_numeric(head[matched_map[std_name]], errors='coerce').fillna(0)
                
            raw_labels = head[label_col].astype(str).str.lower()
            targets = pd.Series(index=sub_df.index, dtype=int)
            targets[raw_labels.str.contains("benign|normal|safe")] = 0
            targets[raw_labels.str.contains("dos|ddos|slow|goldeneye|hulk")] = 1
            targets[raw_labels.str.contains("portscan|scan|probe")] = 2
            targets[raw_labels.str.contains("brute|patator|hydra")] = 3
            targets[raw_labels.str.contains("bot|infil|malware|sql|xss|web")] = 4
            
            sub_df["target"] = targets
            sub_df.dropna(subset=["target"] + FEATURE_COLUMNS, inplace=True)
            sub_df["target"] = sub_df["target"].astype(int)
            
            for cid in range(5):
                matches = sub_df[sub_df["target"] == cid]
                if not matches.empty:
                    class_buckets[cid].append(matches.head(4000))
        except Exception as e:
            pass
            
    frames = []
    for cid in range(5):
        if class_buckets[cid]:
            cat_df = pd.concat(class_buckets[cid], ignore_index=True)
            take_n = min(len(cat_df), samples_per_class)
            frames.append(cat_df.sample(n=take_n, random_state=42))
            print(f"    - CIC-IDS 2017/2018 Class {cid} ({CLASS_NAMES[cid]}): {take_n:,} samples")
            
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()

def train_unified_network_model():
    print("=" * 70)
    print("   RAKSHAK NETWORK THREAT ENGINE - MULTI-DATASET TRAINING PIPELINE")
    print("   Datasets: CIC-IDS2017 + CSE-CIC-IDS2018 + UNSW-NB15")
    print("=" * 70)
    
    unsw_df = load_unsw_dataset(samples_per_class=10000)
    cic_df = load_cic_datasets(samples_per_class=15000)
    
    dfs = []
    if unsw_df is not None and not unsw_df.empty:
        dfs.append(unsw_df)
    if not cic_df.empty:
        dfs.append(cic_df)
        
    combined = pd.concat(dfs, ignore_index=True)
    
    for col in FEATURE_COLUMNS:
        combined[col] = pd.to_numeric(combined[col], errors='coerce').fillna(0.0)
        combined[col] = combined[col].replace([np.inf, -np.inf], 0.0)
        q99 = combined[col].quantile(0.99)
        if q99 > 0:
            combined[col] = combined[col].clip(lower=0, upper=q99 * 5)
            
    print(f"\n[*] Total unified multi-dataset records: {len(combined):,}")
    for cid in range(5):
        cnt = (combined['target'] == cid).sum()
        print(f"    - [{cid}] {CLASS_NAMES[cid]}: {cnt:,} samples")
        
    X = combined[FEATURE_COLUMNS].values.astype(np.float32)
    y = combined['target'].values.astype(np.int32)
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    print("[*] Training RandomForestClassifier (n_estimators=100, max_depth=25)...")
    t0 = time.time()
    rf = RandomForestClassifier(n_estimators=100, max_depth=25, random_state=42, n_jobs=-1)
    rf.fit(X_train_scaled, y_train)
    print(f"[+] Trained in {time.time() - t0:.2f}s")
    
    y_pred = rf.predict(X_test_scaled)
    acc = accuracy_score(y_test, y_pred)
    cm = confusion_matrix(y_test, y_pred).tolist()
    
    print("\n" + "=" * 70)
    print(f"[*] NETWORK THREAT ENGINE EVALUATION:")
    print(f"    - Accuracy: {acc * 100:.2f}%")
    print("=" * 70)
    print(classification_report(y_test, y_pred, target_names=[CLASS_NAMES[i] for i in range(5)]))
    
    out_model = MODELS_DIR / "network_model.pkl"
    out_scaler = MODELS_DIR / "network_scaler.pkl"
    out_info = MODELS_DIR / "network_model_info.json"
    out_schema = MODELS_DIR / "network_model_schema.json"
    
    print(f"[*] Serializing Network Model to: {out_model}")
    joblib.dump(rf, out_model, compress=3)
    joblib.dump(scaler, out_scaler, compress=3)
    
    # Save copy to base ml/ for legacy path consumers
    joblib.dump(rf, BASE_DIR / "model.pkl", compress=3)
    joblib.dump(scaler, BASE_DIR / "scaler.pkl", compress=3)
    
    info = {
        "model_type": "RandomForestClassifier",
        "engine": "Network Threat Engine",
        "datasets": [
            "CIC-IDS2017",
            "CSE-CIC-IDS2018",
            "UNSW-NB15"
        ],
        "total_samples": len(combined),
        "features": FEATURE_COLUMNS,
        "number_of_features": len(FEATURE_COLUMNS),
        "label_mapping": LABEL_MAP,
        "test_size": 0.2,
        "random_state": 42,
        "accuracy": round(float(acc), 4),
        "confusion_matrix": cm,
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    
    with open(out_info, "w") as f:
        json.dump(info, f, indent=4)
    with open(BASE_DIR / "model_info.json", "w") as f:
        json.dump(info, f, indent=4)
        
    schema_data = {
        "schema": "rakshak-network-v2",
        "datasets": ["CIC-IDS2017", "CSE-CIC-IDS2018", "UNSW-NB15"],
        "features": FEATURE_COLUMNS
    }
    with open(out_schema, "w") as f:
        json.dump(schema_data, f, indent=4)
    with open(BASE_DIR / "model_schema.json", "w") as f:
        json.dump(schema_data, f, indent=4)
        
    print("[+] Multi-dataset Network Threat Engine model trained and written!\n")
    return info

if __name__ == "__main__":
    train_unified_network_model()
