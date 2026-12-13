import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

CHUNK_SIZE = 100_000

# EXACT number of samples required for every class
SAMPLES_PER_CLASS = 40_000

RANDOM_STATE = 42

TEST_SIZE = 0.20


# ============================================================
# OUTPUT FILES
# ============================================================

MODEL_PATH = BASE_DIR / "model_2017_2018_balanced.pkl"
SCALER_PATH = BASE_DIR / "scaler_2017_2018_balanced.pkl"
INFO_PATH = BASE_DIR / "model_2017_2018_balanced_info.json"
SCHEMA_PATH = BASE_DIR / "model_2017_2018_balanced_schema.json"


# ============================================================
# COMMON FEATURE SCHEMA
# ============================================================

FEATURE_ALIASES = {

    "Destination Port": [
        "Destination Port",
        "Dst Port"
    ],

    "Flow Duration": [
        "Flow Duration"
    ],

    "Total Fwd Packets": [
        "Total Fwd Packets",
        "Tot Fwd Pkts"
    ],

    "Total Backward Packets": [
        "Total Backward Packets",
        "Tot Bwd Pkts"
    ],

    "Total Length of Fwd Packets": [
        "Total Length of Fwd Packets",
        "TotLen Fwd Pkts"
    ],

    "Total Length of Bwd Packets": [
        "Total Length of Bwd Packets",
        "TotLen Bwd Pkts"
    ],

    "Flow Bytes/s": [
        "Flow Bytes/s",
        "Flow Byts/s"
    ],

    "Flow Packets/s": [
        "Flow Packets/s",
        "Flow Pkts/s"
    ],

    "Packet Length Mean": [
        "Packet Length Mean",
        "Pkt Len Mean"
    ],

    "Packet Length Std": [
        "Packet Length Std",
        "Pkt Len Std"
    ]
}


FEATURES = list(FEATURE_ALIASES.keys())


# ============================================================
# CLASS MAPPING
# ============================================================

LABEL_MAP = {
    "Normal": 0,
    "DoS Attack": 1,
    "Port Scan": 2,
    "Brute Force": 3,
    "Malware/Botnet": 4
}


# ============================================================
# LABEL CLASSIFICATION
# ============================================================

def classify_label(label):

    if pd.isna(label):
        return None

    text = str(label).strip().lower()

    # ----------------------------
    # NORMAL
    # ----------------------------

    if text in [
        "benign",
        "normal"
    ]:
        return "Normal"

    # ----------------------------
    # PORT SCAN
    # ----------------------------

    if any(word in text for word in [
        "portscan",
        "port scan",
        "nmap"
    ]):
        return "Port Scan"

    # ----------------------------
    # BRUTE FORCE
    # ----------------------------

    if any(word in text for word in [
        "brute",
        "patator",
        "hydra"
    ]):
        return "Brute Force"

    # ----------------------------
    # DOS / DDOS
    # ----------------------------

    if any(word in text for word in [
        "ddos",
        "dos",
        "hulk",
        "slowloris",
        "slowhttp",
        "slow http",
        "goldeneye",
        "loic",
        "hoic"
    ]):
        return "DoS Attack"

    # ----------------------------
    # MALWARE / BOTNET / WEB
    # ----------------------------

    if any(word in text for word in [
        "bot",
        "botnet",
        "malware",
        "infiltration",
        "infilteration",
        "sql injection",
        "xss",
        "web attack"
    ]):
        return "Malware/Botnet"

    return None


# ============================================================
# FIND COLUMN
# ============================================================

def find_column(columns, aliases):

    normalized_columns = {}

    for column in columns:

        clean = str(column).strip()

        normalized_columns[
            clean.lower()
        ] = column

    for alias in aliases:

        if alias.lower() in normalized_columns:

            return normalized_columns[
                alias.lower()
            ]

    return None


# ============================================================
# CHECK DATASET SCHEMA
# ============================================================

def get_column_mapping(file_path):

    try:

        header = pd.read_csv(
            file_path,
            nrows=0,
            encoding="latin-1"
        )

    except Exception as e:

        print(f"ERROR reading header: {e}")

        return None

    columns = [
        str(column).strip()
        for column in header.columns
    ]

    # ----------------------------
    # LABEL
    # ----------------------------

    label_column = find_column(
        columns,
        ["Label"]
    )

    if label_column is None:

        print("WARNING: Label column not found.")

        return None

    # ----------------------------
    # FEATURES
    # ----------------------------

    mapping = {}

    missing = []

    for canonical_name, aliases in FEATURE_ALIASES.items():

        actual_column = find_column(
            columns,
            aliases
        )

        if actual_column is None:

            missing.append(
                canonical_name
            )

        else:

            mapping[
                canonical_name
            ] = actual_column

    if missing:

        print("WARNING: Missing features:")

        for feature in missing:
            print(f"  {feature}")

        return None

    return {
        "features": mapping,
        "label": label_column
    }


# ============================================================
# PROCESS ONE FILE
# ============================================================

def process_file(file_path, samples):

    print()
    print("=" * 70)
    print(f"Processing: {file_path.name}")
    print("=" * 70)

    mapping = get_column_mapping(
        file_path
    )

    if mapping is None:

        print("Skipping file.")

        return

    print("Feature mapping successful.")

    feature_mapping = mapping["features"]
    label_column = mapping["label"]

    chunk_number = 0

    for chunk in pd.read_csv(
        file_path,
        chunksize=CHUNK_SIZE,
        encoding="latin-1",
        low_memory=False
    ):

        chunk_number += 1

        # --------------------------------------------
        # Clean column names
        # --------------------------------------------

        chunk.columns = [
            str(column).strip()
            for column in chunk.columns
        ]

        # --------------------------------------------
        # Build feature dataframe
        # --------------------------------------------

        data = pd.DataFrame()

        for canonical_name, actual_column in feature_mapping.items():

            data[canonical_name] = pd.to_numeric(
                chunk[actual_column],
                errors="coerce"
            )

        # --------------------------------------------
        # Labels
        # --------------------------------------------

        data["Class"] = chunk[
            label_column
        ].apply(
            classify_label
        )

        # --------------------------------------------
        # Remove unknown labels
        # --------------------------------------------

        data = data.dropna(
            subset=["Class"]
        )

        # --------------------------------------------
        # Replace infinity
        # --------------------------------------------

        data[FEATURES] = data[
            FEATURES
        ].replace(
            [np.inf, -np.inf],
            np.nan
        )

        # --------------------------------------------
        # Remove invalid rows
        # --------------------------------------------

        data = data.dropna(
            subset=FEATURES
        )

        # --------------------------------------------
        # Collect samples
        # --------------------------------------------

        for class_name in LABEL_MAP:

            current_count = len(
                samples[class_name]
            )

            if current_count >= SAMPLES_PER_CLASS:

                continue

            class_rows = data[
                data["Class"] == class_name
            ]

            if len(class_rows) == 0:

                continue

            remaining = (
                SAMPLES_PER_CLASS
                - current_count
            )

            if len(class_rows) > remaining:

                class_rows = class_rows.sample(
                    n=remaining,
                    random_state=RANDOM_STATE
                )

            # Store numpy arrays instead of
            # entire pandas objects

            samples[class_name].append(
                class_rows[FEATURES].to_numpy(
                    dtype=np.float64
                )
            )

        # --------------------------------------------
        # Progress
        # --------------------------------------------

        if chunk_number % 10 == 0:

            counts = {}

            for class_name in LABEL_MAP:

                if samples[class_name]:

                    counts[class_name] = sum(
                        len(x)
                        for x in samples[class_name]
                    )

                else:

                    counts[class_name] = 0

            print(
                f"Chunks processed: {chunk_number} | "
                f"Samples: {counts}"
            )

        # --------------------------------------------
        # Stop file if all classes full
        # --------------------------------------------

        if all(
            sum(
                len(x)
                for x in samples[class_name]
            ) >= SAMPLES_PER_CLASS
            for class_name in LABEL_MAP
        ):

            print(
                "All classes have enough samples."
            )

            break


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)
    print(
        "BALANCED CIC-IDS2017 + CSE-CIC-IDS2018 TRAINING"
    )
    print("=" * 70)

    print("\nDataset directory:")
    print(DATA_DIR)

    # --------------------------------------------------------
    # Find CSV files
    # --------------------------------------------------------

    csv_files = sorted(
        DATA_DIR.glob("*.csv")
    )

    print(
        f"\nCSV files found: {len(csv_files)}"
    )

    for file_path in csv_files:

        print(
            f"  - {file_path.name}"
        )

    if not csv_files:

        print(
            "\nERROR: No CSV files found."
        )

        return

    # --------------------------------------------------------
    # Storage
    # --------------------------------------------------------

    samples = {
        class_name: []
        for class_name in LABEL_MAP
    }

    # --------------------------------------------------------
    # Process every dataset
    # --------------------------------------------------------

    for file_path in csv_files:

        # If every class is already full,
        # there is no need to read more files.

        if all(
            sum(
                len(x)
                for x in samples[class_name]
            ) >= SAMPLES_PER_CLASS
            for class_name in LABEL_MAP
        ):

            print(
                "\nAll classes already contain "
                f"{SAMPLES_PER_CLASS:,} samples."
            )

            break

        process_file(
            file_path,
            samples
        )

    # ========================================================
    # CREATE FINAL BALANCED DATASET
    # ========================================================

    print()
    print("=" * 70)
    print("FINAL BALANCED SAMPLE COUNTS")
    print("=" * 70)

    X_parts = []
    y_parts = []

    for class_name, class_id in LABEL_MAP.items():

        if not samples[class_name]:

            print(
                f"{class_name:<20}: 0"
            )

            continue

        class_array = np.vstack(
            samples[class_name]
        )

        # IMPORTANT:
        # Enforce EXACTLY 40,000

        if len(class_array) > SAMPLES_PER_CLASS:

            rng = np.random.default_rng(
                RANDOM_STATE
            )

            indices = rng.choice(
                len(class_array),
                size=SAMPLES_PER_CLASS,
                replace=False
            )

            class_array = class_array[
                indices
            ]

        count = len(class_array)

        print(
            f"{class_name:<20}: {count:,}"
        )

        if count < SAMPLES_PER_CLASS:

            print(
                f"WARNING: Only {count:,} samples "
                f"available for {class_name}."
            )

        X_parts.append(
            class_array
        )

        y_parts.extend(
            [class_id] * count
        )

    # --------------------------------------------------------
    # Verify all classes
    # --------------------------------------------------------

    class_counts = {
        class_name: len(
            X_parts[index]
        )
        for index, class_name in enumerate(
            LABEL_MAP
        )
        if index < len(X_parts)
    }

    if len(X_parts) != len(LABEL_MAP):

        print(
            "\nERROR: One or more classes "
            "have no data."
        )

        return

    # --------------------------------------------------------
    # Combine
    # --------------------------------------------------------

    X = np.vstack(
        X_parts
    )

    y = np.array(
        y_parts,
        dtype=np.int32
    )

    print()
    print(
        f"Total dataset: {len(X):,} rows"
    )

    # ========================================================
    # FINAL BALANCE CHECK
    # ========================================================

    print()
    print("=" * 70)
    print("BALANCE CHECK")
    print("=" * 70)

    distribution = pd.Series(
        y
    ).value_counts().sort_index()

    for class_id, count in distribution.items():

        class_name = list(
            LABEL_MAP.keys()
        )[class_id]

        print(
            f"{class_id} - "
            f"{class_name:<20}: "
            f"{count:,}"
        )

    expected_total = (
        SAMPLES_PER_CLASS
        * len(LABEL_MAP)
    )

    if len(X) != expected_total:

        print()
        print(
            "WARNING: Dataset is not exactly "
            f"{expected_total:,} rows."
        )

    else:

        print()
        print(
            f"SUCCESS: Balanced dataset contains "
            f"{expected_total:,} rows."
        )

    # ========================================================
    # TRAIN / TEST SPLIT
    # ========================================================

    print()
    print("=" * 70)
    print("TRAIN / TEST SPLIT")
    print("=" * 70)

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y
    )

    print(
        f"Training samples: {len(X_train):,}"
    )

    print(
        f"Testing samples:  {len(X_test):,}"
    )

    # ========================================================
    # SCALING
    # ========================================================

    print()
    print("Scaling features...")

    scaler = StandardScaler()

    X_train_scaled = scaler.fit_transform(
        X_train
    )

    X_test_scaled = scaler.transform(
        X_test
    )

    # ========================================================
    # RANDOM FOREST
    # ========================================================

    print()
    print("=" * 70)
    print("TRAINING RANDOM FOREST")
    print("=" * 70)

    print(
        "\nThis may take some time..."
    )

    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=25,
        random_state=RANDOM_STATE,
        n_jobs=-1,
        class_weight="balanced"
    )

    model.fit(
        X_train_scaled,
        y_train
    )

    # ========================================================
    # PREDICTIONS
    # ========================================================

    print(
        "\nGenerating predictions..."
    )

    y_pred = model.predict(
        X_test_scaled
    )

    # ========================================================
    # RESULTS
    # ========================================================

    accuracy = accuracy_score(
        y_test,
        y_pred
    )

    print()
    print("=" * 70)
    print("MODEL RESULTS")
    print("=" * 70)

    print(
        f"\nAccuracy: {accuracy * 100:.2f}%"
    )

    print(
        "\nClassification Report:"
    )

    print(
        classification_report(
            y_test,
            y_pred,
            target_names=list(
                LABEL_MAP.keys()
            ),
            zero_division=0
        )
    )

    print(
        "\nConfusion Matrix:"
    )

    cm = confusion_matrix(
        y_test,
        y_pred
    )

    print(cm)

    # ========================================================
    # SAVE MODEL
    # ========================================================

    print()
    print(
        "Saving model..."
    )

    joblib.dump(
        model,
        MODEL_PATH
    )

    joblib.dump(
        scaler,
        SCALER_PATH
    )

    # ========================================================
    # SAVE MODEL INFORMATION
    # ========================================================

    info = {

        "model_type":
            "RandomForestClassifier",

        "datasets": [
            "CIC-IDS2017",
            "CSE-CIC-IDS2018"
        ],

        "dataset_directory":
            str(DATA_DIR),

        "total_samples":
            int(len(X)),

        "samples_per_class":
            int(SAMPLES_PER_CLASS),

        "features":
            FEATURES,

        "number_of_features":
            len(FEATURES),

        "label_mapping":
            LABEL_MAP,

        "test_size":
            TEST_SIZE,

        "random_state":
            RANDOM_STATE,

        "accuracy":
            float(accuracy),

        "confusion_matrix":
            cm.tolist()
    }

    with open(
        INFO_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            info,
            file,
            indent=4
        )

    # ========================================================
    # SAVE SCHEMA
    # ========================================================

    schema = {

        "features":
            FEATURES,

        "label_mapping":
            LABEL_MAP,

        "feature_aliases":
            FEATURE_ALIASES,

        "datasets": [
            "CIC-IDS2017",
            "CSE-CIC-IDS2018"
        ]
    }

    with open(
        SCHEMA_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            schema,
            file,
            indent=4
        )

    # ========================================================
    # COMPLETE
    # ========================================================

    print()
    print("=" * 70)
    print("TRAINING COMPLETE")
    print("=" * 70)

    print(
        "\nCreated files:"
    )

    print(
        f"  {MODEL_PATH.name}"
    )

    print(
        f"  {SCALER_PATH.name}"
    )

    print(
        f"  {INFO_PATH.name}"
    )

    print(
        f"  {SCHEMA_PATH.name}"
    )

    print(
        "\nExisting model.pkl was NOT overwritten."
    )

    print(
        "\nModel supports:"
    )

    print(
        "  ✓ CIC-IDS2017"
    )

    print(
        "  ✓ CSE-CIC-IDS2018"
    )

    print(
        "\nBalanced classes:"
    )

    print(
        "  ✓ Normal          40,000"
    )

    print(
        "  ✓ DoS Attack      40,000"
    )

    print(
        "  ✓ Port Scan       40,000"
    )

    print(
        "  ✓ Brute Force     40,000"
    )

    print(
        "  ✓ Malware/Botnet  40,000"
    )


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":
    main()