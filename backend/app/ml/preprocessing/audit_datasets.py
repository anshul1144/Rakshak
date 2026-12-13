import os
import glob
import pandas as pd
import pyarrow.parquet as pq


DATA_DIR = r".\data"


def audit_csv(file):
    print("\n" + "=" * 80)
    print("CSV:", os.path.basename(file))
    print("=" * 80)

    df = pd.read_csv(file, nrows=5)

    print("Columns:", len(df.columns))

    print("\nColumns:")
    for col in df.columns:
        print(" -", col)

    if "Label" in df.columns:
        print("\nSample labels:")
        print(df["Label"].value_counts(dropna=False))


def audit_parquet(file):
    print("\n" + "=" * 80)
    print("PARQUET:", os.path.basename(file))
    print("=" * 80)

    parquet = pq.ParquetFile(file)

    print("Rows:", parquet.metadata.num_rows)
    print("Columns:", parquet.metadata.num_columns)

    print("\nFirst 20 columns:")
    for col in parquet.schema.names[:20]:
        print(" -", col)

    print("\nLast 10 columns:")
    for col in parquet.schema.names[-10:]:
        print(" -", col)

    if "Label" in parquet.schema.names:
        table = parquet.read(columns=["Label"])
        labels = table["Label"].to_pandas()

        print("\nLabel distribution:")
        print(labels.value_counts(dropna=False))


def main():

    csv_files = sorted(glob.glob(os.path.join(DATA_DIR, "*.csv")))
    parquet_files = sorted(glob.glob(os.path.join(DATA_DIR, "*.parquet")))

    print("Rakshak Dataset Audit")
    print("=" * 80)
    print("CSV files:", len(csv_files))
    print("Parquet files:", len(parquet_files))
    print("Total:", len(csv_files) + len(parquet_files))

    for file in csv_files:
        audit_csv(file)

    for file in parquet_files:
        audit_parquet(file)


if __name__ == "__main__":
    main()