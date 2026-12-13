import pyarrow.parquet as pq
import glob
import os

files = sorted(glob.glob(r".\data\*.parquet"))

print("=" * 100)
print(f"PARQUET FILES FOUND: {len(files)}")
print("=" * 100)

for file in files:
    print("\n" + "=" * 100)
    print(f"FILE: {os.path.basename(file)}")
    print("=" * 100)

    parquet = pq.ParquetFile(file)

    print(f"Rows: {parquet.metadata.num_rows}")
    print(f"Columns: {parquet.metadata.num_columns}")

    print("\nColumn names:")

    for i, column in enumerate(parquet.schema.names, start=1):
        print(f"{i:3}. {column}")