"""Save the full path of every changed file. The function CSVs only hold the file name, which is not enough
to recognise test code in files such as tests/utils.py.

Usage: python scripts/02c_extract_file_paths.py
"""
import csv
import sqlite3
from pathlib import Path

conn = sqlite3.connect("file:data/raw/CVEfixes.db?mode=ro", uri=True)
out = Path("data/processed/file_paths.csv")
with out.open("w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["file_change_id", "path"])
    n = 0
    for fid, old, new in conn.execute("SELECT file_change_id, old_path, new_path FROM file_change"):
        w.writerow([fid, new if old in (None, "", "None") else old])
        n += 1
print(f"Saved {n:,} paths to {out}")
