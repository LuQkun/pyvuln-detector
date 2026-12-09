
"""Extract Python function samples from CVEfixes in batches."""

import argparse
import csv
import sqlite3
from pathlib import Path

QUERY = """
SELECT
    m.method_change_id,
    m.file_change_id,
    m.name,
    m.code,
    m.before_change,
    f.filename,
    f.hash AS commit_hash,
    MIN(fx.repo_url) AS repo_url,
    GROUP_CONCAT(DISTINCT fx.cve_id) AS cve_ids,
    GROUP_CONCAT(DISTINCT c.cwe_id) AS cwe_ids
FROM method_change m
JOIN file_change f ON f.file_change_id = m.file_change_id
JOIN fixes fx ON fx.hash = f.hash
JOIN cwe_classification c ON c.cve_id = fx.cve_id
WHERE f.programming_language = 'Python'
  AND m.code IS NOT NULL
GROUP BY m.method_change_id
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="data/raw/CVEfixes.db")
    parser.add_argument("--out", default="data/processed/python_functions_raw.csv")
    parser.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args()

    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(args.db)

    try:
        conn.execute("PRAGMA temp_store=FILE")
        conn.execute("PRAGMA cache_size=-262144")

        print("Running extraction query...")
        cursor = conn.execute(QUERY)

        source_columns = [column[0] for column in cursor.description]
        columns = [c for c in source_columns if c != "before_change"]
        columns.append("label")

        total = vulnerable = fixed = 0

        with output.open("w", newline="", encoding="utf-8") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=columns)
            writer.writeheader()

            while True:
                rows = cursor.fetchmany(args.batch_size)
                if not rows:
                    break

                for row in rows:
                    record = dict(zip(source_columns, row))
                    before = str(record.pop("before_change")).lower()
                    label = 1 if before in ("true", "1", "1.0") else 0
                    record["label"] = label
                    writer.writerow(record)

                    total += 1
                    if label == 1:
                        vulnerable += 1
                    else:
                        fixed += 1

                csv_file.flush()
                print(f"Extracted {total:,} functions...")

        print("\nExtraction complete.")
        print(f"Total: {total:,}")
        print(f"Vulnerable: {vulnerable:,}")
        print(f"Fixed: {fixed:,}")
        print(f"Output: {output}")

    finally:
        conn.close()


if __name__ == "__main__":
    main()
