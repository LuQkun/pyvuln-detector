"""Build the CVEfixes SQLite database from its compressed SQL dump."""

import gzip
import sqlite3
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
SQL_FILE = BASE / "data/raw/CVEfixes_v1.0.8/Data/CVEfixes_v1.0.8.sql.gz"
DB_FILE = BASE / "data/raw/CVEfixes.db"


def main():
    if not SQL_FILE.exists():
        raise FileNotFoundError(f"SQL dump not found: {SQL_FILE}")

    if DB_FILE.exists() and DB_FILE.stat().st_size > 0:
        raise FileExistsError(
            f"Database already contains data: {DB_FILE}. "
            "Do not overwrite it automatically."
        )

    DB_FILE.parent.mkdir(parents=True, exist_ok=True)

    if DB_FILE.exists():
        DB_FILE.unlink()

    print(f"Reading: {SQL_FILE}")
    print("Starting SQLite import. This may take a long time.")

    conn = sqlite3.connect(DB_FILE)
    conn.isolation_level = None
    statement_buffer = ""
    statement_count = 0

    try:
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("PRAGMA foreign_keys=OFF")

        with gzip.open(SQL_FILE, "rt", encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                statement_buffer += line

                if sqlite3.complete_statement(statement_buffer):
                    statement = statement_buffer.strip()
                    statement_buffer = ""

                    if statement:
                        conn.execute(statement)
                        statement_count += 1

                    if statement_count and statement_count % 100000 == 0:
                        print(
                            f"Processed {statement_count:,} SQL statements "
                            f"(line {line_number:,})"
                        )

        if statement_buffer.strip():
            raise ValueError("The SQL dump ended with an incomplete statement.")

        if conn.in_transaction:
            conn.commit()

        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()

        if not tables:
            raise RuntimeError("Import finished, but no database tables were created.")

        print("\nDatabase import successful.")
        print(f"SQL statements processed: {statement_count:,}")
        print(f"Tables created: {len(tables)}")
        print(f"Database size: {DB_FILE.stat().st_size / (1024**3):.2f} GB")
        print("\nTable names:")
        for table in tables:
            print("-", table[0])

    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise

    finally:
        conn.close()


if __name__ == "__main__":
    main()
