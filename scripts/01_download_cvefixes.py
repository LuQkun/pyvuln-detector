
"""Download CVEfixes from Zenodo with automatic resume and retries."""

import argparse
import re
import time
import zipfile
from pathlib import Path

import requests
from tqdm import tqdm

URLS = {
    "v1.0.8": "https://zenodo.org/records/13118970/files/CVEfixes_v1.0.8.zip?download=1",
    "v1.0.0": "https://zenodo.org/records/4476564/files/CVEfixes_v1.0.0.zip?download=1",
}

CHUNK_SIZE = 1024 * 1024
MAX_RETRIES = 10


def download(url, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)

    session = requests.Session()
    attempt = 0

    while True:
        done = dest.stat().st_size if dest.exists() else 0
        headers = {}

        if done:
            headers["Range"] = f"bytes={done}-"

        try:
            with session.get(
                url,
                headers=headers,
                stream=True,
                timeout=(30, 180),
            ) as response:

                if response.status_code == 416:
                    content_range = response.headers.get(
                        "Content-Range", ""
                    )
                    match = re.search(r"\*/(\d+)", content_range)

                    if match and done == int(match.group(1)):
                        print("Download already complete.")
                        return

                    raise requests.RequestException(
                        "Server rejected the requested byte range."
                    )

                response.raise_for_status()

                if response.status_code == 206:
                    content_range = response.headers.get(
                        "Content-Range", ""
                    )
                    match = re.match(
                        r"bytes (\d+)-(\d+)/(\d+)",
                        content_range,
                    )

                    if not match or int(match.group(1)) != done:
                        raise requests.RequestException(
                            "Invalid Content-Range response."
                        )

                    total = int(match.group(3))
                    mode = "ab"

                elif response.status_code == 200:
                    # Server ignored Range; restart safely.
                    done = 0
                    total = int(
                        response.headers.get("Content-Length", 0)
                    )
                    mode = "wb"

                else:
                    response.raise_for_status()

                if total and done == total:
                    print("Download already complete.")
                    return

                with open(dest, mode) as file:
                    with tqdm(
                        total=total or None,
                        initial=done,
                        unit="B",
                        unit_scale=True,
                        desc="CVEfixes",
                    ) as bar:

                        for chunk in response.iter_content(
                            chunk_size=CHUNK_SIZE
                        ):
                            if chunk:
                                file.write(chunk)
                                bar.update(len(chunk))

                actual = dest.stat().st_size

                if total and actual != total:
                    raise requests.RequestException(
                        f"Incomplete download: {actual}/{total} bytes"
                    )

                print(f"\nDownload complete: {dest}")
                return

        except (requests.RequestException, OSError) as error:
            attempt += 1

            if attempt > MAX_RETRIES:
                raise RuntimeError(
                    "Download failed after multiple retries. "
                    "Your partial file has been retained. "
                    "Run the command again to resume."
                ) from error

            print(f"\nConnection interrupted: {error}")
            print(
                f"Retrying ({attempt}/{MAX_RETRIES}) in "
                f"{min(10 * attempt, 60)} seconds..."
            )

            time.sleep(min(10 * attempt, 60))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--version",
        choices=URLS,
        default="v1.0.8",
    )
    parser.add_argument("--out", default="data/raw")
    args = parser.parse_args()

    out = Path(args.out)
    zip_path = out / f"CVEfixes_{args.version}.zip"

    download(URLS[args.version], zip_path)

    print("\nChecking ZIP file...")

    if not zipfile.is_zipfile(zip_path):
        raise RuntimeError("Downloaded file is not a valid ZIP archive.")

    print("ZIP file is valid.")
    print("Unzipping...")

    with zipfile.ZipFile(zip_path) as archive:
        archive.extractall(out)

    dbs = list(out.rglob("*.db"))
    dumps = list(out.rglob("*.sql*"))

    if dbs:
        print(f"SQLite database found: {dbs[0]}")
    elif dumps:
        db = out / "CVEfixes.db"
        print(
            f"SQL dump found: {dumps[0]}\n"
            "Create the database using SQLite."
        )
        print(f"Target database: {db}")
    else:
        print("No .db or .sql file found. Check extracted folders.")


if __name__ == "__main__":
    main()
