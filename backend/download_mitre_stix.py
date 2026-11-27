"""
Reproducible downloader for the official MITRE ATT&CK Enterprise STIX 2.1 bundle.
Usage:
    python backend/download_mitre_stix.py
"""
import hashlib
import os
import urllib.request

OFFICIAL_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
TARGET_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "datasets",
    "enterprise-attack-official.json",
)


def main() -> None:
    os.makedirs(os.path.dirname(TARGET_PATH), exist_ok=True)
    print(f"Downloading official MITRE ATT&CK Enterprise STIX 2.1 bundle from:\n  {OFFICIAL_STIX_URL}")
    urllib.request.urlretrieve(OFFICIAL_STIX_URL, TARGET_PATH)
    sha256 = hashlib.sha256()
    with open(TARGET_PATH, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            sha256.update(chunk)
    size = os.path.getsize(TARGET_PATH)
    print(f"Saved to {TARGET_PATH} ({size:,} bytes, SHA-256: {sha256.hexdigest()})")


if __name__ == "__main__":
    main()
