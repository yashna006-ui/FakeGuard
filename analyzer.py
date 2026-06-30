"""
analyzer.py
Static analysis engine for FakeGuard.

Runs 5 checks on an uploaded .exe WITHOUT ever executing it:
  1. Digital signature presence
  2. Suspicious filename pattern
  3. File size sanity check
  4. Embedded scareware/suspicious string scan
  5. Hash blacklist lookup

Each check returns: {"name", "passed": bool, "detail": str}
"passed" = True means the file looks OK on that check.
"""

import hashlib
import os
import re

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

# ---------- Reference data ----------

SUSPICIOUS_FILENAME_KEYWORDS = [
    "crack", "keygen", "patch", "activator", "loader", "unlock",
    "premium_free", "free_premium", "nulled", "warez", "serial_key",
]

SCAREWARE_PHRASES = [
    "your pc is infected",
    "click to scan now",
    "your license has expired",
    "call this number immediately",
    "your computer has been locked",
    "virus detected immediately remove",
    "register now to remove threats",
    "system at risk",
    "your files will be deleted",
]

# Rough expected size ranges (in MB) for commonly-impersonated software.
# Real installers fall inside this range; wildly smaller files claiming
# to be these programs are a classic scareware/fake-installer trick.
EXPECTED_SIZE_RANGES_MB = {
    # Chrome's real download is usually the small "stub" online installer
    # (a few MB) which then downloads the browser during setup. The full
    # ~60-110MB size only applies to the rare offline/standalone installer.
    "chrome": (1, 110),
    "windows_defender": (50, 300),
    "antivirus": (20, 300),
    "photoshop": (500, 3000),
    "office": (300, 4000),
    "vlc": (30, 60),
}

BLACKLIST_FILE = os.path.join(os.path.dirname(__file__), "known_bad_hashes.txt")


def _load_blacklist():
    if not os.path.exists(BLACKLIST_FILE):
        return set()
    with open(BLACKLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
        return {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}


def _sha256_of(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def check_digital_signature(filepath):
    """A legitimate installer is almost always code-signed. Cracked/fake
    software is almost never signed by a real, verifiable publisher."""
    if not PEFILE_AVAILABLE:
        return {"name": "Digital Signature", "passed": None,
                "detail": "pefile not installed — check skipped"}
    try:
        pe = pefile.PE(filepath, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]])
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        signed = sec_dir.VirtualAddress != 0 and sec_dir.Size != 0
        pe.close()
        if signed:
            return {"name": "Digital Signature", "passed": True,
                     "detail": "File contains an embedded digital signature block."}
        return {"name": "Digital Signature", "passed": False,
                 "detail": "No digital signature found — unsigned executables are a major red flag."}
    except Exception as e:
        return {"name": "Digital Signature", "passed": False,
                 "detail": f"Could not verify signature (file may be corrupted/non-PE): {e}"}


def check_filename_pattern(filename):
    """Cracked software is almost always named with telltale piracy keywords."""
    lower = filename.lower()
    hits = [kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in lower]
    if hits:
        return {"name": "Filename Pattern", "passed": False,
                 "detail": f"Filename contains suspicious keyword(s): {', '.join(hits)}"}
    return {"name": "Filename Pattern", "passed": True,
             "detail": "No suspicious keywords found in filename."}


def check_file_size(filename, filepath):
    """Fake installers impersonating well-known software are very often
    far smaller than the real thing (e.g. a 'Windows Defender' that's 2MB)."""
    lower = filename.lower()
    size_mb = os.path.getsize(filepath) / (1024 * 1024)

    for keyword, (min_mb, max_mb) in EXPECTED_SIZE_RANGES_MB.items():
        if keyword in lower:
            if min_mb <= size_mb <= max_mb:
                return {"name": "File Size Check", "passed": True,
                         "detail": f"Size ({size_mb:.1f} MB) is within expected range for '{keyword}' "
                                   f"installers ({min_mb}-{max_mb} MB)."}
            return {"name": "File Size Check", "passed": False,
                     "detail": f"Size ({size_mb:.1f} MB) is abnormal for a '{keyword}' installer "
                               f"(expected {min_mb}-{max_mb} MB) — possible fake/repackaged file."}

    # No exact name match — apply a general plausibility range instead of
    # staying neutral, so this check always gives a real pass/fail verdict.
    GENERIC_MIN_MB = 0.05    # 50 KB — real installers are essentially never smaller
    GENERIC_MAX_MB = 3000    # 3 GB — generously high ceiling to avoid false positives

    if size_mb < GENERIC_MIN_MB:
        return {"name": "File Size Check", "passed": False,
                 "detail": f"File is only {size_mb*1024:.0f} KB — unusually tiny for a real installer, "
                           f"a common trait of fake/scareware executables."}

    if size_mb > GENERIC_MAX_MB:
        return {"name": "File Size Check", "passed": False,
                 "detail": f"File is {size_mb:.0f} MB — unusually large, worth double-checking "
                           f"the source before running it."}

    return {"name": "File Size Check", "passed": True,
             "detail": f"File size is {size_mb:.1f} MB — within a plausible range for a real installer. "
                       f"(No specific reference profile exists for this exact software name.)"}


def check_embedded_strings(filepath):
    """Extract readable text from the binary and look for scareware
    language — classic fake-antivirus / tech-support-scam wording."""
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        text = re.findall(rb"[\x20-\x7e]{5,}", data)
        readable = " ".join(t.decode("ascii", errors="ignore") for t in text).lower()

        hits = [phrase for phrase in SCAREWARE_PHRASES if phrase in readable]
        if hits:
            return {"name": "Embedded String Scan", "passed": False,
                     "detail": f"Scareware-style text found inside file: \"{hits[0]}\""}
        return {"name": "Embedded String Scan", "passed": True,
                 "detail": "No scareware/scam language detected in embedded text."}
    except Exception as e:
        return {"name": "Embedded String Scan", "passed": False,
                 "detail": f"Could not scan file contents: {e}"}


def check_hash_blacklist(filepath):
    """Compare the file's SHA-256 fingerprint against a local list of
    known-bad hashes — same concept as a malware signature database."""
    file_hash = _sha256_of(filepath)
    blacklist = _load_blacklist()
    if file_hash.lower() in blacklist:
        return {"name": "Hash Blacklist", "passed": False,
                 "detail": f"SHA-256 hash matches a KNOWN-BAD entry in the blacklist.",
                 "hash": file_hash}
    return {"name": "Hash Blacklist", "passed": True,
             "detail": "Hash not found in known-bad list.", "hash": file_hash}


def analyze_file(filepath, original_filename):
    """Runs all checks and returns a structured report."""
    checks = []

    sig = check_digital_signature(filepath)
    checks.append(sig)

    checks.append(check_filename_pattern(original_filename))
    checks.append(check_file_size(original_filename, filepath))
    checks.append(check_embedded_strings(filepath))

    hash_check = check_hash_blacklist(filepath)
    checks.append(hash_check)

    return {
        "filename": original_filename,
        "sha256": hash_check.get("hash", _sha256_of(filepath)),
        "size_bytes": os.path.getsize(filepath),
        "checks": checks,
    }