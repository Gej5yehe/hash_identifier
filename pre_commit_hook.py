#!/usr/bin/env python3
"""
pre_commit_hook.py — Prevent accidentally committing password hashes.

Author: Gej5yehe (https://github.com/Gej5yehe)
License: MIT

Reads files provided as arguments, scans line-by-line for things that look
like HIGH confidence password hashes, and blocks the commit if found.
Ignores lines containing `# pragma: allow-hash`.
"""

import sys
import argparse
from pathlib import Path

# Add the src directory to path so we can import our engine
sys.path.insert(0, str(Path(__file__).parent / "src"))

from hash_identifier.core import identify_hash, detect_non_hash

def main():
    parser = argparse.ArgumentParser(description="Check files for accidental hash commits.")
    parser.add_argument("filenames", nargs="*", help="Files to scan")
    args = parser.parse_args()

    found_hashes = False

    for filename in args.filenames:
        path = Path(filename)
        if not path.is_file():
            continue

        try:
            with open(path, "r", encoding="utf-8") as f:
                for line_num, line in enumerate(f, 1):
                    # Skip allowed lines
                    if "# pragma: allow-hash" in line:
                        continue
                    
                    # Heuristic: split line into words, check each word
                    # Hashes usually don't have spaces in them.
                    words = line.strip().split()
                    for word in words:
                        # Clean up punctuation that might surround a string in code
                        clean_word = word.strip(" '\",;()[]{}")
                        if not clean_word or len(clean_word) < 16:
                            continue

                        # Is it explicitly not a hash? (e.g. URL, JWT)
                        if detect_non_hash(clean_word):
                            continue

                        # Check if it's a hash
                        matches = identify_hash(clean_word)
                        if matches and matches[0].confidence == "HIGH":
                            # Ignore Generic-PHC (not implemented in our list, but we ignore broad matches)
                            # Actually, any HIGH confidence match that isn't a false positive.
                            # We might have false positives for 32-char hex (MD5) which is MEDIUM in our tool.
                            # Our tool returns HIGH for prefix matches (e.g. $2b$, $argon2id$).
                            print(f"ERROR: Found possible password hash in {filename}:{line_num}")
                            print(f"       Hash: {clean_word}")
                            print(f"       Identified as: {matches[0].signature.name} (Confidence: {matches[0].confidence})")
                            print("       To bypass this check, add '# pragma: allow-hash' to the line.")
                            found_hashes = True
        except UnicodeDecodeError:
            # Skip binary files
            pass

    if found_hashes:
        sys.exit(1)
    
    sys.exit(0)

if __name__ == "__main__":
    main()
