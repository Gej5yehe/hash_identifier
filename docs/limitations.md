# Tier 5: The Limitations of Structural Hash Identification

My tool relies heavily on **structural heuristics**: length, prefix, and character set. While this is fast and interpretable, it is fundamentally limited. This document outlines exactly where my tool (and any structural hash identifier) fails.

## 1. The Collision of Lengths
Multiple algorithms produce exactly the same output length and use the same character set. 
- **Example**: `MD5`, `MD4`, `NTLM`, and `Snefru-128` all produce exactly 32 hexadecimal characters. 
- **The Problem**: If a user inputs `5f4dcc3b5aa765d61d8327deb882cf99`, my tool cannot definitively say it is an MD5 hash. It can only say it is a 32-character hex string. NTLM is equally likely in a Windows environment. I list all possibilities with "MEDIUM" confidence, leaving the final decision to the human operator.

## 2. The Case Sensitivity Issue
Hashes are typically represented in hexadecimal format, but libraries differ in how they print hex.
- **Example**: `5f4dcc...` vs `5F4DCC...`.
- **The Problem**: Some obscure hashes or specific implementation variations might mandate a specific case (e.g., all uppercase). Because I normalize character sets and allow both upper and lowercase `A-F`, I lose potential forensic information about *what tool* generated the hash based on its case preference.

## 3. Truncated Hashes
Adversaries or automated loggers sometimes truncate long hashes to save space.
- **Example**: A developer logs the first 32 characters of a 64-character SHA-256 hash.
- **The Problem**: My tool will see 32 hex characters and boldly identify it as MD5 or NTLM. It has no way of knowing it's looking at half of a SHA-256 hash. The structure perfectly matches MD5, leading to a false identification.

## 4. Custom Encoding and Wrappers
Organizations often wrap standard hashes in custom formats for database storage.
- **Example**: An organization might base64-encode a raw binary SHA-256 hash instead of hex-encoding it, or they might prepend a custom identifier like `{CORP-MD5}5f4d...`.
- **The Problem**: Unless I explicitly hardcode the `{CORP-MD5}` prefix into my `HASH_TABLE`, my tool will fail to identify it or flag it as garbage, even though the underlying cryptographic primitive is standard.

### Conclusion
Structural identification is a heuristic, not a guarantee. The only way to achieve 100% certainty is to use a probabilistic machine learning model (which can learn hidden n-gram patterns in the hash output) or, ultimately, to successfully crack the hash with the suspected algorithm.
