# Hash Identifier: Codebase Deep Dive

This document provides a comprehensive, file-by-file breakdown of the Hash Identifier project, explaining the architecture and diving deep into the code to help you understand exactly how it works.

---

## 1. File-by-File Breakdown

### `src/hash_identifier/core.py` (The Brain)
This file contains the **core business logic** of the application. It knows absolutely nothing about printing to the terminal or reading files. Its only job is to take a string and mathematically determine what kind of hash it is.
- **Key concept**: *Data-Driven Architecture*. Instead of writing hundreds of `if/else` statements, I define hashes as data (the `HashSignature` dataclass) and process them dynamically.

### `src/hash_identifier/cli.py` (The Interface)
This is the Command Line Interface (CLI). It imports the logic from `core.py` and handles the interaction with the user.
- **Key concept**: *I/O parsing and Caching*. It uses Python's built-in `argparse` to handle flags like `--json` and `--file`, and uses a caching dictionary to speed up massive batch files.

### `tests/test_core.py` (The Safety Net)
This file contains 55 automated tests using the `pytest` framework. 
- **Key concept**: *Regression Testing*. Every time I added a new feature (like detecting Bitcoin addresses or splitting strings), I wrote a test. This ensures that a change in one part of the code doesn't accidentally break something else.

### `ml_experiment.py` (The Frontier)
A standalone Machine Learning script that uses `scikit-learn`.
- **Key concept**: *Probabilistic Classification*. It proves that an AI model can learn the structural rules of hashes (like length and character distribution) entirely on its own using character n-grams.

### `pre_commit_hook.py` (Defensive Security)
A script designed to be run by Git *before* a commit is allowed. 
- **Key concept**: *Heuristic Scanning*. It scans every line of code being committed, runs it through `core.py`, and blocks the commit if it detects a password hash.

---

## 2. Deep Dive: Core Logic (`core.py`)

Let's dive into the most important functions in `core.py` and understand how they work.

### The `HashSignature` Dataclass
```python
@dataclass
class HashSignature:
    name: str
    length: Optional[int]
    prefix: Optional[str]
    character_set: str           # "hex", "base64", "any"
    is_salted: bool
    hashcat_mode: Optional[int] = None
    john_name: Optional[str] = None
```
> [!NOTE] 
> **Why this matters:** A `dataclass` is just a clean way to define an object in Python. This structure acts as a "blueprint". I define a massive list of these blueprints (the `HASH_TABLE`). If I ever want to add support for a new hash, I don't have to rewrite the logic; I just add a new blueprint to the list!

### The `identify_hash(value)` Function
When you pass a hash to the tool, this is the function that processes it.
1. **Pre-processing**: It strips whitespace and converts the hash to lowercase (since hex hashes are case-insensitive).
2. **Filtering**: It loops through every blueprint in the `HASH_TABLE`.
3. **Prefix Matching (HIGH Confidence)**:
   ```python
   if sig.prefix and value.startswith(sig.prefix):
       results.append(IdentifyResult(sig, "HIGH"))
   ```
   If the hash starts with a known prefix (like `$2b$` for bcrypt), we immediately know what it is. This is labeled `HIGH` confidence.
4. **Structure Matching (MEDIUM Confidence)**:
   ```python
   elif not sig.prefix and sig.length and len(value) == sig.length:
       if sig.character_set == "hex" and is_hex(value):
           results.append(IdentifyResult(sig, "MEDIUM"))
   ```
   If there is no prefix, it checks if the length matches (e.g., 32 characters) and if the character set matches (e.g., all hexadecimal characters). If it does, it's labeled `MEDIUM` confidence because multiple hashes (like MD5 and NTLM) share the exact same structure.

### The `split_and_identify(record)` Function
How does the tool handle a breach dump like `admin@corp.com:5f4dcc3b5aa765d61d8327deb882cf99:s4lt`?
```python
def split_and_identify(record: str) -> list[FieldResult]:
    fields = record.split(':')
    # ... loops through fields ...
```
For each segment separated by a colon:
1. **Hash Check First**: It runs `identify_hash(field)`. If the field perfectly matches a hash structure, it locks it in as a "hash".
2. **Username Heuristic**: If it's not a hash, it checks if it looks like a username.
   ```python
   if index == 0 and len(value) <= 32 and re.match(r'^[a-zA-Z0-9._@\-]+$', value):
       return True
   ```
   If it's the very first item (`index == 0`) and is alphanumeric, or if it contains an `@` symbol, it classifies it as a username.
3. **Salt Heuristic**: If it's short and doesn't match the above, it's classified as a salt.

---

## 3. Deep Dive: The Interface (`cli.py`)

### The Caching Mechanism
When processing a file with 1 million hashes, there are often thousands of duplicate hashes. 
```python
cache: dict[str, list[IdentifyResult]] = {}

for line in file:
    line = line.strip()
    if line in cache:
        matches = cache[line] # O(1) instant lookup!
    else:
        matches = identify_hash(line)
        cache[line] = matches
```
> [!TIP]
> **Performance:** A dictionary in Python is implemented as a Hash Map. Looking up a value in a dictionary is `O(1)` time complexity (instantaneous). By storing the results in `cache`, the tool never calculates the same hash twice, saving massive amounts of CPU time on large breach dumps!

### JSON Serialization
```python
if args.json:
    print(json.dumps(output_data, indent=2 if sys.stdout.isatty() else None))
```
If the user passes `--json`, the tool bypasses the slow terminal coloring of the `rich` library and uses Python's built in `json` module. 
> [!IMPORTANT]
> Notice the `sys.stdout.isatty()` check. If the user is just running the script in their terminal, it pretty-prints the JSON with `indent=2`. But if they are piping the output into a file (`> results.json`), it outputs minified JSON (no indents) to save space and I/O time!
