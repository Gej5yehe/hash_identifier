<div align="center">

  <!-- Animated Header Banner -->
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:000000,100:00FF00&height=200&section=header&text=Hash%20Identifier&fontSize=50&fontColor=00FF00&animation=twinkling&desc=Advanced%20Cryptographic%20Hash%20Analysis%20Tool&descAlignY=65&descAlign=50" width="100%" />

  <br>

  <!-- Badges -->
  <img src="https://img.shields.io/badge/Python-3.14+-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Tests-55%20Passing-00FF00?style=for-the-badge&logo=pytest&logoColor=black" />
  <img src="https://img.shields.io/badge/ML%20Accuracy-99.97%25-00FF00?style=for-the-badge&logo=scikit-learn&logoColor=black" />
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" />

  <br><br>

  <p>
    A high-performance, structurally-aware hash identification engine built in modern Python.<br>
    Identifies <strong>70+ hash formats</strong>, generates <strong>Hashcat cracking commands</strong>, detects <strong>non-hash false positives</strong>,<br>
    and includes a <strong>machine learning experiment</strong> proving the learnability of cryptographic structure.
  </p>

</div>

---

### ⚡ Live Demo

```text
$ python -m hash_identifier 5f4dcc3b5aa765d61d8327deb882cf99

                        Possible Hash Matches
┌─────┬─────────────────────────────┬──────────────┬────────────┐
│  #  │ Hash Name                   │ Hashcat Mode │ Confidence │
├─────┼─────────────────────────────┼──────────────┼────────────┤
│  1  │ MD5                         │      0       │   MEDIUM   │
│  2  │ NTLM                        │    1000      │   MEDIUM   │
│  3  │ MD4                         │     900      │   MEDIUM   │
│  4  │ LM                          │    3000      │   MEDIUM   │
│  5  │ Domain Cached Credentials   │    1100      │   MEDIUM   │
└─────┴─────────────────────────────┴──────────────┴────────────┘
  Next step: hashcat -m 0 -a 0 '5f4dcc3b...' wordlist.txt  (MD5)
```

```text
$ python -m hash_identifier '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjIQ68YbaS'

                        Possible Hash Matches
┌─────┬───────────────┬──────────────┬────────────┐
│  #  │ Hash Name     │ Hashcat Mode │ Confidence │
├─────┼───────────────┼──────────────┼────────────┤
│  1  │ bcrypt        │    3200      │    HIGH    │
└─────┴───────────────┴──────────────┴────────────┘
  Next step: hashcat -m 3200 -a 0 '$2b$12$EixZ...' wordlist.txt  (bcrypt)
```

```text
$ python -m hash_identifier --split 'admin@corp.com:5f4dcc3b5aa765d61d8327deb882cf99:s4lt'

                    Field Analysis (split on ':')
┌─────────┬──────────────────────────┬───────────┬─────────────────┐
│ Field # │ Value                    │ Type      │ Possible Hashes │
├─────────┼──────────────────────────┼───────────┼─────────────────┤
│    0    │ admin@corp.com           │ USERNAME  │        —        │
│    1    │ 5f4dcc3b5aa765d61d83...  │ HASH      │ MD5, NTLM, MD4  │
│    2    │ s4lt                     │ SALT      │        —        │
└─────────┴──────────────────────────┴───────────┴─────────────────┘
```

---

### 🧠 Features

<table>
  <tr>
    <td width="50%">

**🔍 Structural Heuristics**
Identifies hashes using prefix matching (`$2b$`, `$argon2id$`), length validation, and character-set analysis across 70+ formats.

**⚡ Hashcat Integration**
Automatically suggests the correct `hashcat -m` mode so you can immediately start cracking.

**📄 Batch Processing**
Stream millions of hashes via `--file` or stdin pipe. Includes an internal cache for instant deduplication.

</td>
<td width="50%">

**🛡️ False-Positive Prevention**
Actively rejects URLs, Bitcoin addresses (Base58), JWTs, Ethereum hex addresses, and Base32 TOTP secrets.

**🔐 Breach Data Splitting**
Handles raw credential dumps (`user:hash:salt`) natively with `--split`, auto-detecting usernames, hashes, and salts.

**🤖 ML Experiment**
Includes a scikit-learn classifier trained on character n-grams achieving **99.97% accuracy** — proving ML can learn hash structure implicitly.

</td>
  </tr>
</table>

---

### 🚀 Installation (Step-by-Step)

This project uses two tools: **uv** (a fast Python package manager) and **just** (a command runner). Follow these steps from scratch.

#### Step 1: Install Python

Make sure you have **Python 3.12+** installed. You can download it from [python.org](https://www.python.org/downloads/). During installation on Windows, **check the box that says "Add Python to PATH"**.

Verify it works:
```bash
python --version
```

#### Step 2: Install `uv` (Python Package Manager)

`uv` replaces `pip` and `venv`. It is 10-100x faster.

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

**macOS / Linux:**
```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

After installing, **close and reopen your terminal**, then verify:
```bash
uv --version
```

#### Step 3: Install `just` (Command Runner) — Optional

`just` lets you run shortcuts like `just run` and `just test`. It is optional — you can run everything with `uv` directly.

**Windows (PowerShell):**
```powershell
winget install Casey.Just
```

**macOS:**
```bash
brew install just
```

**Linux:**
```bash
cargo install just
# or on Ubuntu/Debian:
snap install --edge just
```

Verify:
```bash
just --version
```

#### Step 4: Clone and Set Up the Project

```bash
# Clone the repository
git clone https://github.com/Gej5yehe/hash_identifier.git
cd hash_identifier

# Install all dependencies (creates .venv automatically)
uv sync
```

That's it! Everything is installed.

#### Step 5: Run the Tool

```bash
# Option A: Using uv (recommended)
uv run python -m hash_identifier

# Option B: Using just (if you installed it)
just run

# Option C: Using the venv directly (Windows)
.venv\Scripts\python.exe -m hash_identifier

# Option C: Using the venv directly (macOS/Linux)
.venv/bin/python -m hash_identifier
```

You should see the interactive banner. Paste any hash and press Enter!

---

### 📖 Usage

| Mode | Command |
|---|---|
| **Interactive** | `uv run python -m hash_identifier` |
| **Single Hash** | `uv run python -m hash_identifier 5f4dcc3b5aa765d61d8327deb882cf99` |
| **JSON Output** | `uv run python -m hash_identifier --json <hash>` |
| **Batch File** | `uv run python -m hash_identifier --file hashes.txt` |
| **Breach Split** | `uv run python -m hash_identifier --split 'user:hash:salt'` |
| **Stdin Pipe** | `cat hashes.txt \| uv run python -m hash_identifier` |
| **Run Tests** | `uv run pytest -v` |
| **ML Experiment** | `uv run ml_experiment.py` |

---

### 📂 Project Structure

```text
hash_identifier/
├── src/hash_identifier/
│   ├── core.py            # Engine: HashSignature, HASH_TABLE, identify_hash()
│   ├── cli.py             # CLI: argparse, Rich tables, caching, JSON output
│   ├── __init__.py        # Public API exports
│   └── __main__.py        # Entry point for python -m
├── tests/
│   └── test_core.py       # 55 automated tests (pytest)
├── docs/
│   ├── comparison.md      # Throughput benchmarks & tool comparison
│   └── limitations.md     # Honest limitations of structural identification
├── ml_experiment.py       # scikit-learn ML classifier experiment
├── pre_commit_hook.py     # Git hook to prevent committing passwords
├── .pre-commit-hooks.yaml # Hook configuration
├── pyproject.toml         # Project config & dependencies
└── LICENSE                # MIT License
```

---

### 🛡️ Pre-commit Hook

Prevent accidental credential leaks in your own projects:

```yaml
repos:
  - repo: local
    hooks:
      - id: block-hashes
        name: Block Accidental Hash Commits
        entry: python pre_commit_hook.py
        language: system
        types: [text]
```
Bypass false positives with `# pragma: allow-hash` on any line.

---

### 📚 Documentation

| Document | Description |
|---|---|
| [Throughput & Tool Comparison](docs/comparison.md) | Performance benchmarks against `hashid` and `name-that-hash` |
| [Limitations of Structural ID](docs/limitations.md) | Honest analysis of where the tool fails (MD5 vs NTLM, truncated hashes) |

---

<div align="center">

  ### 👤 Author

  Built by [Gej5yehe](https://github.com/Gej5yehe)

  <br>

  <img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square" />

  <br><br>

  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:000000,100:00FF00&height=100&section=footer" width="100%" />

</div>
