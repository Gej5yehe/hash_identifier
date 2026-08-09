# Advanced Hash Identifier

A high-performance, structurally-aware Hash Identifier written in modern Python.

This project was built to solve the limitations of classic hash identification tools. It not only identifies over 70+ common password hashes, but also prevents false positives by detecting non-hash strings (like URLs, JWTs, and Bitcoin addresses), generates actionable Hashcat cracking commands, and includes a machine learning experiment proving the implicit learnability of cryptographic structures.

## Features

- **Structural Heuristics**: Accurately identifies hashes using length, character sets, and prefixes.
- **Hashcat Integration**: Automatically suggests Hashcat modes (e.g., `-m 3200` for bcrypt) so you can immediately begin cracking.
- **Batch Processing**: Stream millions of hashes through stdin or via `--file`.
- **High-Throughput JSON Mode**: Bypass rich terminal I/O bottlenecks to process ~8,000 hashes per second by outputting raw JSON (`--json`).
- **Breach Data Splitting**: Handles raw credential dumps natively using `--split` to separate usernames, hashes, and salts automatically.
- **False-Positive Prevention**: Actively rejects Base58 (Bitcoin), Base32, Hex Addresses, URLs, and JWTs instead of blindly classifying them as MD5 or SHA hashes.
- **Pre-commit Hook**: Includes a Git pre-commit hook to prevent developers from accidentally committing HIGH confidence password hashes into repositories.

## Installation

This tool uses `uv` for lightning-fast dependency management and `just` as a command runner.

```bash
# Clone the repository
git clone https://github.com/Gej5yehe/hash_identifier.git
cd hash_identifier

# Install dependencies and setup environment
uv sync
```

## Usage

### Interactive Mode
Run the tool without arguments to drop into an interactive prompt:
```bash
just run
# or
uv run hash_identifier
```

### Single Hash / Inline
```bash
just run 5f4dcc3b5aa765d61d8327deb882cf99
```

### Batch Processing (Files or Stdin)
```bash
just run --file leaked_hashes.txt

# Or via standard input pipeline
cat leaked_hashes.txt | just run
```

### Split Mode (Breach Dumps)
Identify fields in colon-separated breach dumps:
```bash
just run --split 'admin@company.com:5f4dcc3b5aa765d61d8327deb882cf99:s4lt'
```

### JSON Mode (For tooling integration)
```bash
just run --json '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjIQ68YbaS'
```

## Advanced Experiments & Documentation

As part of building this, I documented the physical limits of structural identification and built a machine learning model to prove a point about cryptography and n-grams.

- [Throughput & Tool Comparison](docs/comparison.md): A performance benchmark against classic `hashid` and `name-that-hash`.
- [The Limitations of Structural Identification](docs/limitations.md): Why structural heuristics fail on truncated hashes and length collisions (MD5 vs NTLM).
- **Machine Learning Experiment (`ml_experiment.py`)**: A scikit-learn Logistic Regression classifier trained on character 3-grams of MD5, SHA-256, and bcrypt hashes. It achieves 99.9% accuracy proving that ML models can implicitly learn prefix and length boundaries without explicit rule engines. Run it via `uv run ml_experiment.py`.

## Pre-commit Hook
You can use this tool to prevent accidental credential leaks in your own projects. Add the following to your `.pre-commit-config.yaml`:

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
If the hook flags a false positive, you can bypass it by adding `# pragma: allow-hash` to the line in your source code.

## Testing
This project includes a comprehensive test suite (55 tests) written in `pytest` validating every tier of logic.
```bash
just test
# or
uv run pytest -v
```

## Author
Built by [Gej5yehe](https://github.com/Gej5yehe).

## License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
