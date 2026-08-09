"""
cli.py — The command-line interface for the Hash Identifier tool.

Author: Gej5yehe (https://github.com/Gej5yehe)
License: MIT

Supports:
  - Interactive mode (default, with banner and loop)
  - Single hash from command-line argument
  - Batch mode from --file or stdin pipe
  - JSON output with --json
  - Multi-field split with --split
"""

import argparse
import json
import sys
import os
from dataclasses import asdict

# Fix Windows terminal encoding — force UTF-8 so Rich can print Unicode
if sys.platform == "win32":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from .core import (
    identify_hash,
    detect_non_hash,
    split_and_identify,
    IdentifyResult,
    FieldResult,
)

console = Console()

BANNER = """[bold cyan]
  _    _           _       _____    _            _   _  __ _           
 | |  | |         | |     |_   _|  | |          | | (_)/ _| |          
 | |__| | __ _ ___| |__     | |  __| | ___ _ __ | |_ _| |_| | ___ _ __ 
 |  __  |/ _` / __| '_ \\    | | / _` |/ _ \\ '_ \\| __| |  _| |/ _ \\ '__|
 | |  | | (_| \\__ \\ | | |  _| || (_| |  __/ | | | |_| | | | |  __/ |   
 |_|  |_|\\__,_|___/_| |_| |_____|\\__,_|\\___|_| |_|\\__|_|_| |_|\\___|_|   
[/bold cyan]
[dim]Advanced Hash Identifier — Identify hash algorithms, get hashcat modes.[/dim]
[yellow]Type a hash and press Enter. Type 'exit' to quit.[/yellow]
"""


# ---------------------------------------------------------------------------
# Output Helpers
# ---------------------------------------------------------------------------

def _build_results_table(matches: list[IdentifyResult]) -> Table:
    """Build a Rich table for the given identification results."""
    table = Table(title="Possible Hash Matches", show_lines=False, pad_edge=True)
    table.add_column("#", style="dim", width=3)
    table.add_column("Hash Name", style="bold cyan", no_wrap=True)
    table.add_column("Hashcat Mode", justify="center", style="magenta")
    table.add_column("John Name", justify="center", style="blue")
    table.add_column("Length", justify="center", style="green")
    table.add_column("Salted?", justify="center", style="yellow")
    table.add_column("Confidence", justify="center")

    for i, result in enumerate(matches, 1):
        sig = result.signature
        conf_style = "bold green" if result.confidence == "HIGH" else "yellow"
        table.add_row(
            str(i),
            sig.name,
            str(sig.hashcat_mode) if sig.hashcat_mode is not None else "—",
            sig.john_name or "—",
            str(sig.length) if sig.length else "Variable",
            "✔ Yes" if sig.is_salted else "✘ No",
            f"[{conf_style}]{result.confidence}[/{conf_style}]",
        )

    return table


def _print_hashcat_hint(matches: list[IdentifyResult], original_hash: str) -> None:
    """Print a suggested hashcat command if any match has a known mode."""
    for result in matches:
        if result.signature.hashcat_mode is not None:
            mode = result.signature.hashcat_mode
            name = result.signature.name
            # Truncate hash for display
            display_hash = original_hash if len(original_hash) < 40 else original_hash[:37] + "..."
            console.print(
                f"  [dim]Next step:[/dim] [bold]hashcat -m {mode} -a 0 "
                f"'{display_hash}' wordlist.txt[/bold]  [dim]({name})[/dim]"
            )
            return


def _results_to_json(target_hash: str, matches: list[IdentifyResult]) -> str:
    """Convert results to a JSON string with indent=2."""
    data = {
        "input": target_hash,
        "candidates": [
            {
                "name": r.signature.name,
                "hashcat_mode": r.signature.hashcat_mode,
                "john_name": r.signature.john_name,
                "length": r.signature.length,
                "is_salted": r.signature.is_salted,
                "confidence": r.confidence,
            }
            for r in matches
        ],
    }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# Display Functions
# ---------------------------------------------------------------------------

def print_banner() -> None:
    """Print the startup banner."""
    console.print(Panel.fit(BANNER, border_style="cyan", padding=(0, 2)))


def print_results(target_hash: str, matches: list[IdentifyResult], *, use_json: bool = False) -> None:
    """Print identification results as either a rich table or JSON."""
    if use_json:
        console.print(_results_to_json(target_hash, matches))
        return

    if not matches:
        console.print(
            f"\n  [bold red]✘[/bold red] [red]No matching hash formats found for:[/red] "
            f"[dim]{target_hash}[/dim]\n"
        )
        return

    console.print()
    console.print(_build_results_table(matches))
    _print_hashcat_hint(matches, target_hash)
    console.print()


def print_non_hash_warning(result) -> None:
    """Print a warning when input is detected as a non-hash value."""
    console.print(f"\n  [bold yellow]⚠ Not a hash — detected as {result.input_type}[/bold yellow]")
    console.print(f"  [dim]{result.message}[/dim]\n")


def print_split_results(results: list[FieldResult], *, use_json: bool = False) -> None:
    """Print results from split-and-identify."""
    if use_json:
        data = {
            "fields": [
                {
                    "index": r.field_index,
                    "value": r.field_value,
                    "type": r.field_type,
                    "matches": [
                        {
                            "name": m.signature.name,
                            "hashcat_mode": m.signature.hashcat_mode,
                            "confidence": m.confidence,
                        }
                        for m in r.matches
                    ],
                }
                for r in results
            ]
        }
        console.print(json.dumps(data, indent=2))
        return

    table = Table(title="Field Analysis (split on ':')", show_lines=True)
    table.add_column("Field #", style="dim", width=8)
    table.add_column("Value", style="cyan", max_width=40, overflow="ellipsis")
    table.add_column("Detected Type", style="bold yellow")
    table.add_column("Possible Hashes", style="green")

    for r in results:
        hash_names = ", ".join(m.signature.name for m in r.matches[:3])
        if len(r.matches) > 3:
            hash_names += f" (+{len(r.matches) - 3} more)"

        type_style = {
            "hash": "bold green",
            "username": "bold blue",
            "salt": "bold yellow",
            "empty": "dim",
            "unknown": "dim red",
        }.get(r.field_type, "white")

        table.add_row(
            str(r.field_index),
            r.field_value if r.field_value else "[dim](empty)[/dim]",
            f"[{type_style}]{r.field_type.upper()}[/{type_style}]",
            hash_names or "—",
        )

    console.print()
    console.print(table)
    console.print()


# ---------------------------------------------------------------------------
# Processing
# ---------------------------------------------------------------------------

def process_single(target_hash: str, *, use_json: bool = False, split_mode: bool = False) -> None:
    """Process a single input string."""
    target_hash = target_hash.strip()
    if not target_hash:
        return

    if split_mode:
        results = split_and_identify(target_hash)
        print_split_results(results, use_json=use_json)
        return

    # Step 1: Check if it's not a hash at all
    non_hash = detect_non_hash(target_hash)
    if non_hash:
        if use_json:
            console.print(json.dumps({
                "input": target_hash,
                "warning": non_hash.input_type,
                "message": non_hash.message,
                "candidates": [],
            }, indent=2))
        else:
            print_non_hash_warning(non_hash)
        return

    # Step 2: Identify it
    matches = identify_hash(target_hash)
    print_results(target_hash, matches, use_json=use_json)


def process_batch(lines: list[str], *, use_json: bool = False, split_mode: bool = False) -> None:
    """Process multiple hashes (from file or stdin)."""
    # Cache for deduplication (Challenge 2.1 twist)
    cache: dict[str, list] = {}
    total = len(lines)

    for i, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if not use_json:
            console.print(f"[dim]── Hash {i}/{total} ──[/dim]")

        if line in cache:
            # Reuse cached result
            if use_json:
                console.print(_results_to_json(line, cache[line]))
            else:
                print_results(line, cache[line])
        else:
            non_hash = detect_non_hash(line)
            if non_hash:
                if use_json:
                    console.print(json.dumps({
                        "input": line,
                        "warning": non_hash.input_type,
                        "message": non_hash.message,
                        "candidates": [],
                    }, indent=2))
                else:
                    print_non_hash_warning(non_hash)
                cache[line] = []
            else:
                matches = identify_hash(line)
                cache[line] = matches
                print_results(line, matches, use_json=use_json)


# ---------------------------------------------------------------------------
# Interactive Mode
# ---------------------------------------------------------------------------

def interactive_mode(*, use_json: bool = False, split_mode: bool = False) -> None:
    """Run the interactive REPL loop."""
    print_banner()
    while True:
        try:
            user_input = console.input(
                "[bold green]❯[/bold green] [green]Enter a hash (or 'exit' to quit):[/green] "
            ).strip()

            if not user_input:
                continue

            if user_input.lower() in ("exit", "quit", "q"):
                console.print("\n[yellow]👋 Goodbye![/yellow]\n")
                break

            process_single(user_input, use_json=use_json, split_mode=split_mode)

        except KeyboardInterrupt:
            console.print("\n[yellow]👋 Goodbye![/yellow]\n")
            break
        except EOFError:
            break


# ---------------------------------------------------------------------------
# CLI Entry Point (argparse)
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser."""
    parser = argparse.ArgumentParser(
        prog="hashid",
        description="Identify cryptographic hash algorithms from their string representation.",
        epilog="Examples:\n"
               "  hashid 5f4dcc3b5aa765d61d8327deb882cf99\n"
               "  hashid --json '$2b$12$EixZ...'\n"
               "  hashid --file hashes.txt\n"
               "  cat hashes.txt | hashid\n"
               "  hashid --split 'admin:5f4dcc3b5aa765d61d8327deb882cf99:s4lt'\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "hash",
        nargs="?",
        default=None,
        help="The hash string to identify.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output results as JSON instead of a colored table.",
    )
    parser.add_argument(
        "--file",
        type=argparse.FileType("r"),
        default=None,
        help="Read hashes from a file (one per line).",
    )
    parser.add_argument(
        "--split",
        action="store_true",
        help="Split input on ':' and identify each field (e.g. user:hash:salt).",
    )
    return parser


def run() -> None:
    """Main entry point for the CLI."""
    parser = build_parser()
    args = parser.parse_args()

    # Case 1: Read from file
    if args.file:
        lines = args.file.readlines()
        args.file.close()
        process_batch(lines, use_json=args.json_output, split_mode=args.split)
        return

    # Case 2: Hash provided on command line
    if args.hash:
        process_single(args.hash, use_json=args.json_output, split_mode=args.split)
        return

    # Case 3: Reading from stdin (piped input)
    if not sys.stdin.isatty():
        lines = sys.stdin.readlines()
        process_batch(lines, use_json=args.json_output, split_mode=args.split)
        return

    # Case 4: Interactive mode (no arguments, terminal attached)
    interactive_mode(use_json=args.json_output, split_mode=args.split)
