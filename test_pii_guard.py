"""
test_pii_guard.py — PIIGuard batch tester
Usage:
    python test_pii_guard.py <file_or_dir> [--sample N] [--diff] [--out <output_dir>]

Options:
    <file_or_dir>       Single .dbg file or a directory of .dbg files
    --sample N          Only test the first N lines of each file (default: all)
    --diff              Print side-by-side original vs redacted for changed lines
    --out <dir>         Save redacted files to this directory (optional)
"""

import argparse
import os
import sys
import time
from collections import Counter
from pathlib import Path

# ── Make sure pii_guard.py is importable ──────────────────────────────────────
sys.path.insert(0, str(Path(__file__).parent))
from pii_guard import PIIGuard

# ─────────────────────────────────────────────────────────────────────────────

def test_file(path: Path, guard: PIIGuard, sample: int | None, show_diff: bool, out_dir: Path | None):
    print(f"\n{'='*70}")
    print(f"FILE: {path.name}  ({path.stat().st_size / 1024:.1f} KB)")
    print(f"{'='*70}")

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if sample:
        lines = lines[:sample]
        print(f"  [sampling first {sample} lines]\n")

    total_lines     = len(lines)
    changed_lines   = 0
    entity_counter  = Counter()
    redacted_lines  = []
    t0 = time.perf_counter()

    for i, line in enumerate(lines, 1):
        redacted, entities = guard.redact(line)
        redacted_lines.append(redacted)
        entity_counter.update(entities)

        if redacted != line:
            changed_lines += 1
            if show_diff:
                print(f"  L{i:>5}  ORIG │ {line}")
                print(f"         REDC │ {redacted}")
                print()

    elapsed = time.perf_counter() - t0

    # ── Summary ──────────────────────────────────────────────────────────────
    print(f"  Lines processed : {total_lines:,}")
    print(f"  Lines redacted  : {changed_lines:,}  ({changed_lines/total_lines*100:.1f}%)")
    print(f"  Time            : {elapsed:.2f}s  ({total_lines/elapsed:,.0f} lines/sec)")
    print(f"\n  Entity hits:")
    if entity_counter:
        for entity, count in entity_counter.most_common():
            print(f"    {entity:<30} {count:>6}")
    else:
        print("    (none)")

    # ── Save redacted output ──────────────────────────────────────────────────
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / (path.stem + "_redacted" + path.suffix)
        out_path.write_text("\n".join(redacted_lines), encoding="utf-8")
        print(f"\n  Saved → {out_path}")

    return changed_lines, entity_counter


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target",               help="File or directory to test")
    parser.add_argument("--sample", type=int,   default=None, metavar="N",
                        help="Test only first N lines per file")
    parser.add_argument("--diff",   action="store_true",
                        help="Print original vs redacted for changed lines")
    parser.add_argument("--out",    default=None, metavar="DIR",
                        help="Directory to write redacted files")
    args = parser.parse_args()

    target = Path(args.target)
    files  = sorted(target.glob("*.dbg")) if target.is_dir() else [target]

    if not files:
        print(f"No .dbg files found at: {target}")
        sys.exit(1)

    print(f"Initializing PIIGuard (Presidio loads spaCy on first call)...")
    guard   = PIIGuard()
    out_dir = Path(args.out) if args.out else None

    total_changed = 0
    grand_counter = Counter()

    for f in files:
        changed, counter = test_file(f, guard, args.sample, args.diff, out_dir)
        total_changed += changed
        grand_counter.update(counter)

    if len(files) > 1:
        print(f"\n{'='*70}")
        print(f"GRAND TOTAL across {len(files)} files")
        print(f"  Total lines redacted : {total_changed:,}")
        print(f"  Entity breakdown:")
        for entity, count in grand_counter.most_common():
            print(f"    {entity:<30} {count:>6}")


if __name__ == "__main__":
    main()