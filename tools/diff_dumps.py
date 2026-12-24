#!/usr/bin/env python3
"""diff_dumps.py - what changed between two FFlags.json dumps.

    python tools/diff_dumps.py old/FFlags.json new/FFlags.json [--limit 40]

Shows changed structure offsets, added / removed flags and, when both dumps were made with --values,
flags whose value changed. RVAs move with every build, so moved flags are only counted.
"""
import argparse
import json
import sys


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        data["FFlags"], data["FFlagOffsets"]
        return data
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"{path}: not an FFlags.json dump ({error})")


def diff(old, new):
    """Returns the differences between two loaded dumps as plain data."""
    old_flags, new_flags = old["FFlags"], new["FFlags"]
    common = old_flags.keys() & new_flags.keys()
    old_values, new_values = old.get("Values") or {}, new.get("Values") or {}
    keys = old["FFlagOffsets"].keys() | new["FFlagOffsets"].keys()
    return {
        # FFlagList is an address, it moves with every build; the other offsets are structure layout.
        "offsets": {k: (old["FFlagOffsets"].get(k), new["FFlagOffsets"].get(k))
                    for k in sorted(keys) if old["FFlagOffsets"].get(k) != new["FFlagOffsets"].get(k)},
        "added": sorted(new_flags.keys() - old_flags.keys()),
        "removed": sorted(old_flags.keys() - new_flags.keys()),
        "moved": sum(old_flags[n] != new_flags[n] for n in common),
        "values": [(n, old_values[n], new_values[n])
                   for n in sorted(old_values.keys() & new_values.keys()) if old_values[n] != new_values[n]],
        "has_values": bool(old_values and new_values),
    }


def section(title, lines, limit):
    print(f"\n{title}: {len(lines)}")
    for line in lines[:limit]:
        print(f"  {line}")
    if len(lines) > limit:
        print(f"  ... {len(lines) - limit} more (raise --limit)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--limit", type=int, default=30, help="lines per section (default 30)")
    args = ap.parse_args()

    old, new = load(args.old), load(args.new)
    result = diff(old, new)
    print(f"{old.get('Meta', {}).get('RobloxVersion', args.old)} -> "
          f"{new.get('Meta', {}).get('RobloxVersion', args.new)}")
    section("Changed offsets", [f"{k}: {a} -> {b}" for k, (a, b) in result["offsets"].items()], args.limit)
    section("Added flags", result["added"], args.limit)
    section("Removed flags", result["removed"], args.limit)
    print(f"\nFlags whose RVA moved: {result['moved']}")
    if result["has_values"]:
        section("Changed values", [f"{n}: {a} -> {b}" for n, a, b in result["values"]], args.limit)
    else:
        print("Values not compared (both dumps need --values).")


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        import os
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
