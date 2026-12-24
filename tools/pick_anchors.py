#!/usr/bin/env python3
"""pick_anchors.py - find long-lived anchor flags from several FFlags.json dumps.

Workflow
  1. For each Roblox version, run:   RobloxFFlagDumper --values --out dumps\\<version>
  2. Collect 3+ dumps (the more versions, the better), then run:
         python pick_anchors.py dumps/*/FFlags.json
     (wildcards work on Windows too - the script expands them itself; dumps are ordered by the
     GeneratedAt time stored in each file, oldest first)
  3. Paste the suggested  --anchor Name=Value  arguments into the dumper.

What makes a good anchor
  * present in every dump and with the SAME value in all of them (long-lived);
  * an uncommon value (not 0, 1, -1): the offset probe matches by value, so a value that
    many other fields share causes false matches. Rarer inside the dump = better;
  * integer flag. Bool flags only occupy 1 byte, so their 4-byte read picks up neighbouring
    bytes - they rarely stay identical across versions and drop out on their own.
  * NOT text: string flags (FString) are read as int too, and when their default text never changes
    they look "stable" (e.g. 1635214706 is just the characters "rewa"). Values whose four bytes are
    all printable ASCII are therefore dropped (use --keep-text-like to see them).
  * the suggestion picks at most 4 flags (the dumper's limit) from different name families, so flags
    that belong to one feature - and tend to change together - are not all chosen.
"""
import argparse
import glob
import json
import re
import sys
from collections import Counter


def load(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    values = data.get("Values")
    if not isinstance(values, dict) or not values:
        sys.exit(f"{path}: no 'Values' block - run the dumper with --values")
    meta = data.get("Meta", {})
    return meta.get("RobloxVersion", path), values, meta.get("GeneratedAt", "")


def looks_like_text(value):
    """True if the 4 bytes of an int32 are all printable ASCII, i.e. a string flag read as an int."""
    return all(0x20 <= b <= 0x7E for b in (value & 0xFFFFFFFF).to_bytes(4, "little"))


def family(name):
    """First CamelCase word of a flag name ("AvatarChatSubsession..." -> "Avatar")."""
    match = re.match(r"[A-Z]+(?=[A-Z][a-z])|[A-Z][a-z0-9]*|[a-z0-9]+", name)
    return match.group(0) if match else name


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dumps", nargs="+", help="FFlags.json files, ideally oldest to newest")
    ap.add_argument("--min-versions", type=int, default=0,
                    help="minimum dumps a flag must be stable in (default: all of them)")
    ap.add_argument("--top", type=int, default=15, help="how many candidates to list (default 15)")
    ap.add_argument("--show", nargs="+", metavar="FLAG",
                    help="print the value of these flags in every dump (put it last on the command line), "
                         "to see which anchor changed and when")
    ap.add_argument("--keep-text-like", action="store_true",
                    help="do not drop values whose 4 bytes are printable ASCII (string flags read as int)")
    args = ap.parse_args()

    paths = []
    for pattern in args.dumps:
        matches = sorted(glob.glob(pattern))
        if not matches:
            sys.exit(f"No file matches: {pattern}")
        paths.extend(matches)

    loaded = [load(p) for p in dict.fromkeys(paths)]
    loaded.sort(key=lambda d: d[2])  # oldest first (GeneratedAt is "YYYY-MM-DD HH:MM:SS UTC")
    dumps = [(version, values) for version, values, _ in loaded]
    if len(dumps) < 2:
        sys.exit("Need at least 2 dumps from different Roblox versions to judge stability.")
    if args.show:
        labels = [version.replace("version-", "")[:10] for version, _ in dumps]
        print(f"{'flag':<50} " + " ".join(f"{label:>12}" for label in labels))
        for name in args.show:
            cells = [str(values[name]) if name in values else "-" for _, values in dumps]
            seen = {c for c in cells if c != "-"}
            note = "" if len(seen) <= 1 and "-" not in cells else "   <- changed or missing"
            print(f"{name:<50} " + " ".join(f"{c:>12}" for c in cells) + note)
        return

    need = args.min_versions or len(dumps)

    # How common is each value inside the newest dump? (rarer = safer anchor)
    newest_values = dumps[-1][1]
    value_freq = Counter(newest_values.values())

    names = set().union(*(set(v) for _, v in dumps))
    rows = []
    text_like = 0
    for name in names:
        seen = [v[name] for _, v in dumps if name in v]
        if len(seen) < need:
            continue
        value, count = Counter(seen).most_common(1)[0]
        if count < need or value in (0, 1, -1):
            continue
        if looks_like_text(value) and not args.keep_text_like:
            text_like += 1
            continue
        # sort key: most stable, rarest value, then prefer values that are not tiny (|v| < 100), then name
        rows.append((-count, value_freq.get(value, 0), abs(value) < 100, name, value, count))

    rows.sort()
    if not rows:
        sys.exit("No flag kept the same value in enough dumps. Try --min-versions with a smaller number.")

    print(f"{len(dumps)} dumps: " + ", ".join(version for version, _ in dumps))
    print(f"{'flag':<55} {'value':>12} {'stable in':>10} {'same value in dump':>19}")
    for _, freq, _, name, value, count in rows[: args.top]:
        print(f"{name:<55} {value:>12} {count:>5}/{len(dumps):<4} {freq:>19}")
    print(f"\n{len(rows)} candidates; {text_like} dropped as text-like (string flags read as int).")

    best, used = [], set()
    for row in rows:
        fam = family(row[3])
        if fam in used:
            continue
        used.add(fam)
        best.append(row)
        if len(best) == 4:
            break
    print("\nSuggested arguments (<= 4, different name families):")
    print("  " + " ".join(f"--anchor {name}={value}" for _, _, _, name, value, _ in best))


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:  # e.g. piped into `head` / `grep -q`: stop quietly
        import os
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
