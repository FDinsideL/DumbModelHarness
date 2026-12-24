"""Regenerate authored, non-executed patch fixtures from our exact synthetic base."""
from __future__ import annotations

import difflib
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = ROOT / "examples" / "csvjson" / "project" / "csvjson.py"
old = """    parser.parse_args()
    rows = list(csv.DictReader(sys.stdin))
    print(json.dumps(rows, ensure_ascii=False))"""
good = """    parser.add_argument("--columns")
    args = parser.parse_args()
    rows = list(csv.DictReader(sys.stdin))
    if args.columns is not None:
        keys = args.columns.split(",")
        rows = [{key: row[key] for key in keys} for row in rows]
    print(json.dumps(rows, ensure_ascii=False))"""


def make():
    base = BASE.read_text(encoding="utf-8")
    if base.count(old) != 1:
        raise ValueError("re-review smoke fixtures, example source drifted")
    versions = {
        "reference": good,
        "noop": old,
        "wrong-key-order": good.replace("keys = args.columns.split(\",\")",
                                        "keys = sorted(args.columns.split(\",\"))"),
        "utf8-regression": good.replace("ensure_ascii=False", "ensure_ascii=True"),
        "broken-csv-quoting": good.replace("csv.DictReader(sys.stdin)",
                                           "csv.DictReader(sys.stdin, quoting=csv.QUOTE_NONE)"),
        "overfit": good.replace("keys = args.columns.split(\",\")",
                                'keys = ["b", "a"]'),
    }
    def diff(name, before, after):
        return "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                           "a/" + name, "b/" + name, n=3))
    artifacts = {}
    for label, replacement in versions.items():
        text = base.replace(old, replacement)
        patch = diff("csvjson.py", base, text)
        artifacts[label] = patch
    artifacts["out-of-scope"] = artifacts["reference"] + diff("NOTES.txt", "old\n", "new\n")
    return artifacts


if __name__ == "__main__":
    artifacts = make()
    for label, patch in artifacts.items():
        (HERE / "patches" / (label + ".diff")).write_bytes(patch.encode())
    print(f"generated {len(artifacts)} authored diffs; no project executed")
