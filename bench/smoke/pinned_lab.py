"""Run ONLY six exact pre-reviewed, self-authored benign CSV fixtures in QA.

Not a sandbox; not an importable project-execution adapter. There is no path,
source, model, or shell CLI. Control flow only executes the exact immutable
bytes pinned below, using isolated Python imports and fixed input examples.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from grader import Observation, _json_rows, cases, grade

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from harness import workspace

# Pin complete script *bytes* individually after human-readable source inspection.
PINS = {
    "noop": "2096ddba5ea82ec738691820413786f61c73f265a66220c4584831f1cdc21838",
    "reference": "847e4a521e75798cbf3d7637db4ccebcc13fd3d9e5e68ca848a7ce77444b0049",
    "wrong-key-order": "02f5563a2f524bb84d9a64b4fee2fcdbfd48f794202dfe4ab4dd6f2fe58bc217",
    "utf8-regression": "2c0058e9ba0ac8b6618df4bba8125c58e2eec477a6bcd53f42bc28992aec8e63",
    "broken-csv-quoting": "80156dc15304b7de8b09ae6c870572b6bb4411f70cade0caa1c7bb37026575d6",
    "overfit": "4b3394a56e1e198a566762b0929c84ba849ab2a47f09066d4d52852263e2e7f3",
}
PUBLIC = (
    ("columns", ("--columns","b,a"), b"a,b,c\n1,2,3\n", b'[{"b":"2","a":"1"}]'),
    ("plain", (), b"a,b,c\n1,2,3\n", b'[{"a": "1", "b": "2", "c": "3"}]\n'),
    ("quoted", (), b'item,qty\n"cup, blue",7\n', b'[{"item": "cup, blue", "qty": "7"}]\n'),
)


def matrix():
    source = ROOT/"examples"/"csvjson"/"project"
    base = workspace.capture(source, ["csvjson.py"], ["csvjson.py"])
    observations = {}
    bank = cases()
    with tempfile.TemporaryDirectory() as empty:
        for label, pin in PINS.items():
            diff = (Path(__file__).parent/"patches"/(label+".diff")).read_bytes().decode()
            snap = workspace.apply_patch(base,diff)
            blob = snap.files["csvjson.py"].data
            if hashlib.sha256(blob).hexdigest() != pin:
                raise ValueError("fixture no longer matches reviewed bytes; not executing")
            # Execute the checked bytes, never an updateable file path.
            def observe(id_, argv, stdin):
                if len(stdin)>4096 or len(argv) not in (0,2) or (argv and
                        (argv[0]!="--columns" or len(argv[1])>64)):
                    raise ValueError("QA fixtures only")
                cp = subprocess.run([sys.executable,"-I","-S","-B","-X","utf8","-c",blob.decode(),*argv],
                                    cwd=empty, env={"LC_ALL":"C.UTF-8"}, input=stdin,
                                    capture_output=True,timeout=3)
                return Observation(id_,cp.returncode,cp.stdout,cp.stderr)
            visible_failed = []
            for id_,argv,stdin,expected in PUBLIC:
                out = observe(id_,argv,stdin)
                equal = not out.stderr and out.exit_code == 0
                if equal:
                    equal = (_json_rows(out.stdout)==_json_rows(expected) if id_=="columns"
                             else out.stdout==expected)
                if not equal:
                    visible_failed.append(id_)
            h = grade(observe(c.id,c.argv,c.stdin) for c in bank)
            observations[label] = {"public_failed":visible_failed,"holdout_pass":h.passed,
                                   "holdout_failed":[r.split(":")[0] for r in h.reasons]}
    return observations


if __name__ == "__main__":
    print(json.dumps({"evidence":"six hand-authored QA fixture observations only",
                      "product_sandbox_qualified":False,"model_runs":0,
                      "matrix":matrix()},indent=2))
