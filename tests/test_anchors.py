"""Prospective, source-only fixtures; no upstream/model candidate is executed."""
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from harness import anchors as a, engine as e, workspace as w

ROOT = Path(__file__).resolve().parents[1]


def enc(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def edit(old, new, key="v0:s1"):
    return {"span": key, "old": old, "new": new}


def action(*edits):
    return enc({"action": "propose", "edits": list(edits)})


def fixture(raw, extra=None, writable=frozenset({"unit.py"})):
    files = {"unit.py": w.FileEntry(raw, 0o640), **(extra or {})}
    tree = w.Snapshot(files, writable)
    windows = e._spans(tree, writable, 0, "unit.py")
    return tree, windows


def split_source(eol):
    last = "rate = '눈'".encode() + eol
    # A real, unmodified chunk boundary immediately before the next function.
    return b"#" + b"." * (1599-len(last)-len(eol)) + eol + last + b"def following():" + eol + b"    return 1" + eol


class AnchorTests(unittest.TestCase):
    def test_real_chunk_boundary_and_replay(self):
        for eol in (b"\r\n", b"\n", b"\r"):
            with self.subTest(eol=eol):
                raw = split_source(eol)
                tree, windows = fixture(raw)
                self.assertEqual(windows["v0:s1"].stop, 1600)
                edits = a.parse_action(action(edit("'눈'", "'비'")))["edits"]
                later = a.apply(tree, windows, {"v0:s1"}, edits)
                self.assertEqual(later.files["unit.py"].data, raw.replace("'눈'".encode(), "'비'".encode()))
                self.assertEqual(later.files["unit.py"].mode, 0o640)
                self.assertEqual(tree.files["unit.py"].data, raw)
                self.assertEqual(w.apply_patch(tree, w.patch(tree, later)).digest, later.digest)
                with self.assertRaisesRegex(ValueError, "protected_line_ending"):
                    a.apply(tree, windows, set(windows), [edit("'눈'"+eol.decode(), "'비'")])

    def test_exact_mixed_endings_internal_joins_splits_and_eof(self):
        src = "é=1\r\n한국=2\np=3\r\nq=4".encode()
        tests = [("한국=2\np=3", "x=3", "é=1\r\nx=3\r\nq=4"),
                 ("q=4", "q=4\n", "é=1\r\n한국=2\np=3\r\nq=4\n"),
                 ("q=4", "q=4\r\ns=9", "é=1\r\n한국=2\np=3\r\nq=4\r\ns=9")]
        for old, new, expected in tests:
            tree, windows = fixture(src)
            result = a.apply(tree, windows, set(windows), [edit(old, new)])
            self.assertEqual(result.files["unit.py"].data, expected.encode())
            self.assertEqual(w.apply_patch(tree, w.patch(tree, result)).digest, result.digest)
        for final in (b"\n", b"\r\n"):
            tree, windows = fixture(b"q=4"+final)
            result = a.apply(tree, windows, set(windows), [edit(final.decode(), "")])
            self.assertEqual(result.files["unit.py"].data, b"q=4")
            self.assertEqual(w.apply_patch(tree, w.patch(tree, result)).digest, result.digest)
        tree, windows = fixture(src)
        with self.assertRaisesRegex(ValueError, "splits_crlf"):
            a.apply(tree, windows, set(windows), [edit("p=3\r", "z")])

    def test_scope_staleness_ambiguity_and_no_fuzzy(self):
        tree, windows = fixture(b"aaa\nfile-A\n", {"read.py": w.FileEntry(b"file-A", 0o644)})
        k1, k2 = windows
        # Global duplicate irrelevant: search one issued span, not the entire tree.
        cand = a.apply(tree, windows, {k1}, [edit("file-A", "file-B")])
        self.assertEqual(cand.files["read.py"], tree.files["read.py"])
        for old, key, shown, reason in (
            ("aa", k1, {k1}, "ambiguous"), ("AAA", k1, {k1}, "not_found"),
            ("file-A\r\n", k1, {k1}, "not_found"), ("file-A", k1, {k2}, "not_issued"),
            ("file-A", k2, {k2}, "not_editable"), ("old", "v7:s1", {k1}, "not_issued"),
        ):
            with self.subTest(old=old, key=key), self.assertRaisesRegex(ValueError, reason):
                a.apply(tree, windows, shown, [edit(old, "?", key)])
        # The error may identify only one already shown, live writable key.
        # Non-matching error reasons, stale, unseen and multiple grants give no hint.
        denial = {"reason":"span_not_issued_or_not_editable","applied":False,"edit":1}
        for current, spans, shown, badkey, expected in (
            (tree, windows, {k1}, "UNKNOWN_ID", k1),
            (tree, windows, {k1,k2}, k2, k1),
            (tree, windows, set(), "UNKNOWN_ID", None),
            (tree, windows, {k2}, k2, None),
            (cand, windows, {k1}, "UNKNOWN_ID", None),
            (w.Snapshot(tree.files,frozenset()), windows, {k1}, k1, None),
            (tree, {"CUSTOM_ID":windows[k1]}, {"CUSTOM_ID"}, "UNKNOWN_ID", None),
        ):
            with self.subTest(shown=shown, badkey=badkey, expected=expected):
                with self.assertRaises(a.AnchorError) as err:
                    a.apply(current,spans,shown,[edit("file-A","NEVER_ECHO_NEW",badkey)])
                detail = denial if expected is None else {**denial,"issued_writable_span":expected}
                self.assertEqual(err.exception.detail,detail)
                self.assertEqual(str(err.exception),"span_not_issued_or_not_editable; edit=1")
        # A wrong key provides no hint when its literal is not unique and
        # contained in that one displayed writable span.
        for old in ("ABSENT", "aa"):
            with self.assertRaises(a.AnchorError) as err:
                a.apply(tree,windows,{k1},[edit(old,"NEVER_ECHO_NEW","UNKNOWN_ID")])
            self.assertEqual(err.exception.detail,denial)
        with self.assertRaisesRegex(ValueError, "stale_span") as err:
            a.apply(cand, windows, {k1}, [edit("aaa", "bbb")])
        self.assertEqual(err.exception.detail,{"reason":"stale_span","applied":False,"edit":1})
        with self.assertRaises(a.AnchorError) as err:
            a.apply(tree,windows,{k1},[edit("ABSENT","NEVER_ECHO_NEW",k1)])
        self.assertEqual(err.exception.detail["reason"],"anchor_not_found")
        self.assertNotIn("issued_writable_span",err.exception.detail)
        self.assertNotIn("NEVER_ECHO_NEW",enc(err.exception.detail))
        self.assertEqual(tree.files["unit.py"].data,b"aaa\nfile-A\n")
        # Exact same text in a second span of the *same file* is not ambiguous.
        raw = split_source(b"\n") + b"rate = 'other'\n"
        duplicate_tree, windows = fixture(raw)
        with self.assertRaises(a.AnchorError) as err:
            a.apply(duplicate_tree,windows,set(windows),[edit("rate =","RAIN =","UNKNOWN_ID")])
        self.assertGreater(len(windows),1)
        self.assertEqual(err.exception.detail,denial)
        # A uniquely matching literal that crosses the protected span seam
        # or splits a CRLF is not a valid basis for this ID hint either.
        with self.assertRaises(a.AnchorError) as err:
            a.apply(duplicate_tree,windows,{next(iter(windows))},[edit("'눈'\n","RAIN","UNKNOWN_ID")])
        self.assertEqual(err.exception.detail,denial)
        crlf_tree,crlf_windows=fixture(b"first\r\nsecond")
        with self.assertRaises(a.AnchorError) as err:
            a.apply(crlf_tree,crlf_windows,set(crlf_windows),[edit("first\r","FIRST","UNKNOWN_ID")])
        self.assertEqual(err.exception.detail,denial)
        got = a.apply(duplicate_tree, windows, set(windows), [edit("rate =", "RAIN =")])
        self.assertEqual(got.files["unit.py"].data, raw.replace(b"rate =", b"RAIN =", 1))

        # Do not normalize canonically equivalent Unicode.
        unicode_tree, windows = fixture("café".encode())
        with self.assertRaisesRegex(ValueError, "not_found"):
            a.apply(unicode_tree, windows, set(windows), [edit("cafe\u0301", "bar")])

    def test_all_edits_same_revision_atomic_and_disjoint(self):
        tree, windows = fixture(b"first | second | third")
        edits = [edit("second", "TWO"), edit("first", "ONE")]
        cand = a.apply(tree, windows, set(windows), edits)
        self.assertEqual(cand.files["unit.py"].data, b"ONE | TWO | third")
        for batch, reason in [([edit("first", "f"), edit("fir", "ff")], "overlap"),
                              ([edit("first", "new"), edit("new", "post")], "not_found"),
                              ([edit("first", "f"), edit("first", "g")], "overlap"),
                              ([edit("first", "first")], "no_change")]:
            with self.subTest(batch=batch), self.assertRaisesRegex(ValueError, reason):
                a.apply(tree, windows, set(windows), batch)
        # Two real operations with zero combined net change.
        tree2, win2 = fixture(b"ab")
        with self.assertRaisesRegex(ValueError, "no_change"):
            a.apply(tree2, win2, set(win2), [edit("a", "ab"), edit("b", "")])
        self.assertEqual(tree.files["unit.py"].data, b"first | second | third")

    def test_wire_rejects_legacy_and_unbounded_invalid_inputs(self):
        self.assertEqual(a.parse_action('{"action":"read","span":"s"}')["span"], "s")
        self.assertEqual(a.parse_action('{"action":"decline","reason":"not enough data"}')["action"], "decline")
        legacy = '{"action":"propose","edits":[{"span":"v0:s1","replacement":"x"}]}'
        for bad in (legacy, action(edit("", "x")), action(edit("x", "\x00")), action(edit("a"*4001, "x")),
                    action(*[edit("x", "z")]*17), action(edit("x", "x")), action(edit("x", "y"*(1<<19))),
                    r'{"action":"propose","edits":[{"span":"s","old":"x","new":"\ud800"}]}',
                    '{"action":"read","span":"s","span":"s"}'):
            with self.assertRaises(ValueError):
                a.parse_action(bad)

    def test_deterministic_random_neighbours(self):
        rng = random.Random(3947)
        for i in range(60):
            left, right = (bytes(rng.choice(b"abc \r\n") for _ in range(rng.randrange(80))) for _ in range(2))
            tree, windows = fixture(left+b"[needle]"+right)
            new = str(i)+"호"
            later = a.apply(tree, windows, set(windows), [edit("[needle]", new)])
            self.assertEqual(later.files["unit.py"].data, left+new.encode()+right)
            self.assertEqual(w.apply_patch(tree, w.patch(tree,later)).digest, later.digest)

    def test_payload_overhead_concrete_not_token_or_model_claim(self):
        old, new = "key_69 = 69", "key_69 = 70"
        raw = "".join(f"key_{i:02} = {i}\n" for i in range(70))
        def legacy(text):
            return enc({"action":"propose","edits":[{"span":"v0:s1","replacement":text}]})
        def n(text):
            return len(text.encode("utf-8"))
        self.assertEqual((n(raw),n(legacy(raw.replace(old,new))),n(action(edit(old,new))),
                          n(enc({"edits":[{"old":old,"new":new}]})),n(legacy(new+"\n"))),
                         (830,964,87,53,77))

    @unittest.skipUnless(w.capture_capability().available, "requires an approved secure live capture backend")
    def test_live_v05_entrypoint_and_unrelated_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            repo = tmp/"project"
            repo.mkdir()
            path = repo/"csvjson.py"
            original = split_source(b"\r\n")
            path.write_bytes(original)
            def cli(cmd, *args):
                r = subprocess.run([sys.executable, "-B", "-m", "harness", cmd,
                    "--repo", str(repo), "--contract", str(ROOT/"examples/csvjson/contract.json"),
                    *map(str,args)], env={"PYTHONPATH": str(ROOT/"src"),"PATH":os.defpath},
                    cwd=tmp, capture_output=True, timeout=10)
                return r.returncode, json.loads(r.stdout)
            rc, f = cli("frame","--all")
            self.assertEqual(rc,0,f)
            self.assertIn('"old"',f["messages"][0]["content"])
            model_out = tmp/"action.json"
            model_out.write_text(action(edit("'눈'", "'비'", f["shown"][0])), encoding="utf-8")
            opts = ("--all","--action",model_out,"--base-digest",f["base"],"--contract-digest",f["contract"])
            rc,p = cli("propose",*opts)
            self.assertEqual(rc,0,p)
            tree = w.capture(repo,["csvjson.py"],["csvjson.py"])
            self.assertEqual(w.apply_patch(tree,p["diagnostic_patch"]).files["csvjson.py"].data,
                             original.replace("'눈'".encode(), "'비'".encode()))
            self.assertEqual(path.read_bytes(),original)
            self.assertEqual(p["observed_checks"],0)
            path.write_bytes(original+b"# independent user edit\r\n")
            rc,stale = cli("propose",*opts)
            self.assertNotEqual(rc,0)
            self.assertIn("stale",stale["reason"])
            self.assertNotIn("diagnostic_patch",stale)
            self.assertEqual(path.read_bytes(),original+b"# independent user edit\r\n")
