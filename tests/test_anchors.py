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
        with self.assertRaisesRegex(ValueError, "stale_span"):
            a.apply(cand, windows, {k1}, [edit("aaa", "bbb")])
        # Exact same text in a second span of the *same file* is not ambiguous.
        raw = split_source(b"\n") + b"rate = 'other'\n"
        duplicate_tree, windows = fixture(raw)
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

        # Single-separator seams: both a literal replacement and two disjoint
        # deletions can fuse CR/LF. A complete alias must not widen a local edit.
        for sep in (b"\n", b"\r"):
            tail = b"\rxy" + sep
            raw = b"A" * (1600-len(tail)) + tail + b"zw\nuntouched\n"
            tree, windows = fixture(raw)
            left, right = windows
            self.assertEqual(windows[left].stop, 1600)
            whole, _ = e.regions.coalesce(windows, set(windows), 0, full_visibility=True)
            spans = {**windows, **whole}
            alias, = whole
            if sep == b"\n":
                key, old, new, pair = left, "y", "\r", ("x", "y")
            else:
                key, old, new, pair = right, "z", "\n", ("z", "w")
            direct = edit(old, new, key)
            drops = [edit(s, "", key) for s in pair]
            for batch in ([direct], drops, drops[::-1], [edit("untouched", "ok", alias), direct]):
                with self.subTest(sep=sep, batch=batch):
                    with self.assertRaises(a.AnchorError) as err:
                        a.apply(tree, spans, set(spans), batch)
                    self.assertEqual(err.exception.code, "anchor_spans_protected_line_ending")
                    self.assertFalse(err.exception.detail["applied"])
                    self.assertEqual(tree.files["unit.py"].data, raw)
            # Each deletion is fine alone. The same seam edit is legal via
            # the complete grant, even alongside an unrelated local edit.
            for drop in drops:
                result = a.apply(tree, spans, {key}, [drop])
                self.assertEqual(result.files["unit.py"].data, raw.replace(drop["old"].encode(), b""))
            result = a.apply(tree, spans, set(spans), [edit(old, new, alias), edit("untouched", "ok", right)])
            self.assertEqual(result.files["unit.py"].data, raw.replace(old.encode(), new.encode()).replace(b"untouched", b"ok"))

        # An alias may intentionally remove the exact protected separator.
        # Do not confuse a different LF/CR revealed by disjoint cuts with it.
        # Conversely an alias that retains the boundary-facing separator must
        # not launder a partial edit combining it into CRLF.
        for raw, local_side, local_old, global_old, across, kept in (
            (b"A"*1596 + b"\rPQ\nY\nZ\n", 0, "Q", "P", "\nY", "\nX"),
            (b"A"*1596 + b"W\rV\rPQ\nZ\n", 1, "P", "Q", "V\r", "X\r"),
        ):
            tree, windows = fixture(raw)
            left, right = windows
            self.assertEqual(windows[left].stop, 1600)
            whole, _ = e.regions.coalesce(windows, set(windows), 0, full_visibility=True)
            spans = {**windows, **whole}
            alias, = whole
            local = edit(local_old, "", (left, right)[local_side])
            global_drop = edit(global_old, "", alias)
            for replacement in ("", kept):
                crossing = edit(across, replacement, alias)
                global_edits = [global_drop, crossing]
                # Both arms are independently legal.
                self.assertEqual(a.apply(tree, spans, set(spans), [local]).files["unit.py"].data,
                                 raw.replace(local_old.encode(), b""))
                self.assertEqual(a.apply(tree, spans, set(spans), global_edits).files["unit.py"].data,
                                 raw.replace(global_old.encode(), b"").replace(across.encode(), replacement.encode()))
                batch = [local, *global_edits]
                for ordered in (batch, batch[::-1]):
                    with self.subTest(raw_tail=raw[1596:], replacement=replacement, batch=ordered):
                        if replacement:
                            with self.assertRaisesRegex(a.AnchorError, "protected_line_ending"):
                                a.apply(tree, spans, set(spans), ordered)
                        else:
                            result = a.apply(tree, spans, set(spans), ordered)
                            expected = raw.replace(local_old.encode(), b"").replace(global_old.encode(), b"").replace(across.encode(), b"")
                            self.assertIn(b"\r\n", expected)
                            self.assertEqual(result.files["unit.py"].data, expected)
                            self.assertEqual(w.apply_patch(tree, w.patch(tree, result)).digest, result.digest)
                        self.assertEqual(tree.files["unit.py"].data, raw)

            # Swap the grants: a complete-file cut now touches the separator
            # itself, while the partial cut is not adjacent. The complete
            # grant is relevant to the join, not an unrelated alias.
            local = edit(global_old, "", (left, right)[local_side])
            adjacent = edit(local_old, "", alias)
            for single in (local, adjacent):
                result = a.apply(tree, spans, set(spans), [single])
                self.assertEqual(result.files["unit.py"].data,
                                 raw.replace(single["old"].encode(), b""))
            expected = raw.replace(global_old.encode(), b"").replace(local_old.encode(), b"")
            self.assertIn(b"\r\n", expected)
            for ordered in ([local, adjacent], [adjacent, local]):
                with self.subTest(raw_tail=raw[1596:], adjacent_alias=ordered):
                    result = a.apply(tree, spans, set(spans), ordered)
                    self.assertEqual(result.files["unit.py"].data, expected)
                    self.assertEqual(w.apply_patch(tree, w.patch(tree, result)).digest, result.digest)
                    self.assertEqual(tree.files["unit.py"].data, raw)

        # Extra CR/LF on either side of an intact protected CRLF do not fuse
        # with that separator. A final LF at file EOF is not protected either.
        raw = split_source(b"\r\n")
        tree, spans = fixture(raw)
        left, right = spans
        edits = [edit("'눈'", "'눈'\r", left), edit("def", "\ndef", right)]
        got = a.apply(tree, spans, set(spans), edits)
        self.assertEqual(got.files["unit.py"].data, raw.replace(b"\r\ndef", b"\r\r\n\ndef"))
        tree, spans = fixture(b"end\n")
        got = a.apply(tree, spans, set(spans), [edit("end", "end\r")])
        self.assertEqual(got.files["unit.py"].data, b"end\r\n")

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
