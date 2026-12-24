"""Contract construction and loading: no host execution of candidate code."""
from dataclasses import FrozenInstanceError, replace
import json
import os
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from harness.contract import (MAX_CONTRACT_BYTES, MAX_JSON_DEPTH, Case, Contract, ContractError, OpenItem, Permission,
                              Source, load_contract)


def new_request():
    return Contract.from_request("열 순서만 바꿔줘.  ", read_paths=["cli.py"], edit_paths=["cli.py"])


def change(source_id="request", **kwargs):
    fields = dict(id="columns", kind="change", argv=["python", "cli.py", "--cols", "b,a"],
                  source_id=source_id, stdout='{"b":2,"a":1}', compare="ordered_json")
    fields.update(kwargs)
    return Case(**fields)


class ContractTests(unittest.TestCase):
    def test_text_roundtrip_no_invented_requirements(self):
        contract = new_request()
        self.assertEqual(contract.intent, "열 순서만 바꿔줘.  ")
        self.assertEqual(contract.sources[0].text, contract.intent)
        self.assertEqual(contract.cases, ())
        self.assertIsNone(contract.next_question())

    def test_deterministic_normalized_hash_not_key_order_in_decl(self):
        c = new_request().revise(cases=[change()])
        data = json.loads(c.canonical_json())
        reordered = dict(reversed(list(data.items())))
        self.assertEqual(Contract.from_dict(reordered).digest, c.digest)
        self.assertEqual(len(c.digest), 64)

    def test_output_member_order_and_comparator_change_identity(self):
        c = new_request().revise(cases=[change()])
        changed = replace(c, cases=(change(stdout='{"a":1,"b":2}'),))
        self.assertNotEqual(changed.digest, c.digest)
        self.assertNotEqual(replace(c, cases=(change(compare="exact"),)).digest, c.digest)

    def test_freeze_inputs_and_revision_retains_parent(self):
        edit = ["cli.py"]
        args = ["python", "cli.py", "--flag"]
        p = Permission(edit, edit)
        case = change(argv=args)
        c = new_request().revise(cases=[case])
        before = c.digest
        args.append("injected")
        edit.clear()
        self.assertEqual(p.edit_paths, ("cli.py",))
        self.assertEqual(c.digest, before)
        with self.assertRaises(FrozenInstanceError):
            c.intent = "another"
        answer = Source("a", "owner", "missing -> error")
        newer = c.revise(sources=[answer], cases=[change(), change(id="missing", source_id="a",
                              stdout=None, compare="exact", exit_code=1)])
        self.assertEqual(newer.parent_digest, before)
        self.assertNotEqual(c.digest, newer.digest)
        self.assertNotIn(answer, c.sources)

    def test_generated_tests_are_only_advisory(self):
        c = new_request()
        draft = Source("m", "model", "guess")
        with self.assertRaises(ContractError):
            c.revise(sources=[draft], cases=[change("m")])
        advisory = c.revise(sources=[draft], cases=[change("m", required=False)])
        self.assertFalse(advisory.cases[0].required)
        with self.assertRaises(ContractError):
            Source("m", "model", "guess", approved_by="request")

    def test_current_behavior_never_authorizes_desired_change(self):
        c = new_request()
        seen = Source("run1", "run", "existing: option rejected", "baseline#1")
        with self.assertRaises(ContractError):
            c.revise(sources=[seen], cases=[change("run1")])
        keep = Case("plain", "preserve", ["python", "cli.py"], "run1")
        self.assertEqual(c.revise(sources=[seen], cases=[keep]).cases[0], keep)

    def test_repo_hard_oracle_needs_explicit_owner_approval(self):
        repo = Source("spec", "repo", "key order b then a", "example.md:4")
        with self.assertRaises(ContractError):
            new_request().revise(sources=[repo], cases=[change("spec")])
        yes = Source("yes", "owner", "Use example.md:4 as acceptance for this change.")
        approved = replace(repo, approved_by="yes")
        self.assertTrue(new_request().revise(sources=[yes, approved], cases=[change("spec")]).cases[0].required)
        with self.assertRaises(ContractError):
            new_request().revise(sources=[approved])

    def test_concrete_question_only_one_and_no_repeat_after_revision(self):
        c = new_request()
        later = OpenItem("defer", "Private helper name?", (), material=False)
        q = OpenItem("missing", "If column z is absent, what output?", ["request"],
                     ["error without output", "omit z", "set z to null"])
        q2 = OpenItem("another", "What is the maximum wait?", ["request"])
        c = c.revise(open_items=[later, q, q2])
        self.assertIn("omit z", c.next_question())
        self.assertNotIn("maximum", c.next_question())
        answer = Source("decision", "owner", "error without output")
        updated = c.revise(sources=[answer], open_items=[later, q2])
        self.assertEqual(updated.next_question(), q2.question)
        self.assertIsNone(updated.revise(open_items=[later]).next_question())

    def test_missing_or_invented_evidence_not_material(self):
        with self.assertRaises(ContractError):
            OpenItem("x", "Choose?", (), ["a", "b"])
        q = OpenItem("x", "Choose?", ["m"], ["a", "b"])
        with self.assertRaises(ContractError):
            new_request().revise(sources=[Source("m", "model", "guess")], open_items=[q])
        with self.assertRaises(ContractError):
            OpenItem("x", "Approve?", ["request"], ["approve"])

    def test_reject_scope_and_unbound_argv(self):
        for path in ("../cli.py", "/cli.py", ".git/config", "foo//bar", "./x",
                     "code/*.py", "windows\\thing.py", "C:/x.py", ""):
            with self.subTest(path=path), self.assertRaises(ContractError):
                Permission((path,), ())
        with self.assertRaises(ContractError):
            Permission(("cli.py",), ("other.py",))
        with self.assertRaises(ContractError):
            new_request().revise(cases=[change(argv=["python", "other.py"])])
        for cmd in (["sh", "cli.py"], ["python", "-c", "pass"], ["python", "-m", "test"], ["python"]):
            with self.subTest(cmd=cmd), self.assertRaises(ContractError):
                change(argv=cmd)

    def test_reject_ambiguous_or_malformed_input(self):
        for raw in ('{"version":1,"version":2}', '{"version":NaN}'):
            with patch("harness.contract._contract_bytes", return_value=raw.encode()), self.assertRaises(ContractError):
                load_contract("fake")
        c = new_request()
        for invalid in (
            {"version": True}, {"extra": "ignored?"}, {"parent_digest": "no"},
            {"scope": {"read_paths": "cli.py", "edit_paths": []}}, {"intent": "rewritten"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ContractError):
                Contract.from_dict(dict(json.loads(c.canonical_json()), **invalid))
        for kw in ({"required": 1}, {"compare": "whatever"}, {"exit_code": True},
                   {"stdout": None}, {"stdout": '{"a":1,"a":2}'}, {"stdout": 'NaN'}):
            with self.subTest(kw=kw), self.assertRaises(ContractError):
                change(**kw)

    @unittest.skipUnless(hasattr(os, "O_PATH") and Path("/proc/self/fd").is_dir(), "Linux descriptor loader")
    def test_contract_file_size_utf8_and_depth(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "manifest.json")
            for data, reason in (
                (b" " * (MAX_CONTRACT_BYTES + 1), "bytes"),
                (b"", "bytes"), (bytes([255]), "UTF-8"),
                (b"{}]", "closing delimiter"),
                (b"[" * (MAX_JSON_DEPTH + 1) + b"]" * (MAX_JSON_DEPTH + 1), "nesting"),
                (b'{"intent": ', "invalid JSON"),
            ):
                with self.subTest(reason=reason):
                    p.write_bytes(data)
                    with self.assertRaisesRegex(ContractError, reason):
                        load_contract(p)
            c = Contract.from_request('a' + ('[{}]' * MAX_JSON_DEPTH) + '"',
                                      read_paths=["cli.py"], edit_paths=["cli.py"])
            # Braces inside quotes (including an escaped quote) do not count.
            p.write_text(c.canonical_json(), encoding="utf-8")
            self.assertEqual(c, load_contract(p))

    @unittest.skipUnless(hasattr(os, "O_PATH") and Path("/proc/self/fd").is_dir(), "Linux descriptor loader")
    def test_contract_requires_single_link_regular_inode_for_io(self):
        with tempfile.TemporaryDirectory() as tmp:
            top = Path(tmp)
            sub = top / "sub"
            sub.mkdir()
            regular = sub / "manifest.json"
            c = new_request()
            regular.write_text(c.canonical_json(), encoding="utf-8")
            self.assertEqual(load_contract(regular), c)
            link = sub / "alias.json"
            link.symlink_to(regular)
            through = top / "dir-link"
            through.symlink_to(sub, target_is_directory=True)
            fifo = sub / "input-fifo"
            os.mkfifo(fifo)
            for unsupported in (sub, fifo, link, through / regular.name):
                with self.subTest(unsupported=unsupported.name):
                    with self.assertRaises(ContractError):
                        load_contract(unsupported)

    def test_platform_without_descriptor_keeps_in_memory_api(self):
        # No fallback that reads a weaker pathname; in-memory APIs still work.
        with patch("harness.contract.hasattr", create=True, return_value=False):
            with self.assertRaisesRegex(ContractError, "descriptor support"):
                load_contract("unused.json")
            self.assertEqual(Contract.from_dict(json.loads(new_request().canonical_json())), new_request())

    @unittest.skipUnless(hasattr(os, "O_PATH") and Path("/proc/self/fd").is_dir(), "Linux descriptor loader")
    def test_fixture_uses_external_order_sensitive_expectation(self):
        root = Path(__file__).resolve().parents[1]
        manifest = root / "examples/csvjson/contract.json"
        c = load_contract(manifest)
        self.assertEqual(c.cases[0].compare, "ordered_json")
        self.assertEqual(c.cases[0].stdout, '[{"b":"2","a":"1"}]')
        self.assertIsNone(c.next_question())
        self.assertEqual([x.kind for x in c.cases], ["change", "preserve", "preserve"])


if __name__ == "__main__":
    unittest.main()
