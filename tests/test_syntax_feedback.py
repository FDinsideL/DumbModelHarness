"""First-party syntax diagnostics are not semantic receipts; never run the source."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from harness.contract import Case,Contract,Source,Permission
from harness.workspace import FileEntry, Snapshot
from harness.verify import RunUnavailable
from harness.syntax_feedback import inspect_candidate


def fixture(path="pkg/text.py",func=True):
    inv=("python",path,"trim") if func else ("python",path)
    args='{"args":["text"],"kwargs":{}}' if func else ""
    expected='{"return":"text"}\n' if func else "text\n"
    c=Contract("Trim text",Permission((path,),(path,)),(Source("o","owner","Trim text"),),(
        Case("change","change",inv,"o",stdin=args,stdout=expected,stderr="",exit_code=0),
        Case("preserve","preserve",inv,"o",stdin=args,stdout=expected,stderr="",exit_code=0)))
    def snap(src,mode=0o644):
        return Snapshot({path:FileEntry(src if isinstance(src,bytes) else src.encode(),mode)},frozenset({path}))
    return snap,c


class TestSyntaxFeedback(unittest.TestCase):
    def test_whole_span_new_syntax_rejected_with_exact_bounded_info(self):
        snap,c=fixture()
        old=snap("def trim(x):\n    return x.strip()\n")
        broken=snap("def trim(x)\n    return x.strip()\n")
        frozen=old.digest,broken.digest
        r=inspect_candidate(old,broken,c,functions=True)
        self.assertEqual((r.path,r.line,r.column,r.reason),("pkg/text.py",1,12,"SyntaxError: expected ':'"))
        self.assertRegex(r.parser,r"^CPython \d+\.\d+\.\d+ host compile \(no execution\)$")
        self.assertEqual(set(r.to_dict()),{"path","line","column","reason","parser"})
        self.assertEqual(frozen,(old.digest,broken.digest))
        fixed=snap("def trim(x):\n    return x\n")
        self.assertIsNone(inspect_candidate(old,fixed,c,functions=True))
    def test_indentation_and_safe_message_without_quoting_private_source(self):
        snap,c=fixture()
        old=snap("def trim(x):\n    return x\n")
        r=inspect_candidate(old,snap("def trim(x):\nSECRET_CONTENT_DO_NOT_DISCLOSE=1\n"),c,functions=True)
        self.assertEqual(r.line,2)
        self.assertEqual(r.reason,"IndentationError: expected an indented block")
        self.assertNotIn("SECRET",str(r))
    def test_unsafe_or_infrastructure_stays_unknown(self):
        snap,c=fixture()
        old=snap("def trim(x):\n    return x\n")
        for variant in ("import os\ndef trim(x): return x","from .other import x\ndef trim(s): return s",
                        "import os\ndef trim(x)\n return x","def removed(x)\n return x",
                        b"\x00",b"\xff","# coding: latin-1\ndef trim(x)\n return x"):
            with self.subTest(variant=variant),self.assertRaises(RunUnavailable):
                inspect_candidate(old,snap(variant),c,functions=True)
        with self.assertRaisesRegex(RunUnavailable,"previous candidate"):
            inspect_candidate(snap("import os\ndef trim(x): return x"),snap("def trim(x)\n return x"),c,functions=True)
        with self.assertRaises(RunUnavailable):
            inspect_candidate(snap("def broken(/"),old,c,functions=True)
        with self.assertRaises(RunUnavailable):
            inspect_candidate(old,snap("def trim(x)\n return x",mode=0o755),c,functions=True)
        with patch("harness.syntax_feedback.subprocess.run",side_effect=subprocess.TimeoutExpired(["python"],3)):
            with self.assertRaisesRegex(RunUnavailable,"wall-time"):
                inspect_candidate(old,old,c,functions=True)
    def test_parse_only_does_not_run_top_level_side_effects_or_import_subject(self):
        snap,c=fixture("prog.py",False)
        with tempfile.TemporaryDirectory() as d:
            marker=Path(d)/"marker"
            src=f"open({str(marker)!r},'w').write('never')\n"
            self.assertIsNone(inspect_candidate(snap(src),snap(src+"x=1\n"),c))
            self.assertFalse(marker.exists())
    def test_compiler_not_only_ast_and_resource_failures_not_syntax_repairs(self):
        snap,c=fixture("prog.py",False)
        old=snap("x=1\n")
        r=inspect_candidate(old,snap("return 3\n"),c)
        self.assertEqual((r.line,r.column,r.reason),(1,1,"SyntaxError: 'return' outside function"))
        with self.assertRaises(RunUnavailable):
            inspect_candidate(old,snap("x="+"("*900+"1"+")"*900),c)

if __name__=="__main__":unittest.main()
