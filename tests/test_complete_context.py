"""Complete small-source views must be literal and bounded, or explicitly refused."""
import unittest

from harness import engine as e,workspace as w

class CompleteContext(unittest.TestCase):
    def view(self,source):
        tree=w.Snapshot({"m.py":w.FileEntry(source,0o644)},frozenset({"m.py"}))
        spans=e._spans(tree,tree.editable,0,"m.py")
        return tree,spans
    def test_source_complete_across_five_spans_and_utf8(self):
        code=b"".join(("# row "+str(i)+" "+"한글"*4+"\r\n").encode() for i in range(220))
        tree,spans=self.view(code);shown=e.shown_spans(tree,spans,[],all_spans=True)
        self.assertGreater(len(shown),3)
        self.assertEqual(b"".join(s.old for k,s in spans.items() if k in shown),code)
        self.assertEqual(len(e.shown_spans(tree,spans,[])),1)
        with self.assertRaises(ValueError):e.shown_spans(tree,spans,['v0:s2'],all_spans=True)
    def test_gap_or_size_refused_not_clipped(self):
        for code in (b'short\n'+b'x'*5000+b'\nlast\n',b'x\n'*8300):
            tree,spans=self.view(code)
            with self.assertRaises(ValueError):e.shown_spans(tree,spans,[],all_spans=True)
