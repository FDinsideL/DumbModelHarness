"""Explicit coverage in a real model-facing frame, no subject code or inference."""
from pathlib import Path
import json
import unittest
from harness import engine, repair, workspace as w
from harness.contract import Contract,Source,Case
from harness.verify import Observation

def case(i,src,want,kind='change'):
    return Case(i,kind,('python','cli.py','entry'),src,stdin=i,stdout=want,exit_code=0)
def setup():
    c=Contract.from_request('Translate west and east.',read_paths=['cli.py'],edit_paths=['cli.py'])
    c=c.revise(sources=[Source('west','owner','Handle west.'),Source('east','repo','Handle east.',locator='external:1',approved_by='request')],change_obligations=['west','east'],
               cases=[case('w','west','W'),case('e','east','E'),case('p','request','P','preserve')])
    b=w.Snapshot({'cli.py':w.FileEntry(b'v=0\n',0o640)},frozenset({'cli.py'}))
    return c,b
class Samples:
    def __init__(self,base,old_green=False):self.base=base;self.count=0;self.old_green=old_green
    def run(self,t,c,e,*,fresh):
        assert fresh;self.count+=1
        p=c.id=='p' or (c.id=='w' and t.digest!=self.base) or (self.old_green and c.id=='e')
        return Observation(0,c.stdout.encode() if p else b'?',b'')
class Feedback(unittest.TestCase):
    def test_measured_two_dimension_original_and_repair(self):
        c,b=setup();r=Samples(b.digest)
        f=engine.observe_frame(b,c,'test',r,all_spans=True,anchored=True)
        self.assertEqual([i['first_failed_case'] for i in f['witness']['confirmed_change_evidence']],['w','e'])
        self.assertIn('Handle east.',f['messages'][1]['content'])
        draft=w.edit_exact(b,'cli.py',b.files['cli.py'].digest,b'v=0',b'v=1');patch=w.patch(b,draft)
        q=engine.check(b,patch,c,'test',r);self.assertEqual(q['status'],'no_verified_patch');rf=repair.frame_after_failure(b,c,patch,q,all_spans=True,anchored=True)
        self.assertEqual(rf['witness']['id'],'e');self.assertEqual([i['first_failed_case'] for i in rf['witness']['confirmed_change_evidence']],[None,'e'])
    def test_static_is_not_coverage_or_runtime(self):
        c,b=setup();f=engine.diagnostic(b,c,(),all_spans=True)
        self.assertEqual(f['reason'],'material_changes_need_a_measured_frame');self.assertNotIn('messages',f)
        g=engine.observe_frame(b,c,'test',Samples(b.digest,True));self.assertIn('east',g['question']);self.assertNotIn('messages',g)


class StallSamples:
    """Recorded observations of inert source states, never run the source."""
    def __init__(self, dimension):
        self.dimension = dimension

    def run(self, snap, case, env, *, fresh):
        assert fresh and env == "test"
        stage = int(snap.files["cli.py"].data.decode().split("=")[1])
        value = case.stdout
        if stage == 0 and case.kind == "change":
            value = "missing"
        elif stage and (stage != 4 or self.dimension == "plateaus"):
            if case.id == "p":
                value = "primary regression"
            elif case.id == "e" and self.dimension in ("change", "static", "plateaus"):
                value = (f"unexpected {stage}" if self.dimension == "change" else
                         "later error" if self.dimension == "plateaus" and stage >= 3 else "early error")
            elif case.id == "q" and self.dimension == "preserve":
                value = f"other regression {stage}"
            elif case.id == "q" and self.dimension == "new_pass" and stage == 1:
                value = "temporarily broken"
        return Observation(0, value.encode(), b"")


class StallReplies:
    """Explicit host-only action sequence; record actual issued source and witnesses."""
    def __init__(self, pre_read):
        self.pre_read = pre_read
        self.frames = []
        self.proposal_frames = []

    def count_input(self, frame, **kw):
        return 100

    def generate(self, frame, *args, **kw):
        from harness import model
        obj = json.loads(frame.messages()[1]["content"].split("\n", 1)[1])
        entry = obj, frame.allow_find
        self.frames.append(entry)
        if self.pre_read and len(self.frames) == 1:
            key = next(k for k, v in obj["spans"].items() if v.startswith("notes.txt bytes "))
            action = {"action": "read", "span": key}
        else:
            self.proposal_frames.append(entry)
            stage = len(self.proposal_frames)
            key = next(k for k, v in obj["spans"].items() if v.startswith("cli.py bytes "))
            action = {"action": "propose", "edits": [{"span": key, "replacement": f"v={stage}\n"}]}
        return model.Generation(model.parse_action(json.dumps(action)), model.Usage(source="synthetic"), "stop")


class Stagnation(unittest.TestCase):
    def exercise(self, dimension, *, reads=0, extra=True, pre_read=False):
        from harness.contract import Permission
        c, b = setup()
        files = dict(b.files)
        if extra:
            files["notes.txt"] = w.FileEntry(b"read-only note\n", 0o644)
        b = w.Snapshot(files, b.editable)
        c = c.revise(scope=Permission(tuple(files), ("cli.py",)),
                     cases=(*c.cases, case("q", "request", "Q", "preserve")),
                     **({"change_obligations": ()} if dimension == "new_pass" else {}))
        adapter = StallReplies(pre_read)
        result = engine.run(b, c, "test", StallSamples(dimension), adapter,
                            engine.Limits(candidates=5, reads=reads))
        self.assertEqual(b.files, files)
        self.assertFalse(result["original_written"])
        return result, adapter, b

    def disclosed(self, entry):
        obj, allow_find = entry
        note = any("read-only note\n" in v for v in obj["spans"].values())
        return note, allow_find

    def test_distinct_secondary_evidence_is_progress(self):
        for dimension, field in (("change", "confirmed_change_evidence"),
                                 ("preserve", "additional_preservation_failures")):
            with self.subTest(dimension=dimension):
                result, adapter, original = self.exercise(dimension)
                first, second = (item[0]["witness"] for item in adapter.proposal_frames[1:3])
                self.assertEqual(tuple(first[k] for k in ("id", "reason", "expected", "actual")),
                                 tuple(second[k] for k in ("id", "reason", "expected", "actual")))
                self.assertNotEqual(first[field], second[field])
                self.assertEqual((result["reason"], result["calls"]), ("fresh_patch_replay", 4))
                draft = w.apply_patch(original, result["patch"])
                self.assertEqual(draft.files["cli.py"], w.FileEntry(b"v=4\n", 0o640))
                self.assertEqual(draft.files["notes.txt"], original.files["notes.txt"])

    def test_equal_evidence_widens_only_with_one_available_read(self):
        for reads, extra, pre_read, visible, find in ((0, True, False, False, False),
                  (1, True, False, True, False), (2, True, False, True, True),
                  (1, True, True, False, False), (1, False, False, False, True)):
            with self.subTest(reads=reads, extra=extra, pre_read=pre_read):
                result, adapter, _ = self.exercise("static", reads=reads, extra=extra, pre_read=pre_read)
                second, third = adapter.proposal_frames[1:3]
                self.assertEqual(second[0]["witness"], third[0]["witness"])
                self.assertEqual((result["reason"], result["calls"]), ("stalled_same_witness", 3+pre_read))
                self.assertNotIn("patch", result)
                if pre_read:
                    self.assertEqual(self.disclosed(adapter.proposal_frames[0]), (True, False))
                self.assertEqual(self.disclosed(third), (visible, find))

    def test_only_one_widen_across_distinct_evidence(self):
        result, adapter, _ = self.exercise("plateaus", reads=2)
        self.assertEqual((result["reason"], result["calls"]), ("stalled_same_witness", 4))
        self.assertNotIn("patch", result)
        self.assertEqual(self.disclosed(adapter.proposal_frames[2]), (True, True))
        self.assertEqual(self.disclosed(adapter.proposal_frames[3]), (False, True))

    def test_new_required_pass_resets_equal_visible_witness(self):
        result, adapter, _ = self.exercise("new_pass", reads=1)
        self.assertEqual((result["reason"], result["calls"]), ("fresh_patch_replay", 4))
        second, third = adapter.proposal_frames[1:3]
        self.assertEqual(second[0]["witness"], third[0]["witness"])
        self.assertEqual(self.disclosed(third), (False, True))


if __name__=='__main__':unittest.main()
