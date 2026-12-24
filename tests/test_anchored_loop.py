"""Deterministic state transitions; explicitly simulated behavior and model (not benchmark)."""
import json
import unittest

from harness import anchors, engine, model, syntax_feedback, workspace
import test_engine as fixtures
from test_engine import ROOT, Recorded


class Replies:
    def __init__(self, *edits):
        self.replies=iter(edits)
        self.frames=[]
    def count_input(self,frame,**kw): return 100  # simulation only
    def generate(self,frame,*args,**kw):
        self.frames.append(frame.messages())
        return model.Generation(anchors.parse_action(json.dumps(next(self.replies))),
                                model.Usage(source="synthetic"),"stop")


class AnchoredLoop(unittest.TestCase):
    setUp=fixtures.EngineTests.setUp
    def action(self,old,new):
        return {"action":"propose","edits":[{"span":"v0:s1","old":old,"new":new}]}
    def send(self,script):
        return engine.run(self.base,self.contract,"synthetic",self.runner,script,anchored=True,
                          syntax_inspector=syntax_feedback.inspect_candidate)
    def test_syntax_failed_candidate_not_used_or_measured_and_one_repair(self):
        first=self.action("parser.parse_args()","if True")
        good=json.loads((ROOT/"examples/csvjson/anchor-action.json").read_text())
        script=Replies(first,good)
        result=self.send(script)
        self.assertEqual((result["status"],result["calls"],result["patch"]),("observed_checks_passed",2,self.diff))
        bad=result["attempts"][0]
        self.assertEqual(bad["status"],"repairable_proposal")
        self.assertNotIn(bad["rejected_candidate"],{x for x,_ in self.runner.events})
        self.assertGreater(bad["syntax"]["line"],0)
        self.assertIn(self.base.digest,script.frames[1][1]["content"])
        self.assertIn('"v0:s1"',script.frames[1][1]["content"])
        self.assertNotIn('"v1:s1"',script.frames[1][1]["content"])
        self.assertEqual(workspace.drift(ROOT/"examples/csvjson/project",self.base),())
    def test_repeated_and_distinct_bad_candidate_stop_without_execution(self):
        a=self.action("parser.parse_args()","if True")
        b=self.action("parser.parse_args()","if False")
        for second,why in ((a,"repeated_candidate"),(b,"syntax_repair_budget")):
            with self.subTest(why=why):
                self.runner=Recorded(self.base.digest,self.good.digest)
                result=self.send(Replies(a,second))
                self.assertEqual((result["reason"],result["calls"]),(why,2))
                self.assertNotIn("patch",result)
                self.assertEqual({d for d,_ in self.runner.events},{self.base.digest})
    def test_unsupported_new_import_stops_before_behavior_not_syntax_retry(self):
        script=Replies(self.action("import argparse","import fcntl"))
        result=self.send(script)
        self.assertEqual((result["status"],result["reason"],result["calls"]),("unverified","syntax_inspection_unavailable",1))
        self.assertEqual({d for d,_ in self.runner.events},{self.base.digest})
