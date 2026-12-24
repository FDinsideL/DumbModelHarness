"""Generic engine completion boundary; trusted in-memory observations only."""
from dataclasses import asdict
from types import SimpleNamespace
import unittest

from harness import engine as E, model as M, workspace as W, verify as V
from harness.contract import Contract

NAME='neutral.py'
BASE=W.Snapshot({NAME:W.FileEntry(b'print("old")\n',0o640)},frozenset({NAME}))
GOOD=W.Snapshot({NAME:W.FileEntry(b'print("new")\n',0o640)},BASE.editable)
INTENT='Change one indicated value, preserving the stable invocation.'
C=Contract.from_dict({'version':1,'intent':INTENT,
    'scope':{'read_paths':[NAME],'edit_paths':[NAME]},'sources':[{'id':'owner','origin':'owner','text':INTENT}],
    'cases':[{'id':'change','kind':'change','argv':['python',NAME,'changed'],'source_id':'owner','stdout':'new\n','stderr':'','exit_code':0},
             {'id':'keep','kind':'preserve','argv':['python',NAME],'source_id':'owner','stdout':'stable\n','stderr':'','exit_code':0}]})
RESPONSE={'action':'propose','edits':[{'span':'v0:s1','old':'old','new':'new'}]}
RAW_DIFF=W.patch(BASE,GOOD).encode()
USAGE=M.Usage(input_tokens=100,output_tokens=12,source='synthetic_boundary_test')
ABSENT=object()

class Recorded:
    def __init__(self):self.events=[]
    def run(self,s,q,env,*,fresh):
        assert env=='synthetic' and fresh is True
        self.events.append((s.digest,q.id))
        return V.Observation(0,b'stable\n' if q.id=='keep' else b'new\n' if s==GOOD else b'old\n',b'')

class ExplicitAdapter:
    def __init__(self,finish,action=RESPONSE):self.finish=finish;self.action=action;self.calls=0
    def count_input(self,frame,**kw):return 100
    def generate(self,frame,*args,**kw):
        self.calls+=1
        if self.finish is ABSENT:return SimpleNamespace(action=self.action,usage=USAGE)
        return M.Generation(self.action,USAGE,self.finish)

def drive(engine,finish,action=RESPONSE,*,unified=False):
    runner=Recorded();adapter=ExplicitAdapter(finish,action)
    report=engine.run(BASE,C,'synthetic',runner,adapter,
        limits=engine.Limits(calls=4,candidates=3,tokens=1000,output=50),anchored=True,unified_diffs=unified)
    return report,runner,adapter

class CompletionGuard(unittest.TestCase):
    def test_all_nonstop_or_unreported_completions_fail_before_proposal(self):
        for reason in ('length','content_filter','tool_calls','unknown','',None,17,True,ABSENT):
            with self.subTest(reason=repr(reason)):
                decision,runner,adapter=drive(E,reason)
                self.assertEqual((decision['status'],decision['reason'],decision['detail']),('unverified','model_response_unavailable','model did not finish normally'))
                self.assertEqual((decision['calls'],decision['reserved_tokens'],adapter.calls),(1,150,1))
                self.assertEqual(decision['attempts'][0]['usage'],asdict(USAGE))
                self.assertFalse(decision['attempts'][0]['applied'])
                self.assertEqual(decision['attempts'][0]['completion'],'not_normal_stop')
                self.assertNotIn('candidate',decision)
                self.assertNotIn('patch',decision)
                self.assertEqual(set(s for s,_ in runner.events),{BASE.digest})
                self.assertEqual(len(runner.events),4) # only required baseline pairs
    def test_nonstop_applies_to_every_action_kind(self):
        actions=[({'action':'read','span':'v0:s1'},False),
                 ({'action':'find','literal':'old'},False),
                 ({'action':'decline','reason':'stop'},False),
                 ({'action':'unified_diff','wire':RAW_DIFF},True)]
        for action,unified in actions:
            with self.subTest(action=action['action']):
                decision,runner,adapter=drive(E,'length',action,unified=unified)
                self.assertEqual((decision['status'],decision['reason'],adapter.calls),('unverified','model_response_unavailable',1))
                self.assertEqual(len(runner.events),4)
                self.assertNotIn('patch',decision)
    def test_normal_completed_anchor_and_diff_preserve_existing_route(self):
        for action,unified in ((RESPONSE,False),({'action':'unified_diff','wire':RAW_DIFF},True)):
            with self.subTest(unified=unified):
                decision,runner,adapter=drive(E,'stop',action,unified=unified)
                self.assertEqual((decision['status'],decision['reason'],adapter.calls),('observed_checks_passed','fresh_patch_replay',1))
                self.assertEqual(W.apply_patch(BASE,decision['patch']),GOOD)
                self.assertEqual(W.apply_patch(GOOD,W.patch(GOOD,BASE)),BASE)
                self.assertEqual(sum(s==GOOD.digest for s,_ in runner.events),8)
                self.assertEqual(decision['attempts'][0]['usage'],asdict(USAGE))
                self.assertEqual(BASE.files[NAME].data,b'print("old")\n')
    def test_model_reported_partial_action_does_not_read_action_property(self):
        class Bad:
            usage=USAGE
            finish_reason='length'
            @property
            def action(self):raise AssertionError('partial action should not be parsed/read')
        class Adapter(ExplicitAdapter):
            def generate(self,*a,**kw):return Bad()
        runner=Recorded()
        report=E.run(BASE,C,'synthetic',runner,Adapter('length'),anchored=True)
        self.assertEqual(report['detail'],'model did not finish normally')
        self.assertEqual(len(runner.events),4)
        self.assertNotIn('patch',report)

if __name__=='__main__':unittest.main()
