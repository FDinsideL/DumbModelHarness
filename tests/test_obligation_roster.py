"""Neutral owner-confirmed coverage with 4..7 linked changes; no subject/model execution."""
import json
import unittest
from dataclasses import replace
from harness import engine,workspace as w,verify,execution,delivery
from harness.contract import Contract,ContractError,Source,OpenItem,Case

PATH='labels.py'
INTENT='Change north, south, east, west, upper and lower labels. Preserve normal and literal labels.'
IDS=('north','south','east','west','upper','lower','seventh','eighth')
BASE=Contract.from_request(INTENT,read_paths=[PATH],edit_paths=[PATH])
SOURCES=tuple(Source(i,'owner','Change the '+i+' label only on its own input.') for i in IDS)
CHANGES=tuple(Case('case-'+i,'change',('python',PATH),i,stdin=i,stdout='new-'+i+'\n',stderr='',exit_code=0) for i in IDS)
KEEPS=tuple(Case('keep-'+i,'preserve',('python',PATH),'request',stdin=i,stdout=i+'\n',stderr='',exit_code=0) for i in ('normal','literal'))
def contract(n=6,**kw):
    d=dict(sources=SOURCES,change_obligations=IDS[:n],cases=(*CHANGES[:n],*KEEPS[:min(2,8-n)]))
    d.update(kw);return BASE.revise(**d)
base=w.Snapshot({PATH:w.FileEntry(b'# inert original\n',420)},frozenset([PATH]))
def candidate(text):
    return w.edit_exact(base,PATH,base.files[PATH].digest,base.files[PATH].data,text)
good=candidate(b'# inert complete candidate\n')
partial=candidate(b'# inert partial candidate\n')
class NoCalls:
    def __init__(self):self.count=0
    def run(self,*a,**k):self.count+=1;raise AssertionError('no observation allowed')
    def __getattr__(self,name):raise AssertionError('no adapter or runner API allowed: '+name)
class Recorded:
    """Scripted observations only, never invokes either source snapshot."""
    def __init__(self,green=None):self.green=green;self.calls=0
    def run(self,snap,c,env,*,fresh):
        assert fresh;self.calls+=1
        passes=c.kind=='preserve' or snap==good or (snap==partial and c.source_id!='lower') or (snap==base and c.source_id==self.green)
        return verify.Observation(0,c.stdout.encode() if passes else b'old\n',b'')
class Roster(unittest.TestCase):
    def test_4_to_7_within_existing_eight_case_limit(self):
        for n in (4,5,6,7):
            with self.subTest(n=n):
                c=contract(n);execution.validate_profile(base,c);self.assertIsNone(c.next_question());self.assertLessEqual(len(c.cases),8)
                self.assertEqual(c.intent,INTENT);self.assertEqual(c.change_obligations,IDS[:n])
                r=Contract.from_dict(json.loads(c.canonical_json()))
                self.assertEqual(r,c);self.assertEqual(r.digest,c.digest)
                self.assertEqual({s.id:s.text for s in r.sources},{s.id:s.text for s in c.sources})
        c=contract(6);self.assertEqual(len(c.cases),8)
        with self.assertRaisesRegex(ValueError,'2..8'):execution.validate_profile(base,c.revise(cases=(*c.cases,replace(KEEPS[0],id='extra',stdin='extra'))))
    def test_missing_or_explicit_unresolved_before_action(self):
        c=contract(cases=(*CHANGES[:5],replace(CHANGES[5],required=False),*KEEPS))
        self.assertIn('lower',c.next_question());self.assertEqual(c.next_question().count('?'),1)
        ambiguous=contract(open_items=[OpenItem('case-form','Which label case is required?',('lower',),('upper','lower'))])
        class NoModel:
            def __getattr__(self,k):raise AssertionError('attempted model access: '+k)
        class Never:
            def __init__(self):self.calls=0
            def run(self,*a,**k):self.calls+=1;raise AssertionError('unexpected observation')
        for unresolved in (c,ambiguous):
            rr=Never();r=engine.run(base,unresolved,'neutral',rr,adapter=NoModel())
            self.assertEqual(r['status'],'needs_decision');self.assertEqual(rr.calls,0)
            frame=engine.diagnostic(base,unresolved,[],all_spans=True,action='not even an action',expected_base=base.digest,expected_contract=unresolved.digest)
            self.assertEqual(frame['status'],'needs_decision');self.assertEqual(frame['reason'],unresolved.next_question())
            for x in (r,frame):self.assertFalse({'messages','patch','diagnostic_patch','candidate','verification'}&x.keys())
    def test_duplicate_foreign_nonowner_and_overcap_refused(self):
        c=contract()
        for ids in (IDS[:5]+('north',),IDS[:5]+('foreign',),IDS):
            with self.subTest(ids=ids),self.assertRaises(ContractError):
                replace(c,change_obligations=ids)
        for source in (Source('model','model','guess'),Source('run','run','seen','run:1'),Source('repo','repo','unapproved','doc:1')):
            with self.subTest(origin=source.origin),self.assertRaises(ContractError):
                c.revise(sources=[source],change_obligations=IDS[:5]+(source.id,))
        with self.assertRaisesRegex(ContractError,'distinct inputs'):
            replace(c,cases=(*c.cases[:5],replace(c.cases[5],stdin=c.cases[0].stdin),*KEEPS))
        # Existing contrast limit is not broadened.
        with self.assertRaisesRegex(ContractError,'three preserve contrasts'):
            replace(c,preserve_contrasts={k:'p-'+k for k in IDS[:4]})
    def test_actual_six_ledgers_all_visible_and_stale_pin(self):
        c=contract();r=Recorded();f=engine.observe_frame(base,c,'neutral',r,all_spans=True,anchored=True,symbol_leads=False)
        self.assertEqual(f['reason'],'observed_original_frame');self.assertEqual(r.calls,16)
        self.assertEqual(tuple(o['source_id'] for o in f['verification']['coverage']['change_obligations']),IDS[:6])
        self.assertEqual(tuple(o['source'] for o in f['witness']['confirmed_change_evidence']),IDS[:6])
        for s in SOURCES[:6]:self.assertIn(s.text,f['messages'][1]['content'])
        bad=engine.check(base,w.patch(base,partial),c,'neutral',Recorded())
        self.assertEqual(bad['status'],'no_verified_patch')
        self.assertEqual([o['candidate_state'] for o in bad['verification']['coverage']['change_obligations']],['pass']*5+['fail'])
        self.assertNotIn('patch',bad)
        ok=engine.check(base,w.patch(base,good),c,'neutral',Recorded())
        self.assertEqual(ok['status'],'observed_checks_passed')
        self.assertEqual([o['original_state'] for o in ok['verification']['coverage']['change_obligations']],['demonstrated']*6)
        self.assertEqual([o['candidate_state'] for o in ok['verification']['coverage']['change_obligations']],['pass']*6)
        self.assertEqual(delivery.validate_delivery(ok,base,c,'neutral')['status'],'observed_checks_passed')
        # Change the exact owner/roster pin; old acceptance must not be treated as current.
        stale=c.revise(sources=[Source('answer','owner','Keep the original letter case.')])
        self.assertNotEqual(stale.digest,c.digest)
        for cc in (stale,replace(c,change_obligations=IDS[:5]),replace(c,change_obligations=tuple(reversed(IDS[:6])))):
            self.assertEqual(delivery.validate_delivery(ok,base,cc,'neutral')['status'],'unverified')
        self.assertEqual(base.files[PATH].data,b'# inert original\n')
    def test_old_green_dimension_not_invented_red(self):
        c=contract();r=Recorded(green='lower')
        class NeverAdapter:
            def __getattr__(self,k):raise AssertionError('unexpected model call')
        out=engine.run(base,c,'neutral',r,adapter=NeverAdapter())
        self.assertEqual(out['status'],'unverified');self.assertIn('lower',out['question']);self.assertEqual(r.calls,16)
        self.assertNotIn('patch',out);self.assertNotIn('messages',out)
    def test_legacy_digest_and_empty_default(self):
        c=Contract.from_request('Latitude and longitude must change.',read_paths=['coords.py'],edit_paths=['coords.py'])
        self.assertEqual(c.digest,'28416d01560349d4591afcf483224eb7e11edb581d0df61db97d40974f7af839')
        self.assertEqual(Contract.from_dict({**json.loads(c.canonical_json()),'change_obligations':[]}).digest,c.digest)
        cc=contract(3);self.assertEqual(tuple(cc.change_obligations),IDS[:3]);self.assertIsNone(cc.next_question())
if __name__=='__main__':unittest.main()
