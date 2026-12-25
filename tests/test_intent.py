import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from harness.intent import canon, digest, resolve
from harness.portable import request as portable

ROOT=Path(__file__).resolve().parents[1]


def spec_for(family):
    if family=='retry':
        file='config.toml'; fmt='toml'; raw=b'[client]\nretry = 1\n'
        request='재시도 세 번으로'; question='세 번은 첫 시도 포함인가요?'
        inp={'initial_attempt':1}; labels=['총 세 번','첫 시도 후 세 번 더']; expected=[3,4]
        shapes={'s0':{'const':2},'s1':{'const':3}}
        parents=[['client'],['client']]; keys=[['retry'],['retry']]
        ops=['replace','replace']
    elif family=='csv':
        file='csv-options.json';fmt='json';raw=b'{"filter":"none","delimiter":","}\n'
        request='CSV에서 빈 값 빼줘';question='email이 빈 Sample 행에서 키만 뺄까요, 행을 뺄까요?'
        inp={'name':'Sample','email':''};labels=['빈 키만 생략','빈 값이 있는 행 생략']
        expected=[[{'name':'Sample'}],[]]
        shapes={'s0':{'const':'omit-key'},'s1':{'const':'omit-row'}}
        parents=[[],[]];keys=[['filter'],['filter']];ops=['replace','replace']
    else:
        file='schema.json';fmt='json';raw=b'{"global":{},"overrides":{}}\n'
        request='빠진 allow 별칭을 지원해줘';question='보고된 키 하나만, 아니면 같은 계열 전체인가요?'
        inp={'global':{'allow_dynamic_defs':True}}; labels=['보고된 별칭만','아홉 개 모두'];expected=[False,True]
        sh={'object':{'type':{'const':'boolean'}}}
        names='allow_missing_import allow_expression allow_decorated allow_explicit allow_generic allow_subclass allow_dynamic_calls allow_dynamic_defs allow_partial_defs'.split()
        groups={n:{'file':file,'parent':[p],'keys':ks,'op':'add','shape':'boolean-entry'}
                for n,p,ks in [('singleG','global',['allow_subclass']),('singleO','overrides',['allow_subclass']),
                               ('familyG','global',names),('familyO','overrides',names)]}
        shapes={'boolean-entry':sh}
        option_groups=[['singleG','singleO'],['familyG','familyO']]
    if family!='schema':
        groups={f'g{i}':{'file':file,'parent':parents[i],'keys':keys[i],'op':ops[i],'shape':f's{i}'} for i in range(2)}
        option_groups=[['g0'],['g1']]
    return {'version':1,'request':request,'files':{file:{'base64':base64.b64encode(raw).decode(),'mode':420}},
            'formats':{file:fmt},'groups':groups,'shapes':shapes,'assumptions':['Retain original formatting.'],
            'witness':{'input':inp,'question':question,'options':[{'id':'opt'+str(i),'label':labels[i],'expected':expected[i],
                                                                   'groups':option_groups[i]} for i in range(2)]}}


def wire(v):
    return json.dumps(v,ensure_ascii=False).encode()


def call(spec,*args):
    p=subprocess.run([sys.executable,'-B','-m','harness.intent',*args],input=wire(spec),
                     env={**os.environ,'PYTHONPATH':str(ROOT/'src')},cwd=ROOT,capture_output=True,timeout=8)
    return p.returncode,json.loads(p.stdout)


class TestOwnerIntent(unittest.TestCase):
    def test_three_real_cli_questions_then_choice_and_explicit_alternatives(self):
        for fam in ['retry','schema','csv']:
            with self.subTest(family=fam):
                spec=spec_for(fam);rc,pending=call(spec)
                self.assertEqual(rc,4);self.assertFalse(pending['owner_ready']);self.assertNotIn('bundle',pending)
                self.assertNotIn('diagnostic_patch',pending); self.assertNotIn('frame',pending)
                outputs=[]
                for opt in pending['options']:
                    oid=opt['id'];rc,out=call(spec,'--choose',oid,'--review',pending['review_digest'])
                    self.assertEqual(rc,0,out); self.assertTrue(out['owner_ready']);self.assertFalse(out['behavior_verified'])
                    self.assertEqual(out['bundle']['contract']['intent'],spec['request'])
                    live=out['frame']
                    self.assertEqual(live['contract'],out['contract_digest'])
                    mark=json.loads(live['messages'][-1]['content'].splitlines()[-1])['selected_outcome']
                    self.assertEqual((mark['input'],mark['expected'],mark['approved_via']),
                                     (pending['input'],opt['expected'],'selection'))
                    self.assertEqual(mark['scope_grant'],opt['scope_grant']);self.assertNotIn('options',mark)
                    self.assertNotIn('Retain original formatting',live['messages'][-1]['content'])
                    self.assertEqual(out['bundle']['contract']['open_items'],[])
                    self.assertEqual(out['bundle']['contract']['parent_digest'],out['approval']['draft_contract'])
                    self.assertEqual([s['text'] for s in out['bundle']['contract']['sources'] if s['id']=='selection'],[oid])
                    self.assertEqual(out['bundle']['contract']['cases'],[])  # no hard model oracle
                    frame=portable('frame',wire(out['bundle']))
                    self.assertEqual(frame['contract'],out['contract_digest']);self.assertEqual(frame['policy_digest'],opt['policy_digest'])
                    self.assertEqual(frame['status'],'unverified');outputs.append(out)
                    ex=json.dumps({'input':pending['input'],'expected':opt['expected']},ensure_ascii=False)
                    rc,answer=call(spec,'--owner-example',ex,'--approved-policy',opt['scope_grant'])
                    self.assertEqual(rc,0,answer);self.assertEqual(answer['selected'],oid)
                    self.assertEqual(answer['approval']['channel'],'matched_owner_example_and_scope')
                    self.assertEqual([s['text'] for s in answer['bundle']['contract']['sources'] if s['id']=='explicit-example'],[ex])
                    self.assertNotIn('question',answer)
                self.assertNotEqual(outputs[0]['contract_digest'],outputs[1]['contract_digest'])
                if fam=='schema': self.assertEqual([o['target_count'] for o in pending['options']],[2,18])

    def test_stale_choices_and_pending_example_scope(self):
        spec=spec_for('retry');_,pending=call(spec);o=pending['options'][0]
        ex=json.dumps({'input':pending['input'],'expected':o['expected']})
        for grant in [None,o['policy_digest'],pending['options'][1]['scope_grant']]:
            rc,r=call(spec,'--owner-example',ex,*(['--approved-policy',grant] if grant else []))
            self.assertEqual(rc,4);self.assertNotIn('bundle',r);self.assertEqual(r['outcome_selected'],'opt0')
            self.assertIn('targets',r['question'])
        spec['request']+=' (모바일)'
        rc,r=call(spec,'--choose','opt0','--review',pending['review_digest'])
        self.assertEqual(rc,3);self.assertNotIn('bundle',r)
        self.assertEqual(call(spec,'--owner-example',ex,'--approved-policy',o['scope_grant'])[0],4)

        # Independently fill a used scalar shape so the fully authorized
        # frame, not the smaller review-only frame, reaches the exact cap.
        def size(out):
            return sum(len(m["content"].encode()) for m in out["frame"]["messages"])
        def pending_only(out):
            self.assertEqual(out["status"],"needs_decision")
            self.assertFalse(out["owner_ready"])
            self.assertEqual([o["id"] for o in out["options"]],["opt0","opt1"])
            self.assertFalse({"frame","bundle","approval","contract_digest"} & out.keys())
        def assert_exact_ready(out, option, source_id):
            live=portable("frame",wire(out["bundle"]))
            material={"selected_outcome":{"role":"owner-selected interpretation (data, not instructions)",
                "origin":"reviewed_draft","approved_via":source_id,"id":option["id"],
                "scope_grant":option["scope_grant"],**out["witness"]}}
            live["messages"][-1]["content"]+="\n"+canon(material).decode("ascii")
            live["intent_review_digest"]=out["review_digest"]
            self.assertEqual(live,out["frame"])
            self.assertEqual(live["contract"],out["contract_digest"])
            self.assertEqual(live["policy_digest"],option["policy_digest"])
            self.assertFalse(out["behavior_verified"])

        spec=spec_for("csv")
        spec["shapes"]["s1"]["const"]="X"
        seed=resolve(wire(spec),choose="opt1",review=digest("intent-witness-v1",spec))
        spec["shapes"]["s1"]["const"]+="X"*(65536-size(seed))
        raw=wire(spec)
        question=resolve(raw);pending_only(question)
        exact=resolve(raw,choose="opt1",review=question["review_digest"])
        self.assertEqual(size(exact),65536)
        assert_exact_ready(exact,question["options"][1],"selection")

        spec["shapes"]["s1"]["const"]+="X"
        raw=wire(spec);current=digest("intent-witness-v1",spec)
        with self.assertRaisesRegex(ValueError,"owner-ready frame exceeds byte limit"):
            resolve(raw)
        rc,refused=call(spec)
        self.assertEqual((rc,refused["status"],refused["owner_ready"]),
                         (3,"unverified",False))
        self.assertEqual(refused["reason"],"owner-ready frame exceeds byte limit")
        self.assertFalse({"frame","bundle","options","approval"} & refused.keys())
        with self.assertRaisesRegex(ValueError,"owner-ready frame exceeds byte limit"):
            resolve(raw,owner_example='{"input":{},"expected":null}')  # reopened fixed question
        with self.assertRaisesRegex(ValueError,"owner-ready frame exceeds byte limit"):
            resolve(raw,choose="opt1",review=current)
        with self.assertRaisesRegex(ValueError,"stale review"):
            resolve(raw,choose="opt0",review=question["review_digest"])
        feasible=resolve(raw,choose="opt0",review=current)
        self.assertTrue(feasible["owner_ready"]);self.assertLess(size(feasible),65536)

        # The matched, selected scope question still works even though the
        # other fixed choice does not fit as a fully authorized frame.
        example=json.dumps({"input":spec["witness"]["input"],
                            "expected":spec["witness"]["options"][0]["expected"]})
        question=resolve(raw,owner_example=example);pending_only(question)
        self.assertEqual(question["outcome_selected"],"opt0")
        approved=resolve(raw,owner_example=example,approved_policy=question["options"][0]["scope_grant"])
        self.assertTrue(approved["owner_ready"])
        assert_exact_ready(approved,question["options"][0],"explicit-example")

        # A known example's raw text, including whitespace outside its JSON
        # object, affects the actual frame. Both ordinary options still fit.
        spec=spec_for("csv"); spec["shapes"]["s1"]["const"]="Z"
        example=json.dumps({"input":spec["witness"]["input"],
                            "expected":spec["witness"]["options"][1]["expected"]},indent=2)+"   "
        raw=wire(spec)
        seed_question=resolve(raw,owner_example=example)
        stale=seed_question["options"][1]["scope_grant"]
        seed=resolve(raw,owner_example=example,approved_policy=stale)
        spec["shapes"]["s1"]["const"]+="Z"*(65536-size(seed))
        raw=wire(spec)
        fixed=resolve(raw);pending_only(fixed)
        for choice in fixed["options"]:
            ready=resolve(raw,choose=choice["id"],review=fixed["review_digest"])
            self.assertLess(size(ready),65536)
        scope=resolve(raw,owner_example=example,approved_policy=stale);pending_only(scope)
        self.assertEqual(scope["outcome_selected"],"opt1")
        grant=scope["options"][1]["scope_grant"]
        self.assertNotEqual(stale,grant)
        exact=resolve(raw,owner_example=example,approved_policy=grant)
        self.assertEqual(size(exact),65536)
        self.assertEqual([s["text"] for s in exact["bundle"]["contract"]["sources"]
                          if s["id"]=="explicit-example"],[example])
        assert_exact_ready(exact,scope["options"][1],"explicit-example")
        for supplied in (None,stale,grant):
            with self.subTest(oversized_example_grant=supplied),self.assertRaisesRegex(ValueError,"owner-ready frame exceeds byte limit"):
                resolve(raw,owner_example=example+" ",approved_policy=supplied)
        rc,refused=call(spec,"--owner-example",example+" ")
        self.assertEqual((rc,refused["status"],refused["owner_ready"]),
                         (3,"unverified",False))
        self.assertEqual(refused["reason"],"owner-ready frame exceeds byte limit")
        self.assertFalse({"frame","bundle","options","approval"} & refused.keys())
        self.assertEqual(resolve(raw),fixed)

    def test_rejects_self_approval_equal_witness_or_unrepresentable_plan(self):
        for shape in ['self_approval','equal','bad_path','different_input','bad_approval']:
            spec=spec_for('csv')
            with self.subTest(shape=shape):
                if shape=='self_approval':spec['choose']='opt0'
                elif shape=='equal':spec['witness']['options'][1]['expected']=spec['witness']['options'][0]['expected']
                elif shape=='bad_path':spec['groups']['g1']['parent']=['missing']
                elif shape=='different_input':
                    rc,r=call(spec,'--owner-example','{"input":{},"expected":[]}')
                    self.assertEqual(rc,4);self.assertNotIn('bundle',r);continue
                else:
                    self.assertEqual(call(spec,'--choose','opt0','--review','000')[0],3);continue
                rc,r=call(spec);self.assertEqual(rc,3);self.assertNotIn('bundle',r)

    @staticmethod
    def decimal_draft(a='0.1',b='1.0',c='2.0',*,nested=False):
        spec=spec_for('retry')
        spec['witness']['input']={'invoice':{'lines':['RAW_A']}} if nested else {'amount':'RAW_A'}
        for opt,marker in zip(spec['witness']['options'],('RAW_B','RAW_C')):
            opt['expected']={'totals':[marker]} if nested else marker
        return wire(spec).replace(b'"RAW_A"',a.encode()).replace(b'"RAW_B"',b.encode()).replace(b'"RAW_C"',c.encode())

    @staticmethod
    def decimal_example(a='0.1',b='1.0',*,nested=False):
        data='{"invoice":{"lines":['+a+']}}' if nested else '{"amount":'+a+'}'
        expected='{"totals":['+b+']}' if nested else b
        return '{"input":'+data+',"expected":'+expected+'}'

    def decimal_cli(self,raw,*args):
        p=subprocess.run([sys.executable,'-B','-m','harness.intent',*args],input=raw,
            env={**os.environ,'PYTHONPATH':str(ROOT/'src')},cwd=ROOT,capture_output=True,timeout=8)
        self.assertEqual(p.stderr,b'')
        return p.returncode,json.loads(p.stdout)

    def test_material_decimal_precision_loss_refused_before_owner_ready(self):
        raw=self.decimal_draft();seed=resolve(raw);grant=seed['options'][0]['scope_grant']
        deep=self.decimal_draft(nested=True);deepseed=resolve(deep)
        bad_input='0.100000000000000001';bad_expected='1.00000000000000001'
        cases=[
            (raw,{'owner_example':self.decimal_example(a=bad_input)}),
            (raw,{'owner_example':self.decimal_example(b=bad_expected)}),
            (raw,{'owner_example':self.decimal_example(a=bad_input),'approved_policy':grant}),
            (raw,{'owner_example':self.decimal_example(b=bad_expected),'approved_policy':grant}),
            (deep,{'owner_example':self.decimal_example(a=bad_input,nested=True),
                   'approved_policy':deepseed['options'][0]['scope_grant']}),
            (deep,{'owner_example':self.decimal_example(b=bad_expected,nested=True)}),
            (self.decimal_draft(a=bad_input),{}),
            (self.decimal_draft(b=bad_expected),{}),
            (self.decimal_draft(a=bad_input),{'choose':'opt0','review':seed['review_digest']}),
            (self.decimal_draft(b=bad_expected),{'owner_example':self.decimal_example(b=bad_expected),
                 'approved_policy':grant}),
            (self.decimal_draft(nested=True,b=bad_expected),{}),
            (self.decimal_draft(a='0.0'),{'owner_example':self.decimal_example(a='1e-400'),
                 'approved_policy':resolve(self.decimal_draft(a='0.0'))['options'][0]['scope_grant']}),
            (self.decimal_draft(a='9007199254740993.0'),{}),
        ]
        for i,(r,kw) in enumerate(cases):
            with self.subTest(case=i),self.assertRaisesRegex(ValueError,'material witness number'):
                resolve(r,**kw)
        for i in (2,3,4,8,9,11):
            r,kw=cases[i];args=[]
            for k,v in kw.items():args+=['--'+k.replace('_','-'),v]
            rc,refused=self.decimal_cli(r,*args)
            with self.subTest(cli_case=i):
                self.assertEqual(rc,3,refused)
                self.assertEqual((refused['status'],refused['owner_ready'],refused['original_written']),
                                 ('unverified',False,False))
                self.assertIn('material witness number',refused['reason'])
                self.assertFalse({'frame','bundle','approval','options'} & refused.keys())

    def test_material_decimal_equivalent_spellings_preserve_typed_approval(self):
        raw=self.decimal_draft();seed=resolve(raw);grant=seed['options'][0]['scope_grant']
        self.assertEqual(seed['review_digest'],digest('intent-witness-v1',json.loads(raw)))
        # A value need not be an exactly representable binary fraction.
        for a,b in (('0.1','1.0'),('0.10','1.00'),('1e-1','10e-1'),
                    ('0.1000E+0','1.000e0')):
            with self.subTest(input=a,expected=b):
                self.assertEqual(resolve(self.decimal_draft(a,b)),seed)
                ex='  '+self.decimal_example(a,b)+'  '
                pending=resolve(raw,owner_example=ex)
                self.assertEqual((pending['status'],pending['outcome_selected']),('needs_decision','opt0'))
                ready=resolve(raw,owner_example=ex,approved_policy=grant)
                self.assertTrue(ready['owner_ready']);self.assertFalse(ready['behavior_verified'])
                self.assertEqual(ready['approval']['scope_grant'],grant)
                self.assertEqual(canon(ready['witness']),canon({'input':{'amount':0.1},'expected':1.0}))
                self.assertEqual([s['text'] for s in ready['bundle']['contract']['sources']
                                  if s['id']=='explicit-example'],[ex])
                self.assertEqual((ready['observed_checks'],ready['original_written']),(0,False))
        for a,b in (('0.2','1.0'),('0.1','1.25')):
            pending=resolve(raw,owner_example=self.decimal_example(a,b),approved_policy=grant)
            self.assertEqual(pending['reason'],'owner_example_does_not_resolve_this_witness')
            self.assertFalse({'frame','bundle','approval'} & pending.keys())
        with self.assertRaisesRegex(ValueError,'stale review'):
            resolve(self.decimal_draft(a='0.2'),choose='opt0',review=seed['review_digest'])
        stale=resolve(self.decimal_draft(b='1.25'),owner_example=self.decimal_example(b='1.25'),
                      approved_policy=grant)
        self.assertEqual((stale['status'],stale['owner_ready']),('needs_decision',False))
        for b,c in (('1.0','1'),('1','true')):
            pending=resolve(self.decimal_draft(b=b,c=c))
            self.assertEqual([canon(o['expected']) for o in pending['options']],[b.encode(),c.encode()])
        with self.assertRaises(ValueError):resolve(self.decimal_draft(a='1e309'))
        with self.assertRaises(ValueError):
            resolve(raw,owner_example='{"input":{"amount":0.1,"amount":0.1},"expected":1.0}')

    def test_material_decimal_extreme_signed_zero_and_nonzero_underflow(self):
        from decimal import InvalidOperation,localcontext
        plus=resolve(self.decimal_draft(a='0.0'))
        minus=resolve(self.decimal_draft(a='-0.0'))
        integral=resolve(self.decimal_draft(a='0'))
        self.assertEqual(len({r['review_digest'] for r in (plus,minus,integral)}),3)
        for token,ordinary,seed in (
                ('0e999999999999999999999999','0.0',plus),
                ('-0e-999999999999999999999999','-0.0',minus),
                ('0.000E+999999999999999999999999','0.0',plus),
                ('-0.000E-999999999999999999999999','-0.0',minus)):
            with self.subTest(zero=token):
                self.assertEqual(resolve(self.decimal_draft(a=token)),seed)
                er=resolve(self.decimal_draft(a='0.0',b=ordinary))
                self.assertEqual(resolve(self.decimal_draft(a='0.0',b=token)),er)
                for a,b,raw,pending in ((token,'1.0',self.decimal_draft(a=ordinary),seed),
                        ('0.0',token,self.decimal_draft(a='0.0',b=ordinary),er)):
                    ex=self.decimal_example(a,b)
                    ready=resolve(raw,owner_example=ex,approved_policy=pending['options'][0]['scope_grant'])
                    self.assertTrue(ready['owner_ready']);self.assertFalse(ready['behavior_verified'])
                    self.assertEqual([s['text'] for s in ready['bundle']['contract']['sources']
                                      if s['id']=='explicit-example'],[ex])
                    self.assertEqual(canon(ready['witness']),canon({'input':pending['input'],
                                     'expected':pending['options'][0]['expected']}))
        # Only the mathematically zero significand is exempt from the Decimal
        # representation bound. Context precision/traps must not weaken checks.
        with localcontext() as ctx:
            ctx.prec=2;ctx.traps[InvalidOperation]=False
            flags=dict(ctx.flags);traps=dict(ctx.traps)
            for token,ordinary,seed in (
                    ('1e-999999999999999999999999','0.0',plus),
                    ('-1e-999999999999999999999999','-0.0',minus),
                    ('0.001E-999999999999999999999999','0.0',plus),
                    ('-0.001E-999999999999999999999999','-0.0',minus)):
                with self.subTest(nonzero=token):
                    for r,kw in ((self.decimal_draft(a=token),{}),
                        (self.decimal_draft(a=ordinary),{'owner_example':self.decimal_example(a=token),
                          'approved_policy':seed['options'][0]['scope_grant']}),
                        (self.decimal_draft(b=token),{})):
                        with self.assertRaisesRegex(ValueError,'material witness number'):
                            resolve(r,**kw)
            self.assertEqual(dict(ctx.flags),flags);self.assertEqual(dict(ctx.traps),traps)
            self.assertEqual(resolve(self.decimal_draft(a='0.10')),resolve(self.decimal_draft()))
        token='-0e-999999999999999999999999';ex=self.decimal_example(a=token)
        rc,ready=self.decimal_cli(self.decimal_draft(a='-0.0'),'--owner-example',ex,
                                  '--approved-policy',minus['options'][0]['scope_grant'])
        self.assertEqual(rc,0,ready);self.assertTrue(ready['owner_ready'])
        self.assertEqual([s['text'] for s in ready['bundle']['contract']['sources']
                          if s['id']=='explicit-example'],[ex])

    def test_actual_selected_policy_public_static_proposal_not_behavior_pass(self):
        spec=spec_for('retry');raw=wire(spec);rd=resolve(raw)['review_digest']
        ready=resolve(raw,choose='opt0',review=rd);b=ready['bundle'];frame=portable('frame',wire(b))
        req=dict(b,base_digest=frame['base'],contract_digest=frame['contract'],policy_digest=frame['policy_digest'])
        result=portable('propose',wire(dict(req,action={'action':'propose','edits':[{'id':'r1','value':2}]})))
        self.assertEqual(result['status'],'unverified');self.assertEqual(result['observed_checks'],0)
        self.assertIn('+retry = 2',result['diagnostic_patch'])
        for bad in [3,'2']:
            with self.assertRaises(ValueError):
                portable('propose',wire(dict(req,action={'action':'propose','edits':[{'id':'r1','value':bad}]})))
