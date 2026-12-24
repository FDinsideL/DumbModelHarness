"""Prospective replay-independent cases; no model/guest/hidden inputs."""
from dataclasses import replace
import json
import unittest
from harness.contract import Contract, Case, Source, ContractError

def cse(i,kind,src,stdin,**kw):
    return Case(i,kind,('python','label.py','label'),src,stdin=stdin,**kw)

def sample():
    q=Contract.from_request('Respect opening and closing markers. Keep literal text unchanged.',read_paths=['label.py'],edit_paths=['label.py'])
    sources=[Source('open','owner','opening markers'),Source('close','owner','closing markers'),
             Source('spec','repo','Treat an escaped marker as ordinary text.','labels:3','request')]
    rows=[cse('left','change','open','+a',stdout='open a'),cse('right','change','close','a-',stdout='close a'),
          cse('literal-left','preserve','spec',r'\+a',capture=['exit_code','stdout','stderr']),
          cse('literal-right','preserve','spec',r'a\-',stdout='a-',exit_code=0)]
    return q.revise(sources=sources,cases=rows,change_obligations=['open','close'])

class ContrastContract(unittest.TestCase):
    def test_empty_legacy_and_sorted_partial_map_revision(self):
        c=sample()
        self.assertNotIn('preserve_contrasts',json.loads(c.canonical_json()))
        self.assertEqual(c.digest,Contract.from_dict({**json.loads(c.canonical_json()),'preserve_contrasts':{}}).digest)
        original={'open':'literal-left','close':'literal-right'}
        r=replace(c,preserve_contrasts=original)
        original.clear()
        self.assertEqual(r.preserve_contrasts,(('close','literal-right'),('open','literal-left')))
        self.assertEqual(r,Contract.from_dict(json.loads(r.canonical_json())))
        self.assertNotEqual(c.digest,r.digest)
        partial=r.revise(preserve_contrasts={'open':'literal-left'})
        self.assertEqual(partial.parent_digest,r.digest); self.assertNotEqual(partial.digest,r.digest)
        self.assertIsNone(partial.next_question())
        self.assertEqual(replace(c,preserve_contrasts={'close':'literal-right','open':'literal-left'}).digest,r.digest)
    def test_bad_map_or_weak_authority(self):
        c=sample()
        for pair in (None,[],[['open','literal-left']],'open',{'open':[]},{'x':'literal-right'},
                     {'open':'right'}, {'open':'absent'}, {'open':'literal-left','close':'literal-left'}):
            with self.subTest(pair=pair),self.assertRaises(ContractError):
                Contract.from_dict({**json.loads(c.canonical_json()),'preserve_contrasts':pair})
        raw={'open':'expected-normal'}
        for src,required in [(Source('proposed','model','not authority'),False),
            (Source('proposed','repo','unapproved','path:1'),True),(Source('proposed','run','only observed','run:1'),True)]:
            row=cse('expected-normal','preserve','proposed','normal',required=required)
            with self.subTest(src=src),self.assertRaises(ContractError):
                c.revise(sources=[src],cases=(*c.cases,row),preserve_contrasts=raw)
        with self.assertRaisesRegex(ContractError,'capture facets'):
            c.revise(cases=(*c.cases,cse('expected-normal','preserve','request','normal')),preserve_contrasts=raw)
        with self.assertRaisesRegex(ContractError,'open.*missing'):
            c.revise(preserve_contrasts={'open':'missing'})
    def test_twin_inputs_or_same_input_and_other_facets_do_not_get_credit(self):
        c=sample();mapping={'open':'literal-left','close':'literal-right'}
        for target in [0,1,2]:
            rows=list(c.cases);rows[3]=replace(rows[3],stdin=rows[target].stdin)
            with self.subTest(target=target),self.assertRaisesRegex(ContractError,'distinct'):
                replace(c,cases=rows,preserve_contrasts=mapping)
        rows=list(c.cases);rows[2]=replace(rows[2],stdin='{"kwargs":{},"args":["normal"]}')
        rows[3]=replace(rows[3],stdin=' { "args" : ["normal"], "kwargs": {} }')
        with self.assertRaisesRegex(ContractError,'distinct'):
            replace(c,cases=rows,preserve_contrasts=mapping)
    def test_strict_cap_and_optional_cannot_count(self):
        c=sample()
        for b in ({"open":"literal-left","close":"literal-right","A":"X","B":"Y"},(('open','literal-left'),('open','literal-right'))):
            with self.assertRaises(ContractError):replace(c,preserve_contrasts=b)
        rows=list(c.cases);rows[3]=replace(rows[3],required=False)
        with self.assertRaisesRegex(ContractError,'required preserve'):
            replace(c,cases=rows,preserve_contrasts={'close':'literal-right'})

if __name__=='__main__':unittest.main()
