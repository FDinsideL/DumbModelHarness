"""Host declaration and distinct-input checks, not runtime semantic proof."""
from dataclasses import replace
import json
import unittest

from harness.contract import Case, Contract, ContractError, OpenItem, Source

INTENT="Latitude and longitude must change."
A = Source("lat", "owner", "Latitude", locator="request")
B = Source("lon", "repo", "Longitude must change.", locator="spec.md:4", approved_by="request")


def base():
    return Contract.from_request(INTENT,read_paths=["coords.py"],edit_paths=["coords.py"])


def case(name,source,data="x",**kwargs):
    fields=dict(stdout="target",exit_code=0,stdin=data)
    fields.update(kwargs)
    return Case(name,"change",("python","coords.py","encode"),source,**fields)


class ObligationContract(unittest.TestCase):
    def test_absent_or_empty_legacy_digest_and_roundtrip(self):
        c=base()
        self.assertEqual(c.digest,"28416d01560349d4591afcf483224eb7e11edb581d0df61db97d40974f7af839")
        raw=json.loads(c.canonical_json())
        self.assertNotIn("change_obligations",raw)
        self.assertEqual(Contract.from_dict({**raw,"change_obligations":[]}).digest,c.digest)
        ids=["lat","lon"]
        full=c.revise(sources=[A,B],cases=[case("a","lat"),case("b","lon","z")],change_obligations=ids)
        ids.clear()
        self.assertEqual(full.change_obligations,("lat","lon"))
        self.assertIsNone(full.next_question())
        self.assertEqual(Contract.from_dict(json.loads(full.canonical_json())),full)
        self.assertNotEqual(replace(full,change_obligations=("lat",)).digest,full.digest)
        self.assertNotEqual(full.revise(cases=[case("a","lat"),case("b","lon","new")]).digest,full.digest)

    def test_missing_wrong_role_and_optional_cannot_discharge(self):
        c=base().revise(sources=[A,B],change_obligations=["lat","lon"],
            cases=[case("latitude","lat"),case("general","request","-"),
                   case("maybe","lon","y",required=False),replace(case("keep","lon","q"),kind="preserve")])
        self.assertIn("evidence for lon.",c.next_question())
        self.assertEqual(c.next_question().count("?"),1)
        self.assertIsNone(c.revise(cases=(*c.cases,case("east","lon","y"))).next_question())
        self.assertIn("lat, lon",replace(c,cases=()).next_question())
        pending=c.revise(open_items=[OpenItem("which","Which precision?",["request"])])
        self.assertEqual(pending.next_question(),"Which precision?")

    def test_only_authorized_small_distinct_material_source_list(self):
        c=base().revise(sources=(A,B,Source("model","model","suggestion"),
                                  Source("run","run","seen","run#1"),Source("repo","repo","text","spec:1")))
        for bad in (None,"lat",["absent"],["lat","lat"],["model"],["run"],["repo"],
                    ["lat","lon","request","four"],[{}]):
            with self.subTest(bad=bad),self.assertRaises(ContractError):
                replace(c,change_obligations=bad)

    def test_distinct_witness_means_input_not_row_label_or_comparator_alias(self):
        a='{"args":[1],"kwargs":{"c":2,"r":4}}'
        b=' { "kwargs": {"r":4, "c":2}, "args": [1]}'
        ca=base().revise(sources=[A,B],change_obligations=("lat","lon"))
        for raw in (a,b):
            with self.subTest(raw=raw),self.assertRaisesRegex(ContractError,"distinct inputs"):
                ca.revise(cases=[case("one","lat",a),case("two","lon",raw,stdout=None,exit_code=2)])
        # Non-function streams, as well as real invocations, stay byte-exact.
        finite=ca.revise(cases=[case("one","lat","x"),case("two","lon","x\n")])
        self.assertEqual(finite.cases[1].stdin,"x\n")
        self.assertIsNone(finite.next_question())
        # Reusing an input for different facets of a single obligation is not a second obligation.
        same=ca.revise(change_obligations=["lat"],cases=[case("one","lat",a),case("two","lat",b)])
        self.assertIsNone(same.next_question())

if __name__=="__main__":
    unittest.main()
