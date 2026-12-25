"""Repair handoff/in-memory composition; synthetic observations explicitly identified."""
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from harness import cli, engine as e, execution, repair, verify as v, workspace as w
from harness.contract import load_contract

HERE=Path(__file__).resolve().parents[1]


@unittest.skipUnless(w.capture_capability().available,"local fixture capture on Linux")
class RepairTests(unittest.TestCase):
    def setUp(self):
        self.c=load_contract(HERE/"examples/csvjson/contract.json")
        self.b=w.capture(HERE/"examples/csvjson/project",self.c.read_paths,self.c.edit_paths)
        self.first=(HERE/"bench/smoke/patches/wrong-key-order.diff").read_text()
        self.fixed=(HERE/"bench/smoke/patches/reference.diff").read_text()
        self.bad=w.apply_patch(self.b,self.first);self.good=w.apply_patch(self.b,self.fixed)
        self.act=json.dumps({"action":"propose","edits":[
            {"span":"v1:s1","replacement":self.good.files["csvjson.py"].data.decode()}]})

    def test_measured_failure_to_current_candidate_to_original_diff(self):
        original=self.b; bad=self.bad
        class Recorded:
            def run(self,snap,case,env,*,fresh):
                if case.kind=="change":
                    return v.Observation(2,b"",b"invalid option") if snap.digest==original.digest else (
                        v.Observation(0,b'[{"a":"1","b":"2"}]',b"") if snap.digest==bad.digest else
                        v.Observation(0,case.stdout.encode(),b""))
                return v.Observation(0,b"base output",b"")
        r=execution.Observed(Recorded(),time.monotonic()+10)
        report=e.check(self.b,self.first,self.c,"synthetic",r)
        frame=repair.frame_after_failure(self.b,self.c,self.first,report)
        self.assertEqual(r.summary()["observations"],18)
        self.assertEqual(frame["candidate"],self.bad.digest)
        self.assertEqual(frame["shown"],["v1:s1"])
        self.assertIn('sorted(args.columns',str(frame["messages"]))
        self.assertEqual(frame["witness"]["reason"],"stdout")
        self.assertEqual(report["baseline_witness"]["reason"],"exit_code")
        new=repair.compose(self.b,self.c,self.first,[],self.act,self.b.digest,self.c.digest,self.bad.digest)
        self.assertEqual(new["diagnostic_patch"],self.fixed)
        self.assertEqual(new["status"],"unverified")
        self.assertIsNone(repair.frame_after_failure(self.b,self.c,self.first,{"status":"unverified"}))
        ok=e.check(self.b,new["diagnostic_patch"],self.c,"synthetic",r)
        self.assertEqual(r.summary()["observations"],18+30)
        self.assertEqual(ok["reason"],"fresh_patch_replay")
        self.assertEqual(ok["candidate"],self.good.digest)

    def test_repair_refuses_stale_ids_or_reference(self):
        for key,arg in enumerate((self.b.digest,self.c.digest,self.bad.digest)):
            args=[self.b.digest,self.c.digest,self.bad.digest];args[key]="x"
            with self.assertRaises(ValueError):repair.compose(self.b,self.c,self.first,[],self.act,*args)
        for action in [self.act.replace("v1:s1","v0:s1"), json.dumps({"action":"decline","reason":"no"})]:
            with self.assertRaises(ValueError):
                repair.compose(self.b,self.c,self.first,[],action,self.b.digest,self.c.digest,self.bad.digest)

    def test_case_free_retained_proposal_cli_refuses_without_a_patch(self):
        contract=self.c.revise(cases=[])
        with TemporaryDirectory() as tmp:
            root=Path(tmp); repo=root/"repo"; repo.mkdir()
            source=repo/"csvjson.py"; entry=self.b.files["csvjson.py"]
            source.write_bytes(entry.data); source.chmod(entry.mode)
            spec=root/"contract.json"; spec.write_text(contract.canonical_json())
            prior=root/"prior.diff"; prior.write_text(self.first)
            action=root/"action.json"; action.write_text(json.dumps({"action":"propose","edits":[
                {"span":"v1:s1","old":'sorted(args.columns.split(","))',"new":'args.columns.split(",")'}]}))
            common=["propose","--repo",str(repo),"--contract",str(spec),
                    "--action",str(action),"--from-patch",str(prior)]
            for candidate,reason in ((self.bad.digest,"declared case"),("0"*64,"stale prior candidate digest")):
                with self.subTest(candidate=candidate):
                    out=StringIO()
                    with redirect_stdout(out):
                        rc=cli.main(common+["--base-digest",self.b.digest,"--contract-digest",contract.digest,
                                            "--candidate-digest",candidate])
                    report=json.loads(out.getvalue())
                    self.assertEqual((rc,report["status"],report["original_written"]),(3,"unverified",False))
                    self.assertIn(reason,report["reason"])
                    self.assertNotIn("diagnostic_patch",report)
                    self.assertNotIn("patch",report)
            self.assertEqual(w.capture(repo,contract.read_paths,contract.edit_paths),self.b)

    def test_profile_needs_real_outputs_and_preservation(self):
        execution.validate_profile(self.b,self.c)
        for cases in ((self.c.cases[0],self.c.cases[0]),
                      (replace(self.c.cases[0],exit_code=None),self.c.cases[1]),
                      (replace(self.c.cases[0],stdout=None,stderr=None),self.c.cases[1])):
            with self.assertRaises(ValueError): execution.validate_profile(self.b,replace(self.c,cases=cases))

    def test_no_measurement_from_malformed_runner(self):
        class Invalid:
            def run(self,*args,**kwargs):return v.Observation(-1,b"partial",b"")
        r=execution.Observed(Invalid(),time.monotonic()+5,1)
        for _ in range(2):
            with self.assertRaises(v.RunUnavailable):
                r.run(self.b,self.c.cases[0],"synthetic",fresh=True)
        self.assertEqual((r.attempts,r.completed),(1,0))
