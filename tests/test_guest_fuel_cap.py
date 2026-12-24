"""Owner-only cap and host transport checks; mocked packets aren't guest measurements."""
import json
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch
from types import SimpleNamespace
from harness import engine,verify,workspace
from harness.contract import Case,Contract,ContractError,Permission,Source,MAX_GUEST_FUEL
from harness import python_wasi as h

NAME="neutral.py"
INTENT="Fix one output and preserve the owner's exact neutral invocation under an absolute guest fuel cap."
RED=Case("red","change",("python",NAME),"owner",stdin="0",stdout="1\n",exit_code=0,stderr="")
KEEP=Case("keep","preserve",("python",NAME),"owner",stdin="123",stdout="7503\n",exit_code=0,stderr="")
SPEC=Contract(INTENT,Permission((NAME,),(NAME,)),(Source("owner","owner",INTENT),),(RED,KEEP))
CAP=replace(KEEP,guest_fuel_cap=200_000_000)
PIN=replace(SPEC,cases=(RED,CAP))
BASE=workspace.Snapshot({NAME:workspace.FileEntry(b"print(0)\n",0o644)},frozenset({NAME}))

class FuelContract(unittest.TestCase):
    def test_owner_exact_case_selection(self):
        for cap in (False,0,-1,MAX_GUEST_FUEL+1,1.0,"3",[],{}):
            with self.subTest(cap=cap),self.assertRaises(ContractError):
                replace(KEEP,guest_fuel_cap=cap)
        for case in (RED,replace(KEEP,required=False),replace(KEEP,exit_code=None),
                replace(KEEP,stdout=None,stderr=None),replace(KEEP,stdout=None,stderr=None,exit_code=None,capture=("stdout",))):
            with self.subTest(case=case),self.assertRaises(ContractError):replace(case,guest_fuel_cap=1)
        for origin,approved in (("repo","owner"),("model",None),("run",None)):
            with self.subTest(origin=origin),self.assertRaises(ContractError):
                replace(PIN,sources=SPEC.sources+(Source("other",origin,"proposal",approved_by=approved),),
                        cases=(RED,replace(CAP,source_id="other")))
        data=json.loads(SPEC.canonical_json());data["cases"][1]["guest_fuel_cap"]=None
        with self.assertRaises(ContractError):Contract.from_dict(data)
        self.assertEqual(Contract.from_dict(json.loads(PIN.canonical_json())).digest,PIN.digest)
        self.assertNotIn("guest_fuel",SPEC.canonical_json())
        self.assertNotIn("guest_fuel",json.dumps(engine._visible_cases(SPEC)))
        self.assertEqual(engine._visible_cases(PIN)[1]["guest_fuel_cap"],CAP.guest_fuel_cap)
        self.assertNotEqual(PIN.digest,SPEC.digest)

    def test_forged_non_native_backend_does_not_run(self):
        backend=Mock()
        backend.environment="python-wasi:sha256:"+"0"*64
        r=verify.verify(BASE,BASE,PIN,backend.environment,backend)
        self.assertEqual(r.verdict,"UNKNOWN")
        backend.run.assert_not_called()

    def test_receipts_strict_types_integrity_and_identity(self):
        def sample(req="0"*64,used=20):
            core=(req,0,"1"*64,"2"*64,used)
            return (*core,verify._hash([*core[:4],verify.GUEST_FUEL_SCHEMA,used]))
        a,b=sample(),sample("3"*64,22)
        self.assertTrue(verify._valid_fuel_samples((a,b),2))
        for rows in ((a,a),(a,),((a[0],a[1],a[2],a[3],21,a[5]),b),
                     (sample(used=True),b),(sample(used=-1),b),(sample(used=MAX_GUEST_FUEL+1),b),
                     (sample("bad"),b)):
            with self.subTest(rows=rows):self.assertFalse(verify._valid_fuel_samples(rows,2))
        self.assertNotEqual(verify._fuel_fingerprint((a,b)),verify._fuel_fingerprint((b,a)))

class FuelNativeWrapper(unittest.TestCase):
    def test_exact_known_wrapper_chain_and_untrusted_denied(self):
        from harness.engine import _DeadlineRunner
        from harness.execution import Observed
        from harness.package_acceptance import _PhaseObserved
        import time
        native=h.PythonWasiRunner(None);native.environment="python-wasi:sha256:"+"a"*64
        env=native.environment;dead=time.monotonic()+60
        obs=Observed(native,dead);phase=_PhaseObserved(native,dead,limit=16)
        for allowed in (native,obs,phase,_DeadlineRunner(native,dead),_DeadlineRunner(obs,dead),_DeadlineRunner(phase,dead)):
            with self.subTest(allowed=type(allowed)):
                self.assertTrue(verify._native_fuel_runner(allowed,env))
                self.assertFalse(verify._native_fuel_runner(allowed,"python-wasi:sha256:"+"b"*64))
        class UntrustedObserved(Observed):
            def run(self,*args,**kwargs):raise AssertionError("arbitrary subclass invoked")
        class UntrustedDeadline(_DeadlineRunner):
            def run(self,*args,**kwargs):raise AssertionError("arbitrary subclass invoked")
        impostor=SimpleNamespace(runner=native,environment=env,run=Mock())
        cycle=Observed(native,dead);cycle.runner=cycle
        for denied in (impostor,UntrustedObserved(native,dead),UntrustedDeadline(obs,dead),cycle,
                       _DeadlineRunner(UntrustedObserved(native,dead),dead),
                       _DeadlineRunner(_DeadlineRunner(obs,dead),dead),Observed(obs,dead),
                       Observed(_DeadlineRunner(native,dead),dead)):
            with self.subTest(denied=type(denied)):
                self.assertFalse(verify._native_fuel_runner(denied,env))
                self.assertEqual(verify.baseline(BASE,PIN,env,denied).verdict,"UNKNOWN")
        impostor.run.assert_not_called()

    def test_wrappers_preserve_deadline_count_and_missing_metric_unknown(self):
        from harness.engine import _DeadlineRunner
        from harness.execution import Observed
        import time
        native=h.PythonWasiRunner(None);native.environment="python-wasi:sha256:"+"a"*64
        # Unit transport mock, not an actual guest result. A plausible ordinary
        # output without selected metric must not reach the actor.
        native.run=Mock(side_effect=lambda s,c,e,**kw: verify.Observation(
            0,b"0\n" if c.id=="red" else b"7503\n",b""))
        obs=Observed(native,time.monotonic()+60);adapter=Mock()
        report=engine.run(BASE,PIN,native.environment,obs,adapter)
        self.assertEqual(report["status"],"unverified")
        adapter.generate.assert_not_called()
        adapter.count_input.assert_not_called()
        self.assertEqual(obs.attempts,3)
        self.assertEqual(obs.completed,3)
        self.assertEqual(report["verification"]["cases"][1]["verdict"],"UNKNOWN")
        prior=native.run.call_count
        expired=_DeadlineRunner(Observed(native,time.monotonic()+60),time.monotonic()-1)
        with self.assertRaises(verify.RunUnavailable):
            verify._take(expired,BASE,CAP,native.environment)
        self.assertEqual(native.run.call_count,prior)
        with self.assertRaises(verify.RunUnavailable):
            verify._take(obs,BASE,CAP,"python-wasi:sha256:"+"b"*64)
        self.assertEqual(native.run.call_count,prior)

class FuelWire(unittest.TestCase):
    def test_selected_native_wire_metric_and_legacy_shape(self):
        for fault in ("ordinary","metric","wrong_request","wrong_count","missing","bool","negative","oversize",
                      "wrong_result","extra_field","timeout","unavailable"):
            with self.subTest(fault=fault):
                r=h.PythonWasiRunner(None)
                r._sock=Mock()
                payload=h._wire(["neutral.py","cHJpbnQoMCkK",[],""])
                def reply(sock,deadline,**kw):
                    sent=sock.sendall.call_args.args[0][4:]
                    req=h._h(sent)
                    job=json.loads(sent)
                    if fault=="ordinary":
                        self.assertEqual(sent,payload)
                        self.assertFalse(kw)
                    else:
                        self.assertEqual(job["job"],json.loads(payload))
                        self.assertEqual(set(job),{"job","observe","nonce"})
                        self.assertRegex(job["nonce"],r"^[0-9a-f]{32}$")
                        self.assertEqual(kw,{"strict":True})
                    if fault=="timeout":raise TimeoutError
                    if fault=="unavailable":return {"request":req,"reason":"guest trap"}
                    out=b"0\n";raw={"request":req,"exit":0,"stdout":"MAo=","stderr":""}
                    proof=[req,0,h._h(out),h._h(b"")]
                    if fault!="ordinary":
                        count={"bool":True,"negative":-1,"oversize":MAX_GUEST_FUEL+1}.get(fault,123)
                        raw["guest_fuel"]=count;proof.extend([verify.GUEST_FUEL_SCHEMA,count])
                    raw["result"]=h._h(h._wire(proof))
                    if fault=="wrong_request":raw["request"]="0"*64
                    if fault=="wrong_count":raw["guest_fuel"]=124
                    if fault=="missing":del raw["guest_fuel"]
                    if fault=="wrong_result":raw["result"]="0"*64
                    if fault=="extra_field":raw["forgery"]="untrusted"
                    return raw
                with patch.object(h,"_packet",side_effect=reply):
                    if fault=="ordinary":
                        self.assertEqual(type(r._observe_payload(payload)),verify.Observation)
                    elif fault=="metric":
                        actual=r._observe_payload(payload,guest_fuel=True)
                        self.assertEqual(type(actual),verify.FuelObservation)
                        self.assertEqual(actual.samples[0][4],123)
                    else:
                        with self.assertRaises(verify.RunUnavailable):
                            r._observe_payload(payload,guest_fuel=True)

    def test_duplicate_result_keys_rejected_in_metric_wire(self):
        raw=b'{"request":"x","guest_fuel":1,"guest_fuel":2}'
        import struct,time
        sock=Mock()
        sock.recv.side_effect=[struct.pack("!I",len(raw)),raw]
        with self.assertRaises(ValueError):
            h._packet(sock,time.monotonic()+5,strict=True)

    def test_adapter_mapping_binds_selected_cap(self):
        from harness.function_wasi import _mapping
        cases=(replace(RED,argv=("python",NAME,"calc"),stdin='{"args":[0],"kwargs":{}}',
                       stdout='{"return":1}\n'),
               replace(CAP,argv=("python",NAME,"calc"),stdin='{"args":[123],"kwargs":{}}',
                       stdout='{"return":7503}\n'))
        pinned=replace(PIN,cases=cases)
        a=_mapping(pinned)
        self.assertEqual(a["keep"][3],CAP.guest_fuel_cap)
        self.assertEqual(len(a["red"]),3)
        self.assertNotEqual(a,_mapping(replace(pinned,cases=(cases[0],replace(cases[1],guest_fuel_cap=1)))))

if __name__=="__main__":unittest.main()
