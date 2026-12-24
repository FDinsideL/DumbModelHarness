"""Bind a *live* verifier result to the exact patch before presenting success.

This is a final serialization guard for trusted in-process results. An evidence
digest detects mix-ups; it is not a signature, proof of execution, or a way to
import and trust an old report. Only the engine runs checks; no receipt cache.
"""
from hashlib import sha256
import re

from . import verify, workspace, contrasts


def invalidate_delivery(result, reason, *, changed=()):
    """Remove stale successful observations, patches and candidate IDs together."""
    keep = ("schema", "base", "contract", "environment", "calls", "reserved_tokens")
    return {**{k: result[k] for k in keep if k in result},
            "status": "unverified", "reason": reason, "original_written": False,
            "source_drift": list(changed), "current_verified_result": False}


def _require(ok):
    if not ok:
        raise ValueError("result/receipt binding mismatch")


def _digest(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) is not None


def validate_delivery(result, base, contract, env, *, preservation_pin=None):
    """Return a new report. Only a consistent fresh PASS may export a patch."""
    report = dict(result)
    status = report.get("status")
    try:
        workspace.enforce_regions(base,base,contract)
        marked=tuple(c for c in contract.cases if getattr(c,"capture",()))
        if status=="reference_captured":
            from .preservation import SCHEMA, _binding
            rec=report["preservation"]
            _require(bool(marked) and rec["schema"]==SCHEMA and rec["binding"]==_binding(base,contract,env)
                     and env.startswith("python-wasi:sha256:") and set(rec["rows"])=={c.id for c in marked}
                     and all(_digest(v) for v in rec["rows"].values()) and
                     rec["digest"]==verify._hash({k:v for k,v in rec.items() if k!="digest"}))
            _require(report["execution"]["backend"]=="python-wasi" and report["execution"]["fresh_instance_per_case"] is True
                     and report["execution"]["checkout_mounted"] is False and
                     report["execution"]["observations"]==report["execution"]["attempts"]==len(marked)*2)
            _require(report["original_written"] is False and report["observed_candidate_cases"]==0
                     and not ({"patch","candidate","verification","diagnostic_patch"} & report.keys()))
            return report
        if marked and status in ("observed_checks_passed","already_satisfied"):
            _require(_digest(preservation_pin) and report.get("preservation_digest")==preservation_pin)
        if status not in ("observed_checks_passed", "already_satisfied"):
            _require("patch" not in report)
            if getattr(getattr(contract,"scope",None),"edit_regions",None) is not None and "diagnostic_patch" in report:
                patch=report["diagnostic_patch"]
                _require(status=="unverified" and report.get("reason")=="diagnostic_proposal_only"
                         and report.get("base")==base.digest and report.get("contract")==contract.digest
                         and report.get("original_written") is False and report.get("observed_checks")==0
                         and isinstance(patch,str) and sha256(patch.encode()).hexdigest()==report["diagnostic_patch_sha256"])
                proposal=workspace.apply_patch(base,patch)
                _require(proposal.digest==report.get("candidate") and proposal.digest!=base.digest)
                workspace.enforce_regions(base,proposal,contract)
            return report
        _require(not contract.next_question() and "diagnostic_patch" not in report)
        _require(report["base"] == base.digest and report["contract"] == contract.digest
                 and report["environment"] == env)
        if status == "observed_checks_passed":
            patch = report["patch"]
            _require(report["reason"] == "fresh_patch_replay" and isinstance(patch, str)
                     and sha256(patch.encode()).hexdigest() == report["patch_sha256"])
            candidate = workspace.apply_patch(base, patch)
            _require(candidate.digest == report["candidate"] and candidate.digest != base.digest)
        else:
            _require("patch" not in report and "patch_sha256" not in report and "candidate" not in report)
            candidate = base
        owner_regions=workspace.enforce_regions(base,candidate,contract)
        proof = dict(report["verification"])
        evidence_id = proof.pop("evidence_id")
        _require(evidence_id == verify._hash(proof) and proof["status"] == status
                 and proof["verdict"] == "PASS")
        _require(proof["binding"] == dict(verify._binding(base, candidate, contract, env)))
        if env.startswith("python-wasi:"):
            _require(re.fullmatch("python-wasi:sha256:[a-f0-9]{64}", env))
            execution = report["execution"]
            attempted, completed = execution["attempts"], execution["observations"]
            n = sum(c.required for c in contract.cases)
            # Floor for the final proof only. Earlier search rounds may add more.
            minimum = n * (4 if status == "observed_checks_passed" else 2)
            _require(execution["backend"] == "python-wasi"
                     and execution["fresh_instance_per_case"] is True
                     and execution["checkout_mounted"] is False
                     and type(attempted) is int and type(completed) is int
                     and minimum <= completed <= attempted)
        rows = proof["cases"]
        _require(len(rows) == len(contract.cases) and any(c.required and c.kind == "change"
                                                          for c in contract.cases))
        if getattr(contract,"preserve_contrasts",()):
            paired=contrasts.paired_rows(contract,proof)
            _require(proof["coverage"].get("preserve_contrasts")==paired
                     and all(p["original_state"]=="pass" and p["candidate_state"]=="pass" for p in paired))
        declared=tuple(getattr(contract,"change_obligations",()))
        if declared:
            ledger=proof["coverage"]["change_obligations"]
            _require(status=="observed_checks_passed" and tuple(item["source_id"] for item in ledger)==declared)
            for item in ledger:
                ids=[c.id for c in contract.cases if c.kind=="change" and c.required and c.source_id==item["source_id"]]
                red=list(item["original_fail_case_ids"])
                witness=item["witness_case_id"]
                match=next((c for c in contract.cases if c.id==witness),None)
                facet=item["witness_facet"]
                _require(list(item["required_case_ids"])==ids and red and len(red)==len(set(red)) and set(red)<=set(ids)
                         and witness in red and match is not None and facet in ("exit_code","stdout","stderr")
                         and getattr(match,facet) is not None and item["original_state"]=="demonstrated"
                         and item["candidate_state"]=="pass")
        fuel_requests=set()
        for row, case in zip(rows, contract.cases):
            _require((row["id"], row["kind"]) == (case.id, case.kind)
                     and row["required"] is case.required)
            cap=getattr(case,"guest_fuel_cap",None)
            if cap is not None:
                fuel=row["guest_fuel"]
                _require(env.startswith("python-wasi:sha256:") and set(fuel)=={"cap","original_samples","candidate_samples"}
                         and type(fuel["cap"]) is int and fuel["cap"]==cap
                         and verify._valid_fuel_samples(fuel["original_samples"],2)
                         and all(s[4]<=cap for s in fuel["original_samples"])
                         and row["base_observation"]==verify._fuel_fingerprint(fuel["original_samples"]))
                samples=fuel["candidate_samples"]
                if status=="observed_checks_passed":
                    _require(verify._valid_fuel_samples(samples,2) and all(s[4]<=cap for s in samples)
                             and not ({s[0] for s in samples}&{s[0] for s in fuel["original_samples"]})
                             and row["candidate_observation"]==verify._fuel_fingerprint(samples))
                else:
                    _require(type(samples) in (list,tuple) and not samples)
                request_ids={s[0] for s in (*fuel["original_samples"],*samples)}
                _require(not request_ids & fuel_requests)
                fuel_requests.update(request_ids)
            else:
                _require("guest_fuel" not in row)
            if case.required:
                _require(row["verdict"] == "PASS" and _digest(row["base_observation"])
                         and _digest(row["reference_facets_digest"]))
                if status == "observed_checks_passed":
                    _require(_digest(row["candidate_observation"]))
                    expected = tuple(f for f in ("exit_code", "stdout", "stderr")
                                     if (f in case.capture if getattr(case,"capture",()) else
                                         case.kind == "preserve" or getattr(case, f) is not None))
                    _require(tuple(row["compared_facets"]) == expected)
        if owner_regions:
            report["owner_region_scope"] = {"verified":True,"protected_original_bytes_unchanged":True,
                                            "grants":list(owner_regions)}
        return report
    except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
        return invalidate_delivery(report, "invalid_delivery_binding")
