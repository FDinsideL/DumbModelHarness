"""Persist approved original-observation fingerprints, not output bytes or proof of a good patch."""
from hashlib import sha256
from types import MappingProxyType
import re

from . import verify
from .contract import _contract_bytes, _read_json

SCHEMA = "preservation-v1"


def marked(contract):
    return tuple(c for c in contract.cases if getattr(c,"capture",()))


def _binding(base,contract,env):
    return {k:v for k,v in verify._binding(base,base,contract,env) if k!="candidate"}


def plan(base,contract,*,functions):
    from . import workspace
    workspace.enforce_regions(base,base,contract)
    contract.validate_capture_inputs(functions=functions)
    selected=marked(contract)
    if not selected or len(selected)>7 or contract.next_question():
        raise ValueError("capture needs authorized preservation inputs and a resolved change contract")
    if functions and any("stdout" not in c.capture for c in selected):
        raise ValueError("function preservation must include tagged stdout")
    return selected


def capture(base,contract,env,runner,*,functions):
    selected=plan(base,contract,functions=functions)
    rows={c.id:verify.captured_key(runner,base,c,env,functions=functions) for c in selected}
    payload={"schema":SCHEMA,"binding":_binding(base,contract,env),"rows":rows}
    return {"schema":1,"status":"reference_captured","reason":"fresh_original_observations_only",
            "base":base.digest,"contract":contract.digest,"environment":env,
            "original_written":False,"observed_candidate_cases":0,
            "preservation":{**payload,"digest":verify._hash(payload)}}


def read_pin(path,pin):
    """Securely read the caller-selected file. A digest is not an owner signature."""
    if type(pin) is not str or not re.fullmatch(r"[0-9a-f]{64}",pin):
        raise ValueError("expected independently retained preservation digest")
    raw=_contract_bytes(path)
    doc=_read_json(raw.decode("utf-8"))
    if type(doc) is not dict or doc.get("status")!="reference_captured" or doc.get("original_written") is not False:
        raise ValueError("expected a completed capture report")
    p=doc.get("preservation")
    if type(p) is not dict or set(p)!={"schema","binding","rows","digest"} or p["schema"]!=SCHEMA:
        raise ValueError("invalid preservation receipt schema")
    binding=p["binding"]; rows=p["rows"]
    legacy_keys={"base","contract","fixtures","environment","verifier"}
    # v0.9+ captures bind declared source obligations. Accept just that versioned
    # extension; bind() still checks the entire binding against the live contract.
    if (type(binding) is not dict or set(binding) not in (legacy_keys, legacy_keys | {"obligation_policy"}) or
        ("obligation_policy" in binding and
         (type(binding["obligation_policy"]) is not str or
          re.fullmatch(r"[0-9a-f]{64}", binding["obligation_policy"]) is None)) or
        any(type(v) is not str for v in binding.values()) or
        any(binding[k]!=doc.get(k) for k in ("base","contract","environment")) or
        type(rows) is not dict or not 1<=len(rows)<=7 or
        any(type(v) is not str or not re.fullmatch(r"[0-9a-f]{64}",v) for v in rows.values())):
        raise ValueError("invalid preservation binding or witness IDs")
    if p["digest"]!=pin or verify._hash({k:v for k,v in p.items() if k!="digest"})!=pin:
        raise ValueError("preservation receipt does not match independently retained digest")
    return p,sha256(raw).hexdigest()


def bind(p,base,contract,env,runner,*,functions):
    selected=plan(base,contract,functions=functions)
    if p["binding"]!=_binding(base,contract,env) or set(p["rows"])!={c.id for c in selected}:
        raise ValueError("stale preservation receipt: source, contract, cases, comparator or runtime profile differs")
    runner.preservation_keys=MappingProxyType(dict(p["rows"]))
    runner.preservation_functions=functions
