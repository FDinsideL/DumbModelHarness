"""Independent checks of *observed* CLI behavior. This module never runs programs.

A trusted isolation backend is an explicit dependency. It must materialize the given
immutable snapshot and reset writable state for EVERY fresh=True call. Missing or
partial observations, skipped cases, and infrastructure failures are not passes.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
import statistics
import re

from .contract import Contract, MAX_GUEST_FUEL

GUEST_FUEL_SCHEMA = "guest-fuel-v1"


class RunUnavailable(Exception):
    """No reliable observation (including timeout, skip, partial/truncated output)."""


class UnavailableRunner:
    def __init__(self, reason="no isolated execution backend configured"):
        self.reason = reason

    def run(self, snapshot, case, env, *, fresh):
        raise RunUnavailable(self.reason)


@dataclass(frozen=True)
class Observation:
    exit_code: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class FuelObservation(Observation):
    # One validated host response per fresh invocation, paired by _repeat.
    samples: tuple


@dataclass(frozen=True)
class CaseResult:
    id: str
    kind: str
    required: bool
    verdict: str
    reason: str = ""
    expected: str = ""
    actual: str = ""
    base_observation: str = ""
    candidate_observation: str = ""
    reference_facets_digest: str = ""
    compared_facets: tuple = ()
    observed_exit_code: int | None = None
    text_difference: dict | None = None
    guest_fuel: dict | None = None


def _case_dict(case):
    data = asdict(case)
    if data["guest_fuel"] is None:
        del data["guest_fuel"]
    if data["text_difference"] is None:
        del data["text_difference"]  # old receipts including evidence_id stay byte-compatible
    return data


def public_text_case_ids(contract):
    """Eligibility, NOT permission: the caller must separately opt in each public id."""
    owners = {s.id for s in getattr(contract, "sources", ()) if s.origin == "owner"}
    trusted = owners | {s.id for s in getattr(contract, "sources", ())
                        if s.origin == "repo" and s.approved_by in owners}
    return frozenset(c.id for c in contract.cases if c.source_id in trusted and c.required
                     and c.kind == "change" and c.compare == "exact" and not getattr(c, "capture", ())
                     and (c.stdout is not None or c.stderr is not None))


def _hash(value):
    raw = json.dumps(value, allow_nan=False, ensure_ascii=True, sort_keys=True,
                     separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _binding(base, candidate, contract, env):
    cases = [{f: getattr(c, f) for f in (
        "id", "kind", "argv", "stdin", "stdout", "stderr", "exit_code",
        "compare", "required", "source_id")} for c in contract.cases]
    for case, row in zip(contract.cases, cases):
        if getattr(case, "capture", ()):
            row.update(capture=case.capture, allow_error=case.allow_error)
        if getattr(case, "guest_fuel_cap", None) is not None:
            row["guest_fuel_cap"] = case.guest_fuel_cap
    checks = (
        ("base", base.digest), ("candidate", candidate.digest),
        ("contract", contract.digest), ("fixtures", _hash(cases)),
        ("environment", env), ("verifier", ("cli-v2+capture/1" if any("capture" in r for r in cases) else "cli-v2") + ("+" + GUEST_FUEL_SCHEMA if any("guest_fuel_cap" in r for r in cases) else "")))
    obligations = tuple(getattr(contract, "change_obligations", ()))
    return checks + (("obligation_policy", _hash(["per-source/v1", obligations])),) if obligations else checks


@dataclass(frozen=True)
class ObligationEvidence:
    source_id: str
    required_case_ids: tuple
    original_fail_case_ids: tuple
    original_state: str
    candidate_state: str
    witness_case_id: str | None = None
    witness_facet: str | None = None


@dataclass(frozen=True)
class Verification:
    status: str
    verdict: str
    cases: tuple[CaseResult, ...]
    binding: tuple
    reason: str = ""
    obligations: tuple[ObligationEvidence, ...] = ()

    @property
    def first_difference(self):
        return next((c for c in self.cases if c.required and c.verdict == "FAIL"),
                    next((c for c in self.cases if c.required and c.verdict == "UNKNOWN"), None))

    def matches(self, base, candidate, contract, env):
        """Identity check only, not a substitute for fresh verification before delivery."""
        return self.binding == _binding(base, candidate, contract, env)

    def same_reference(self, other):
        """Check the required reference observations survived a fresh round.
        Excludes the candidate identity, which is allowed to change between rounds;
        the caller must separately check final candidate identity before export.
        """
        if not isinstance(other, Verification):
            return False
        def keys(v):
            fixed = {k: val for k,val in v.binding if k != "candidate"}
            rows = {c.id: c.reference_facets_digest for c in v.cases if c.required}
            return fixed, rows
        a, b = keys(self), keys(other)
        return bool(a[1]) and all(a[1].values()) and a == b

    def to_dict(self):
        rows = [_case_dict(c) for c in self.cases]
        for row in rows:
            row["unchecked_facets"] = [f for f in _FIELDS if f not in row["compared_facets"]]
        passed = {kind: sum(c.required and c.kind == kind and c.verdict == "PASS"
                            and bool(c.candidate_observation) for c in self.cases)
                  for kind in ("change", "preserve")}
        coverage = {"passing_required_candidate_cases": passed,
                    "preservation_evidence": ("listed cases only" if passed["preserve"]
                                              else "no passing required candidate preservation case"),
                    "scope": "only the listed inputs and compared facets; performance not measured"}
        if any(row.get("guest_fuel") for row in rows):
            coverage["scope"] = ("only listed inputs, compared facets and selected absolute whole guest-fuel samples; "
                                 "host time/CPU/memory and general performance not measured")
        if self.obligations:
            coverage["change_obligations"] = [asdict(o) for o in self.obligations]
        doc = {"status": self.status, "verdict": self.verdict, "reason": self.reason,
               "cases": rows, "binding": dict(self.binding), "coverage": coverage,
               "first_difference": _case_dict(self.first_difference) if self.first_difference else None}
        doc["evidence_id"] = _hash(doc)
        return doc


def _object(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("duplicate JSON object key")
    return ("object", tuple((k, _tag(v)) for k, v in pairs))


def _tag(value):
    if isinstance(value, list):
        return ("array", tuple(_tag(v) for v in value))
    if isinstance(value, tuple):
        return value
    return (type(value).__name__, value)  # True is not the number 1.


def _nonfinite(_):
    raise ValueError("nonfinite JSON number")


def _ordered(value):
    if not isinstance(value, bytes):
        raise ValueError("expected bytes")
    return _tag(json.loads(value.decode("utf-8"), object_pairs_hook=_object,
                           parse_float=Decimal, parse_int=Decimal, parse_constant=_nonfinite))


def _value(raw, facet, mode):
    if facet == "stdout" and mode == "ordered_json":
        return _ordered(raw)
    return raw


_JSON_ERRORS = (ValueError, RecursionError, InvalidOperation)
_FIELDS = ("exit_code", "stdout", "stderr")


def _short(value):
    if isinstance(value, bytes):
        return repr(value[:120]) + (" ... (truncated)" if len(value) > 120 else "")
    return repr(value)[:240]


def _valid_fuel_samples(samples, n):
    """Trusted worker result integrity, not an authenticated external receipt."""
    if type(samples) not in (list, tuple) or len(samples) != n:
        return False
    seen=set()
    for sample in samples:
        if type(sample) not in (list, tuple) or len(sample) != 6:
            return False
        request,rc,out,err,used,result=sample
        if (not all(type(x) is str and re.fullmatch("[0-9a-f]{64}",x) for x in (request,out,err,result))
                or request in seen or type(rc) is not int or not 0<=rc<=255
                or type(used) is not int or not 0<=used<=MAX_GUEST_FUEL
                or result!=_hash([request,rc,out,err,GUEST_FUEL_SCHEMA,used])):
            return False
        seen.add(request)
    return True


def _fuel_fingerprint(samples):
    return _hash([GUEST_FUEL_SCHEMA,samples])


def _native_fuel_runner(runner, env):
    # Do not accept a portable or other injected backend claiming a WASI label.
    from .engine import _DeadlineRunner
    from .execution import Observed
    from .package_acceptance import _PhaseObserved
    from .python_wasi import PythonWasiRunner
    from .function_wasi import PythonFunctionRunner
    from .package_wasi import PythonPackageRunner
    # Recognize only the actual bounded wrapper chain. Observations still
    # traverse the original deadline/counter wrappers; no generic unwrapping.
    backend=runner.runner if type(runner) is _DeadlineRunner else runner
    if type(backend) in (Observed,_PhaseObserved):
        backend=backend.runner
    return (type(backend) in (PythonWasiRunner,PythonFunctionRunner,PythonPackageRunner)
            and re.fullmatch("python-wasi:sha256:[0-9a-f]{64}",env) is not None
            and backend.environment==env)


def _take(runner, snap, case, env):
    cap=getattr(case,"guest_fuel_cap",None)
    if cap is not None and not _native_fuel_runner(runner,env):
        raise RunUnavailable("selected guest fuel requires the trusted native WASI profile")
    try:
        obs = runner.run(snap, case, env, fresh=True)
    except (RunUnavailable, TimeoutError, OSError) as exc:
        raise RunUnavailable(str(exc)[:240] or type(exc).__name__) from exc
    except Exception as exc:
        raise RunUnavailable("runner error: " + type(exc).__name__) from exc
    if not isinstance(obs, Observation) or type(obs.exit_code) is not int or not (
        isinstance(obs.stdout, bytes) and isinstance(obs.stderr, bytes)
    ):
        raise RunUnavailable("missing or malformed observation")
    if not 0 <= obs.exit_code <= 255:
        raise RunUnavailable("abnormal process termination (no ordinary exit status)")
    if len(obs.stdout) + len(obs.stderr) > 4 * 1024 * 1024:
        raise RunUnavailable("streams exceed independent comparator limit")
    if cap is not None:
        if (type(obs) is not FuelObservation or not _valid_fuel_samples(obs.samples,1)
                or tuple(obs.samples[0][1:4])!=(obs.exit_code,hashlib.sha256(obs.stdout).hexdigest(),
                                               hashlib.sha256(obs.stderr).hexdigest())):
            raise RunUnavailable("missing or malformed trusted guest fuel observation")
    elif isinstance(obs,FuelObservation):
        raise RunUnavailable("unexpected guest fuel observation")
    return obs


def _fingerprint(obs):
    if isinstance(obs,FuelObservation):
        return _fuel_fingerprint(obs.samples)
    return _hash([obs.exit_code, hashlib.sha256(obs.stdout).hexdigest(),
                  hashlib.sha256(obs.stderr).hexdigest()])


def _reference_key(case, obs, fields):
    def decimal_key(d):
        # Match Decimal numeric equality without rounding or expanding huge exponents.
        if not d:
            return "0"
        sign, digits, exp = d.as_tuple()
        text = "".join(map(str, digits))
        sig = text.rstrip("0")
        return [sign, sig, exp + len(text) - len(sig)]
    payload = []
    for f in fields:
        raw = getattr(obs, f)
        if f == "stdout" and case.compare == "ordered_json":
            try:
                canon = json.dumps(_ordered(raw), default=decimal_key, ensure_ascii=True,
                                   separators=(",", ":")).encode("ascii")
                payload.append((f, "json", hashlib.sha256(canon).hexdigest()))
                continue
            except _JSON_ERRORS:
                pass  # An ordinary pre-change CLI error often isn't JSON.
        payload.append((f, "exact", hashlib.sha256(raw).hexdigest() if isinstance(raw,bytes) else raw))
    return _hash([case.id, case.kind, payload])


def _repeat(runner, snap, case, env, fields):
    observations = [_take(runner, snap, case, env), _take(runner, snap, case, env)]
    ref=_consistent(observations,case,fields)
    if getattr(case,"guest_fuel_cap",None) is not None:
        samples=tuple(s for o in observations for s in o.samples)
        if not _valid_fuel_samples(samples,2):
            raise RunUnavailable("guest fuel replay identities disagree")
        return FuelObservation(ref.exit_code,ref.stdout,ref.stderr,samples)
    return ref


def _fuel_record(case,ref,got=None):
    cap=getattr(case,"guest_fuel_cap",None)
    return None if cap is None else {"cap":cap,"original_samples":ref.samples,
                                      "candidate_samples":got.samples if got is not None else ()}


def _fuel_exceeded(case,obs):
    return getattr(case,"guest_fuel_cap",None) is not None and any(
        sample[4]>case.guest_fuel_cap for sample in obs.samples)


def _consistent(observations, case, fields):
    for f in fields:
        a, b = [getattr(o, f) for o in observations]
        if a == b:
            continue
        try:
            if _value(a, f, case.compare) == _value(b, f, case.compare):
                continue
        except _JSON_ERRORS:
            pass
        raise RunUnavailable("replays disagree on " + f)
    return observations[0]


def _capture_fields(case):
    fields = getattr(case, "capture", ())
    if (case.kind != "preserve" or type(fields) is not tuple or not fields
            or len(fields) > len(_FIELDS) or any(f not in _FIELDS for f in fields)
            or len(set(fields)) != len(fields) or type(case.allow_error) is not bool
            or any(getattr(case, f) is not None for f in _FIELDS)):
        raise RunUnavailable("invalid capture case or conflicting expected value")
    return tuple(f for f in _FIELDS if f in fields)


def _base_status(obs, case, functions):
    if not functions:
        discriminator = obs.exit_code
        failed = discriminator != 0
    else:
        from . import _function_protocol as p
        if obs.exit_code != 0 or obs.stderr:
            raise RunUnavailable("malformed base function observation")
        try:
            inputs = p.check_input(p.strict(case.stdin.encode(), p.MAX_INPUT))
            result = p.check_output(p.strict(obs.stdout, p.MAX_RESULT), inputs=inputs)
        except (ValueError, RecursionError) as exc:
            raise RunUnavailable("malformed base function outcome") from exc
        discriminator = result.get("raises")  # None denotes an ordinary return
        failed = discriminator is not None
    if failed and not case.allow_error:
        raise RunUnavailable("base returned an error without explicit capture authorization")
    if failed and not functions and "exit_code" not in case.capture:
        raise RunUnavailable("capturing a base CLI error requires selecting exit_code")
    return discriminator


def _capture_original(runner, base, case, env, *, functions):
    fields = _capture_fields(case)
    if type(functions) is not bool or (functions and "stdout" not in fields):
        raise RunUnavailable("invalid capture execution profile or missing tagged stdout")
    pair = [_take(runner, base, case, env), _take(runner, base, case, env)]
    statuses = [_base_status(o, case, functions) for o in pair]
    if statuses[0] != statuses[1]:
        raise RunUnavailable("base replays disagree on return/error status")
    ref = _consistent(pair, case, fields)
    if "stdout" in fields and case.compare == "ordered_json":
        try:
            _ordered(ref.stdout)
        except _JSON_ERRORS as exc:
            raise RunUnavailable("captured baseline stdout is not valid ordered JSON") from exc
    key = _hash(["preservation-input-v1", base.digest, env, functions,
                 case.id, case.source_id, case.argv, case.stdin, case.compare, fields,
                 case.allow_error, statuses[0], _reference_key(case, ref, fields)])
    return ref, key, fields


def captured_key(runner, base, case, env, *, functions):
    """Capture only an explicitly selected stable observation. No candidate is run."""
    return _capture_original(runner, base, case, env, functions=functions)[1]


def _expected(case):
    result = {}
    for f in _FIELDS:
        v = getattr(case, f)
        if v is not None:
            if f == "exit_code":
                if type(v) is not int:
                    raise RunUnavailable("invalid expected exit_code")
            else:
                if not isinstance(v, str):
                    raise RunUnavailable("expected text for " + f)
                v = v.encode("utf-8")
            try:
                _value(v, f, case.compare)
            except _JSON_ERRORS as exc:
                raise RunUnavailable("invalid expectation for " + f) from exc
            result[f] = v
    return result


def _compare(case, observation, expected, *, public_text=False):
    checked = []
    for f, target in expected.items():
        checked.append(f)
        actual = getattr(observation, f)
        try:
            ok = _value(actual, f, case.compare) == _value(target, f, case.compare)
        except _JSON_ERRORS:
            ok = False
        if not ok:
            details = None
            if (public_text and case.required and case.kind == "change" and case.compare == "exact"
                and f in ("stdout","stderr") and not getattr(case, "capture", ())
                and getattr(case, f) is not None and getattr(case,f).encode("utf-8") == target):
                from .text_difference import first_difference
                details = first_difference(target, actual)
            return CaseResult(case.id, case.kind, case.required, "FAIL", f,
                              _short(target), _short(actual), compared_facets=tuple(checked),
                              observed_exit_code=observation.exit_code, text_difference=details)
    return CaseResult(case.id, case.kind, case.required, "PASS", compared_facets=tuple(checked),
                      observed_exit_code=observation.exit_code)


def _inputs(base, candidate, contract, env):
    if not all(isinstance(v, str) and v for v in
               (base.digest, candidate.digest, contract.digest, env)):
        return "missing snapshot, contract, or environment identity"
    if callable(getattr(contract, "next_question", None)):
        question = contract.next_question()
        if question:
            return question if getattr(contract, "change_obligations", ()) else "unresolved owner decision or missing hard acceptance"
    if hasattr(contract, "scope") and (
        set(base.files) != set(contract.read_paths) or base.editable != frozenset(contract.edit_paths)
    ):
        return "captured scope does not match the contract"
    if set(base.files) != set(candidate.files) or base.editable != candidate.editable:
        return "candidate changed the snapshot scope"
    if any(base.files[p] != candidate.files[p] for p in base.files if p not in base.editable):
        return "candidate changed a protected file"
    if any(base.files[p].mode != candidate.files[p].mode for p in base.files):
        return "candidate changed a protected file mode"
    from . import workspace
    try:
        workspace.enforce_regions(base,candidate,contract)
    except workspace.ScopeDenied as exc:
        return str(exc)
    if not contract.cases or not any(c.required for c in contract.cases):
        return "no required cases"
    if any(not c.id or type(c.required) is not bool for c in contract.cases):
        return "invalid case identity or required flag"
    if len({c.id for c in contract.cases}) != len(contract.cases):
        return "duplicate case ids"
    if any(c.kind not in {"change", "preserve"} or
           c.compare not in {"exact", "ordered_json"} for c in contract.cases):
        return "unknown case role or comparator"
    if not any(c.required and c.kind == "change" for c in contract.cases):
        return "no required change oracle"
    return ""


def _baseline_case(runner, base, c, env, *, public_text=False):
    if getattr(c, "capture", ()):
        pins = getattr(runner, "preservation_keys", None)
        if not isinstance(pins, Mapping) or not isinstance(pins.get(c.id), str):
            raise RunUnavailable("missing preservation receipt for selected case")
        ref, key, fields = _capture_original(runner, base, c, env,
                                             functions=getattr(runner, "preservation_functions", None))
        if key != pins[c.id]:
            raise RunUnavailable("fresh baseline does not match pinned preservation receipt")
        return ref, CaseResult(c.id, c.kind, c.required, "PASS", base_observation=_fingerprint(ref),
                               reference_facets_digest=_reference_key(c, ref, fields),
                               compared_facets=fields, observed_exit_code=ref.exit_code)
    e = _expected(c)
    if c.kind == "change" and not e:
        raise RunUnavailable("no expected change facets")
    ref = _repeat(runner, base, c, env, _FIELDS if c.kind == "preserve" else e)
    if c.kind == "preserve" and c.compare == "ordered_json":
        try:
            _ordered(ref.stdout)
        except _JSON_ERRORS as exc:
            raise RunUnavailable("baseline stdout is not valid ordered JSON") from exc
    row = _compare(c, ref, e, public_text=public_text)
    fuel=_fuel_record(c,ref)
    if _fuel_exceeded(c,ref):
        return None, replace(row,verdict="UNKNOWN",
            reason="original absolute guest fuel cap exceeded; owner expectation unresolved",
            expected=str(c.guest_fuel_cap),actual=str(max(s[4] for s in ref.samples)),
            base_observation=_fingerprint(ref),guest_fuel=fuel)
    if c.kind == "preserve" and row.verdict == "FAIL":
        raise RunUnavailable("baseline does not satisfy preservation expectation: " + row.reason)
    return ref, replace(row, base_observation=_fingerprint(ref),guest_fuel=fuel,
                        reference_facets_digest=_reference_key(c, ref, _FIELDS if c.kind == "preserve" else e))


def _measure_original(runner, base, case, env, *, public_text=False):
    try:
        return _baseline_case(runner, base, case, env, public_text=public_text)
    except RunUnavailable as exc:
        return None, CaseResult(case.id, case.kind, case.required, "UNKNOWN", str(exc))


def _coverage(contract, originals, candidates=()):
    """One observed failing case per distinct admitted obligation; not semantic proof."""
    obligations = getattr(contract, "change_obligations", ())
    if not obligations:
        return ()
    by_source = {s: [c for c in contract.cases
                     if c.required and c.kind == "change" and c.source_id == s] for s in obligations}
    # Contract admission already demands one distinct invocation per source;
    # do not infer independence from additional output fields on the same input.
    final = {row.id: row for row in candidates}
    reports = []
    for s, cases in by_source.items():
        ids = tuple(c.id for c in cases)
        obs = [originals[q][1] for q in ids if q in originals]
        failed = tuple(row.id for row in obs if row.verdict == "FAIL" and row.reference_facets_digest)
        chosen = next((row for row in obs if row.id in failed), None)
        state = ("demonstrated" if chosen else "unknown" if len(obs) != len(cases)
                 or any(row.verdict == "UNKNOWN" for row in obs) else "unproven")
        results = [final[q] for q in ids if q in final]
        measured = ("not_measured" if not results else "fail" if any(row.verdict == "FAIL" for row in results)
                    else "pass" if len(results) == len(cases) and
                    all(row.verdict == "PASS" and row.candidate_observation for row in results) else "unknown")
        reports.append(ObligationEvidence(s, ids, failed, state, measured,
                                          chosen.id if chosen else None, chosen.reason if chosen else None))
    return tuple(reports)


def _assess(base, candidate, contract, env, runner, final):
    binding = _binding(base, candidate, contract, env)
    problem = _inputs(base, candidate, contract, env)
    if problem:
        return Verification("unverified", "UNKNOWN", (), binding, problem,
                            _coverage(contract, {}))
    if any(getattr(c,"guest_fuel_cap",None) is not None for c in contract.cases):
        if not isinstance(contract,Contract) or not _native_fuel_runner(runner,env):
            return Verification("unverified","UNKNOWN",(),binding,
                                "selected guest fuel requires the trusted native WASI profile",
                                _coverage(contract,{}))
    # Omitted and non-native/private grading paths retain legacy reports.
    requested = getattr(runner, "public_text_cases", None)
    public = (public_text_case_ids(contract).intersection(requested)
              if type(requested) in (set, frozenset) and requested and env.startswith("python-wasi:sha256:")
              else frozenset())
    def measure(c):
        return _measure_original(runner, base, c, env, public_text=c.id in public)
    originals = {}
    if getattr(contract, "change_obligations", ()):
        # Freeze all observed original evidence before ever running a candidate.
        originals = {c.id: measure(c) for c in contract.cases}
        coverage = _coverage(contract, originals)
        problem = next((row for c in contract.cases for row in (originals[c.id][1],)
                        if c.required and row.verdict == "UNKNOWN"), None)
        if problem:
            return Verification("unverified", "UNKNOWN", tuple(v[1] for v in originals.values()), binding,
                                f"original measurement unavailable: {problem.id}: {problem.reason}", coverage)
        unproven = next((o for o in coverage if o.original_state != "demonstrated"), None)
        if unproven:
            question = (f"Which input and expected output or status demonstrate change "
                        f"'{unproven.source_id}' on the unchanged source?")
            return Verification("unverified", "UNKNOWN", tuple(v[1] for v in originals.values()),
                                binding, question, coverage)
    rows, bad_base, changed = [], False, False
    for c in contract.cases:
        ref, original = originals[c.id] if c.id in originals else measure(c)
        if ref is None:
            bad_base |= c.required
            rows.append(original)
            continue
        if c.kind == "change" and original.verdict == "FAIL" and c.required:
            changed = True
        if not final:
            rows.append(original)
            continue
        try:
            e = ({f: getattr(ref, f) for f in (_capture_fields(c) if getattr(c, "capture", ()) else _FIELDS)}
                 if c.kind == "preserve" else _expected(c))
            got = _repeat(runner, candidate, c, env, e)
            if getattr(c,"guest_fuel_cap",None) is not None and (
                    {s[0] for s in ref.samples}&{s[0] for s in got.samples}):
                raise RunUnavailable("guest fuel original/candidate replay identity reused")
            row=_compare(c,got,e,public_text=c.id in public)
            if row.verdict=="PASS" and _fuel_exceeded(c,got):
                row=replace(row,verdict="FAIL",reason="guest_fuel_cap",expected=str(c.guest_fuel_cap),
                            actual=str(max(s[4] for s in got.samples)))
            rows.append(replace(row,base_observation=_fingerprint(ref),
                                candidate_observation=_fingerprint(got),guest_fuel=_fuel_record(c,ref,got),
                                reference_facets_digest=original.reference_facets_digest))
        except RunUnavailable as exc:
            rows.append(CaseResult(c.id, c.kind, c.required, "UNKNOWN", str(exc),
                                   base_observation=original.base_observation,guest_fuel=original.guest_fuel,
                                   reference_facets_digest=original.reference_facets_digest))
    results = tuple(rows)
    coverage = _coverage(contract, originals, results if final else ())
    required = {r.verdict for r in rows if r.required}
    if not final:
        status = "unverified" if bad_base else ("needs_change" if changed else "already_satisfied")
        return Verification(status, {"unverified": "UNKNOWN", "needs_change": "FAIL",
                                     "already_satisfied": "PASS"}[status], results, binding, obligations=coverage)
    if "FAIL" in required:
        return Verification("no_verified_patch", "FAIL", results, binding, obligations=coverage)
    if "UNKNOWN" in required:
        return Verification("unverified", "UNKNOWN", results, binding, obligations=coverage)
    if changed and base.digest == candidate.digest:
        return Verification("unverified", "UNKNOWN", results, binding,
                            "same snapshot yielded different outcomes across replays", coverage)
    if not changed:
        return Verification("already_satisfied", "PASS", results, binding,
                            "base met the specified change; no patch warranted", coverage)
    return Verification("observed_checks_passed", "PASS", results, binding, obligations=coverage)


def baseline(base, contract, env, runner):
    return _assess(base, base, contract, env, runner, False)


def verify(base, candidate, contract, env, runner):
    """Always re-observe both snapshots; does not reuse a search-round result."""
    return _assess(base, candidate, contract, env, runner, True)


def paired_budget(pairs, max_ratio, *, planned_pairs):
    """For one workload only. Supply preplanned independent randomized fresh-process
    blocks, (baseline seconds, candidate seconds). No sequential peeking or imputations.
    Exact distribution-free two-sided >=95% CI for the population median paired ratio
    using binomial order statistics. Inner loops are not independent pairs.
    Measurement, independence, and isolation must be assured by the caller.
    """
    if max_ratio is None:
        return {"verdict": "UNKNOWN", "reason": "no performance budget specified"}
    if (not isinstance(pairs, (list, tuple)) or type(planned_pairs) is not int or not 6 <= planned_pairs <= 1000
            or len(pairs) != planned_pairs):
        return {"verdict": "UNKNOWN", "reason": "insufficient or incomplete planned pairs"}
    def valid(x):
        try:
            return type(x) in (float, int) and math.isfinite(x) and x > 0
        except OverflowError:
            return False
    if not valid(max_ratio):
        return {"verdict": "UNKNOWN", "reason": "invalid budget ratio"}
    ratios = []
    for pair in pairs:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not all(map(valid, pair)):
            return {"verdict": "UNKNOWN", "reason": "invalid sample"}
        r = pair[1] / pair[0]
        if not valid(r):
            return {"verdict": "UNKNOWN", "reason": "invalid measured ratio"}
        ratios.append(r)
    n = len(ratios)
    ratios.sort()
    tail = 0
    k = 0
    while 40 * (tail + math.comb(n, k)) <= 2**n:
        tail += math.comb(n, k)
        k += 1
    # E.g., n=6 -> [min, max]. k counts how many order statistics can bound a tail.
    low, high = ratios[k - 1], ratios[n - k]
    verdict = "PASS" if high <= max_ratio else ("FAIL" if low > max_ratio else "UNKNOWN")
    median = statistics.median(ratios)
    if math.isinf(median):
        # Positive finite ratios can overflow only in an even midpoint sum.
        # Both middle values are then large enough to halve exactly. Leave
        # ordinary and subnormal rounding on the existing median path.
        median = ratios[n // 2 - 1] / 2 + ratios[n // 2] / 2
    return {"verdict": verdict, "workload_median_ratio": median,
            "interval": [low, high], "max_ratio": max_ratio, "pairs": n}
