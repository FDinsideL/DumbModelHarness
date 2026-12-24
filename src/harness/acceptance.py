"""Opt-in independent final acceptance for the qualified direct Python WASI CLI.

Owner pins a separate ordinary Contract; it is never supplied to the actor.
Finite observed acceptance is not a claim of complete intent or arbitrary code
security. This trusted host module does not execute a project itself.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import platform
import sys
import time

from .contract import load_contract
from . import delivery, engine, execution, verify, workspace


SCHEMA = "independent-final-acceptance-v1"
PROFILE = "direct-python-wasi"
MAX_PRIVATE_OBSERVATIONS = 48


def _require_identity_platform():
    if sys.platform != "linux":
        raise AdmissionError("native_identity_platform_unsupported: requires Linux; native execution held")


def expected_environment():
    """Predict the exact qualified direct runner identity without a guest.

    The worker's trusted fixed constants are used here, not data from the
    owner's chosen runtime directory. Live startup independently verifies the
    pinned runtime archive bytes and must report this exact identity.
    """
    _require_identity_platform()
    from . import python_wasi as host
    from . import _python_wasi_worker as worker
    if Path(worker.__file__).resolve() != host.WORKER.resolve():
        raise AdmissionError("independent_acceptance_runtime_profile_changed")
    identity = [[x[2] for x in worker.ASSETS], worker.FUEL,
                worker.MEM, worker.STREAM,
                "source+stdlib:RO/no network/slotted argv/explicit stdin"]
    return "python-wasi:sha256:" + host._h(host._wire([
        host.PROFILE, host._h(Path(host.__file__).read_bytes()),
        host._h(host.WORKER.read_bytes()), host._h(host.WORKER.read_bytes()),
        identity, sys.implementation.name, list(sys.version_info[:3]),
        platform.system(), platform.release(), platform.machine(),
        platform.libc_ver(), host.INIT_WALL, host.CASE_WALL]))


def admission_digest(base, public, private):
    """Bind exact original, both contracts and current qualified runtime identity."""
    payload = {"schema": SCHEMA, "profile": PROFILE, "base": base.digest,
               "public": public.digest, "private": private.digest,
               "environment": expected_environment()}
    return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()


class AdmissionError(ValueError):
    """Private validation deliberately never includes case IDs, text or paths."""


@dataclass(frozen=True)
class Approval:
    path: Path
    pin: str
    private: object
    base_digest: str
    public_digest: str
    environment: str

    @property
    def unresolved(self):
        return bool(self.private.next_question())

    def current(self, base, public):
        """Re-read the exact owner contract without forwarding its contents."""
        try:
            current = load_contract(self.path)
            return (base.digest == self.base_digest and public.digest == self.public_digest
                    and current.digest == self.private.digest
                    and expected_environment() == self.environment
                    and admission_digest(base, public, current) == self.pin)
        except (OSError, UnicodeError, ValueError):
            return False


def _validate(base, public, private, pin):
    workspace.enforce_regions(base,base,public)
    workspace.enforce_regions(base,base,private)
    if (type(pin) is not str or len(pin) != 64 or
            any(k not in "0123456789abcdef" for k in pin) or
            admission_digest(base, public, private) != pin):
        raise AdmissionError("independent_acceptance_approval_mismatch")
    if (private.intent != public.intent or private.scope != public.scope or
            set(base.files) != set(public.read_paths)
            or base.editable != frozenset(public.edit_paths)):
        raise AdmissionError("independent_acceptance_scope_or_intent_mismatch")
    if not 2 <= len(private.cases) <= 8:
        raise AdmissionError("independent_acceptance_requires_2_to_8_cases")
    if (not all(c.required and not c.capture for c in private.cases) or
            {c.kind for c in private.cases} != {"change", "preserve"}):
        raise AdmissionError("independent_acceptance_requires_change_and_preserve")
    # Native Contract validates owner/approved repo source identities. For the
    # independent roster require explicit trusted expectations, not run/model
    # suggestions, even for preserve cases. Both ordinary status and stdout or
    # stderr must be explicit. The verifier still preserves all established
    # ordinary facets when no capture selection is made.
    sources = {s.id: s for s in private.sources}
    for c in private.cases:
        s = sources[c.source_id]
        if (not (s.origin == "owner" or (s.origin == "repo" and s.approved_by is not None))
                or c.exit_code is None or (c.stdout is None and c.stderr is None)):
            raise AdmissionError("independent_acceptance_requires_explicit_owner_evidence")
    ids = {c.id for c in public.cases}
    seen = {(c.argv, c.stdin) for c in public.cases}
    for c in private.cases:
        key = (c.argv, c.stdin)
        if c.id in ids or key in seen:
            raise AdmissionError("independent_acceptance_cases_must_be_distinct")
        ids.add(c.id)
        seen.add(key)
    # This initial feature uses only the existing direct-script contract
    # profile; no dynamic runner or function/package mapping extensions.
    execution.validate_profile(base, public, functions=False)
    execution.validate_profile(base, private, functions=False)


def admit(path, pin, base, public):
    """Validate all private data before opening the runner or calling a model."""
    try:
        private = load_contract(path)
        _validate(base, public, private, pin)
        return Approval(Path(path).absolute(), pin, private, base.digest, public.digest,
                        expected_environment())
    except AdmissionError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError, KeyError):
        raise AdmissionError("independent_acceptance_invalid_contract_or_profile") from None


def _public_counters(result):
    """Copy only bounded, typed public counters, no untrusted object or text."""
    safe = {}
    if type(result) is not dict:
        return safe
    for k in ("calls", "reserved_tokens"):
        v = result.get(k)
        if type(v) is int and 0 <= v:
            safe[k] = v
    e = result.get("execution")
    if type(e) is dict:
        attempts, observations = e.get("attempts"), e.get("observations")
        if (type(attempts) is int and type(observations) is int
                and 0 <= observations <= attempts <= 144
                and e.get("backend") == "python-wasi"):
            safe["execution"] = {"backend": "python-wasi", "attempts": attempts,
                                 "observations": observations}
    return safe


class Gate:
    """Trusted host only; no private case is offered to engine.run or its model."""
    def __init__(self, approval, base, public, environment, backend, deadline):
        if (not isinstance(environment,str) or not environment.startswith("python-wasi:sha256:")
                or len(environment)!=len("python-wasi:sha256:")+64
                or any(ch not in "0123456789abcdef" for ch in environment[-64:])
                or environment != approval.environment
                or environment != expected_environment()
                or getattr(backend,"environment",None)!=environment):
            raise AdmissionError("independent_acceptance_runtime_identity_mismatch")
        self.approval, self.base, self.public = approval, base, public
        self.environment, self.deadline = environment, deadline
        self.runner = execution.Observed(backend, deadline,
                                         max_invocations=MAX_PRIVATE_OBSERVATIONS)
        self.reference = None

    def _summary(self, state, **extra):
        return {"schema": SCHEMA, "status": state, "profile": PROFILE,
                "approval": self.approval.pin,
                "base": self.base.digest, "public_contract": self.public.digest,
                "private_contract": self.approval.private.digest,
                "environment": self.environment,
                "required_private_cases": len(self.approval.private.cases),
                "execution": self.runner.summary(),
                "coverage": "only separately authorized measured cases and ordinary facets",
                **extra}

    def blocked(self, reason, status="unverified", result=None, *,
                acceptance_state=None, aggregate=None):
        # Build failure from authoritative identities; never trust arbitrary
        # public report fields, diagnostic patches, repair frames or witnesses.
        failed = engine._answer(status, reason, self.base, self.public,
                                self.environment)
        failed["current_verified_result"] = False
        failed.update(_public_counters(result))
        failed["acceptance"] = self._summary(acceptance_state or status,
            **({"outcomes": aggregate} if aggregate is not None else {}))
        return failed

    def _aggregate(self, private_report, candidate):
        """Only count enum outcomes of the actual fully bound verifier rows."""
        try:
            proof = dict(private_report["verification"])
            evidence_id = proof.pop("evidence_id")
            c = self.approval.private
            if (verify._hash(proof) != evidence_id or
                    proof["binding"] != dict(verify._binding(
                        self.base, candidate, c, self.environment))):
                return None
            rows = proof["cases"]
            if len(rows) != len(c.cases):
                return None
            out = {"passed": 0, "failed": 0, "unavailable": 0,
                   "total": len(c.cases)}
            for row, case in zip(rows, c.cases):
                if row["id"] != case.id or row["kind"] != case.kind or row["required"] is not True:
                    return None
                verdict = row["verdict"]
                field = {"PASS": "passed", "FAIL": "failed", "UNKNOWN": "unavailable"}[verdict]
                if verdict in ("PASS", "FAIL") and not row.get("candidate_observation"):
                    return None
                out[field] += 1
            return out
        except (KeyError, TypeError, ValueError, AttributeError):
            return None

    def preflight(self):
        """Require stable old-red change and valid old preservation before actor."""
        if self.approval.unresolved:
            return self.blocked("independent_acceptance_owner_decision_required",
                                "needs_decision")
        if (time.monotonic() >= self.deadline or
                not self.approval.current(self.base, self.public)):
            return self.blocked("independent_acceptance_stale_or_deadline")
        try:
            ref = verify.baseline(self.base, self.approval.private,
                                  self.environment, self.runner)
        except Exception:
            # Private exception/error details may contain fixture text. Never
            # expose them through a caller-facing report or actor feedback.
            return self.blocked("independent_acceptance_baseline_unavailable")
        if (time.monotonic() >= self.deadline or ref.status != "needs_change" or
                not self.approval.current(self.base, self.public)):
            return self.blocked("independent_acceptance_baseline_not_demonstrated")
        self.reference = ref
        return None

    def finish(self, public_result, *, preservation_pin=None):
        """Only a live exact candidate with both proofs may retain a patch."""
        if self.reference is None:
            return self.blocked("independent_acceptance_not_preflighted", result=public_result)
        # No private execution or hidden hints for ordinary public failures.
        if public_result.get("status") == "already_satisfied":
            return self.blocked("public_change_not_demonstrated_for_independent_acceptance",
                                "needs_decision", public_result)
        if public_result.get("status") != "observed_checks_passed":
            state = public_result.get("status")
            if state not in ("no_verified_patch", "unverified", "needs_decision",
                             "repairable_proposal"):
                state = "unverified"
            return self.blocked("public_checks_incomplete_for_independent_acceptance",
                                state, public_result,
                                acceptance_state="not_evaluated_public_incomplete")
        safe = delivery.validate_delivery(public_result, self.base, self.public,
                                           self.environment, preservation_pin=preservation_pin)
        if (safe.get("status") != "observed_checks_passed" or
                time.monotonic() >= self.deadline or
                not self.approval.current(self.base, self.public)):
            return self.blocked("independent_acceptance_public_binding_or_deadline", result=safe)
        try:
            patch = safe["patch"]
            candidate = workspace.apply_patch(self.base, patch)
            if candidate.digest != safe["candidate"]:
                return self.blocked("independent_acceptance_candidate_binding", result=safe)
            # Reuse the normal delivered-patch replay and fresh verifier. This
            # intermediate private report exists only in trusted host memory.
            report = engine._final(self.base, candidate, self.approval.private,
                                   self.environment, self.runner, patch, self.reference)
            report["execution"] = self.runner.summary()
            private = delivery.validate_delivery(report, self.base, self.approval.private,
                                                 self.environment)
            if (time.monotonic() >= self.deadline or
                    not self.approval.current(self.base, self.public)):
                return self.blocked("independent_acceptance_stale_or_deadline", result=safe)
            state = private.get("status")
            aggregate = self._aggregate(private, candidate)
            if state == "no_verified_patch":
                return self.blocked("independent_acceptance_failed", "no_verified_patch",
                                    safe, aggregate=aggregate)
            if state != "observed_checks_passed":
                return self.blocked("independent_acceptance_unavailable", result=safe,
                                    aggregate=aggregate)
            if aggregate != {"passed": len(self.approval.private.cases),
                             "failed": 0, "unavailable": 0,
                             "total": len(self.approval.private.cases)}:
                return self.blocked("independent_acceptance_outcome_binding", result=safe)
            if (private["candidate"] != candidate.digest or private["patch"] != patch or
                    private["patch_sha256"] != safe["patch_sha256"]):
                return self.blocked("independent_acceptance_candidate_binding", result=safe)
            proof = private["verification"]
            summary = self._summary("observed_checks_passed",
                                    candidate=candidate.digest,
                                    patch_sha256=private["patch_sha256"],
                                    evidence_id=proof["evidence_id"], outcomes=aggregate,
                                    passing_required_candidate_cases=proof["coverage"][
                                        "passing_required_candidate_cases"])
            return {**safe, "acceptance": summary}
        except Exception:
            return self.blocked("independent_acceptance_unavailable", result=safe)
