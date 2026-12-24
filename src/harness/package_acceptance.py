"""Independent final acceptance for explicit native flat-package calls only.

The owner pins each separate contract environment. No package/runtime permission
is expanded, and only the public phase can ever invoke an actor.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import platform
import sys
import time

from . import acceptance, delivery, engine, execution, package_wasi, verify, workspace
from . import _function_protocol as protocol
from . import python_wasi as host
from .contract import load_contract


SCHEMA = "independent-final-acceptance-v2"
PROFILE = "native-flat-package-function-json"


@dataclass(frozen=True)
class Environments:
    common: str
    public: str
    private: str


def expected_environments(public, private):
    """Predict exact existing package runner identities, without starting workers."""
    acceptance._require_identity_platform()
    from . import _python_wasi_worker as worker
    if Path(worker.__file__).resolve() != host.WORKER.resolve():
        raise acceptance.AdmissionError("package_acceptance_runtime_profile_changed")
    selected = package_wasi.DIR / "_package_wasi_worker.py"
    identity = [[x[2] for x in worker.ASSETS], worker.FUEL,
                worker.MEM, worker.STREAM,
                "source+stdlib:RO/no network/slotted argv/explicit stdin"]
    common = "python-wasi:sha256:" + host._h(host._wire([
        host.PROFILE, host._h(Path(host.__file__).read_bytes()),
        host._h(host.WORKER.read_bytes()), host._h(selected.read_bytes()), identity,
        sys.implementation.name, list(sys.version_info[:3]), platform.system(),
        platform.release(), platform.machine(), platform.libc_ver(),
        host.INIT_WALL, host.CASE_WALL]))
    adapter = [host._h((package_wasi.DIR / name).read_bytes()) for name in
               ("package_wasi.py", "_package_protocol.py", "_function_protocol.py",
                "_function_wasi_worker.py")]

    def for_contract(c):
        cases = package_wasi._mapping(c)
        return "python-wasi:sha256:" + host._h(host._wire([
            common, protocol.observation_profile(c.cases, package_wasi.PROFILE), c.digest, sorted(cases.items()),
            tuple(sorted(c.read_paths)), *adapter]))
    return Environments(common, for_contract(public), for_contract(private))


def admission_digest(base, public, private):
    env = expected_environments(public, private)
    payload = {"schema": SCHEMA, "profile": PROFILE, "base": base.digest,
               "public": public.digest, "private": private.digest,
               "common_environment": env.common, "public_environment": env.public,
               "private_environment": env.private}
    return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Approval:
    path: Path
    pin: str
    private: object
    base_digest: str
    public_digest: str
    environments: Environments

    @property
    def unresolved(self):
        return bool(self.private.next_question())

    def current(self, base, public):
        try:
            current = load_contract(self.path)
            _validate(base, public, current, self.pin)
            return (base.digest == self.base_digest and public.digest == self.public_digest
                    and current.digest == self.private.digest
                    and expected_environments(public, current) == self.environments
                    and admission_digest(base, public, current) == self.pin)
        except Exception:
            # A private malformed contract, mapping or environment must not
            # supply its path, text, symbols or exception details to the caller.
            return False

    def final_summary_matches(self, summary, public_env):
        return (type(summary) is dict and summary.get("schema") == SCHEMA
                and summary.get("profile") == PROFILE
                and summary.get("environment") == public_env == self.environments.public
                and summary.get("private_environment") == self.environments.private
                and summary.get("common_environment") == self.environments.common)


def _invocation(c):
    # Decode under the actual bounded function ABI. Treat different object-key
    # orders as the same input conservatively (even when a function sees order).
    data = protocol.check_input(protocol.strict(c.stdin.encode(), protocol.MAX_INPUT))
    return (c.argv[1], c.argv[2],
            json.dumps(protocol.invocation(data), sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False))


def _validate(base, public, private, pin):
    workspace.enforce_regions(base,base,public)
    workspace.enforce_regions(base,base,private)
    package_wasi.validate_package_profile(base, public)
    package_wasi.validate_package_profile(base, private)
    if private.intent != public.intent or private.scope != public.scope:
        raise acceptance.AdmissionError("package_acceptance_scope_or_intent_mismatch")
    if (type(pin) is not str or len(pin) != 64 or
            any(ch not in "0123456789abcdef" for ch in pin)
            or admission_digest(base, public, private) != pin):
        raise acceptance.AdmissionError("package_acceptance_approval_mismatch")
    if not all(c.required and not c.capture for c in private.cases):
        raise acceptance.AdmissionError("package_acceptance_requires_explicit_private_cases")
    # _mapping validates origin, 2..8 cases, both required change/preserve,
    # bounded input and tagged expected output. Require explicit private
    # exit and ordinary output even for preserve cases.
    if any(c.exit_code != 0 or c.stdout is None for c in private.cases):
        raise acceptance.AdmissionError("package_acceptance_requires_explicit_private_evidence")
    ids = {c.id for c in public.cases}
    seen = {_invocation(c) for c in public.cases}
    for c in private.cases:
        key = _invocation(c)
        if c.id in ids or key in seen:
            raise acceptance.AdmissionError("package_acceptance_cases_must_be_distinct")
        ids.add(c.id)
        seen.add(key)


def admit(path, pin, base, public):
    """Validate both ordinary contracts and exact owner approval before any worker."""
    try:
        private = load_contract(path)
        _validate(base, public, private, pin)
        return Approval(Path(path).absolute(), pin, private, base.digest,
                        public.digest, expected_environments(public, private))
    except acceptance.AdmissionError:
        raise
    except Exception:
        raise acceptance.AdmissionError("package_acceptance_invalid_contract_or_profile") from None


class _PhaseObserved(execution.Observed):
    """One live runner, with ordinary per-case and clean shutdown time reserved."""
    def __init__(self, runner, end, *, limit, previous=None):
        self.end = end
        super().__init__(runner, end - host.CASE_WALL, max_invocations=limit)
        if previous is not None:
            self.attempts, self.completed = previous.attempts, previous.completed

    def run(self, snapshot, case, env, *, fresh):
        if time.monotonic() + host.CASE_WALL >= self.deadline:
            raise verify.RunUnavailable("package acceptance phase deadline")
        return super().run(snapshot, case, env, fresh=fresh)


class Gate:
    """Trusted sequential host gate; public callback receives only public runner.

    Private verifier reports remain local. Reopening the same pinned private
    environment keeps the original reference and aggregate physical case counts.
    """
    def __init__(self, approval, base, public, runtime_dir, deadline, still_current):
        self.approval, self.base, self.public = approval, base, public
        self.runtime_dir, self.deadline = runtime_dir, min(deadline, time.monotonic() + 150)
        self.still_current = still_current
        self.public_environment = approval.environments.public
        # The reused private aggregate verifier binds precisely this identity.
        self.environment = approval.environments.private
        self.runner = None
        self.reference = None
        self.public_result = None
        self.public_runner = None
        self.used = False
        self.contexts_started = 0
        self.contexts_closed = 0

    def _current(self):
        try:
            return (time.monotonic() < self.deadline
                    and self.approval.current(self.base, self.public)
                    and bool(self.still_current()))
        except Exception:
            return False

    def _start(self):
        # No new longer startup allowance and no concurrent live workers. The
        # existing host has a fixed 60s startup bound and 5s shutdown bound.
        if (not self._current() or
                time.monotonic() + host.INIT_WALL + host.CASE_WALL >= self.deadline):
            raise verify.RunUnavailable("package acceptance startup budget")

    @contextmanager
    def _opened(self, contract):
        self._start()
        backend = package_wasi.PythonPackageRunner(self.runtime_dir, contract)
        try:
            with backend as live:
                self.contexts_started += 1
                yield live
            self.contexts_closed += 1
        except BaseException:
            # In particular, a package __enter__ may fail after the base
            # worker started but before the outer mapping identity is bound.
            backend.close()
            raise

    def _summary(self, status, **extra):
        private = (self.runner.summary() if self.runner is not None else
                   {"backend": "python-wasi", "attempts": 0, "observations": 0,
                    "fresh_instance_per_case": True,
                    "platform_scope": "pinned WASIp1 Python, not host Python",
                    "checkout_mounted": False})
        return {"schema": SCHEMA, "status": status, "profile": PROFILE,
                "approval": self.approval.pin, "base": self.base.digest,
                "public_contract": self.public.digest,
                "private_contract": self.approval.private.digest,
                "environment": self.public_environment,
                "private_environment": self.environment,
                "common_environment": self.approval.environments.common,
                "required_private_cases": len(self.approval.private.cases),
                "execution": private, "runner_contexts_started": self.contexts_started,
                "runner_contexts_closed": self.contexts_closed,
                "coverage": "only separately authorized measured cases and ordinary facets",
                **extra}

    def blocked(self, reason, status="unverified", *, acceptance_state=None, aggregate=None):
        result = engine._answer(status, reason, self.base, self.public, self.public_environment)
        result["current_verified_result"] = False
        result.update(acceptance._public_counters(self.public_result))
        if self.public_runner is not None and "execution" not in result:
            result.update(acceptance._public_counters({"execution": self.public_runner.summary()}))
        result["acceptance"] = self._summary(acceptance_state or status,
            **({"outcomes": aggregate} if aggregate is not None else {}))
        return result

    def _private_phase(self, measure):
        with self._opened(self.approval.private) as backend:
            if backend.environment != self.environment or not self._current():
                raise verify.RunUnavailable("package acceptance private runtime or identity mismatch")
            self.runner = _PhaseObserved(backend, self.deadline,
                limit=acceptance.MAX_PRIVATE_OBSERVATIONS, previous=self.runner)
            result = measure(self.runner)
        # Context exit must confirm normal worker shutdown before we advance.
        if not self._current():
            raise verify.RunUnavailable("package acceptance changed or deadline")
        return result

    def _private_baseline(self, runner):
        return verify.baseline(self.base, self.approval.private, self.environment, runner)

    def _public_phase(self, action):
        # Reserve the last complete private startup and close; when that is
        # impossible after ordinary public startup, stop before any actor call.
        end = self.deadline - host.INIT_WALL - host.CASE_WALL
        with self._opened(self.public) as backend:
            if (backend.environment != self.public_environment or not self._current()
                    or time.monotonic() + 2 * host.CASE_WALL >= end):
                raise verify.RunUnavailable("package acceptance public runtime or budget mismatch")
            public_runner = _PhaseObserved(backend, end, limit=144)
            self.public_runner = public_runner
            result = dict(action(public_runner, self.public_environment, public_runner.deadline))
            # Native public counts and profile binding are set by this trusted
            # host, not by the actor and not by any private result.
            report = public_runner.summary()
            report.update(profile=protocol.observation_profile(self.public.cases,"package-function-json"),
                          original_files={p:f.digest for p,f in self.base.files.items()},
                          symbols={c.id:c.argv[2] for c in self.public.cases})
            result["execution"] = report
            self.public_result = result
        if not self._current() or time.monotonic() >= end:
            raise verify.RunUnavailable("package acceptance public phase expired")
        return result

    def execute(self, public_action, *, preservation_pin=None):
        # All error outcomes use fixed reasons, never private exceptions,
        # fixture text, stderr, raw candidate observations or repair frames.
        if self.used:
            return self.blocked("package_acceptance_single_use_required")
        self.used = True
        if self.public.next_question() or self.approval.unresolved:
            return self.blocked("package_acceptance_owner_decision_required", "needs_decision")
        if reason := host.execution_hold_reason():
            return self.blocked(reason)
        try:
            self.reference = self._private_phase(self._private_baseline)
            if self.reference.status != "needs_change":
                return self.blocked("package_acceptance_baseline_not_demonstrated")
        except Exception:
            return self.blocked("package_acceptance_private_baseline_unavailable")
        try:
            public = self._public_phase(public_action)
        except Exception:
            return self.blocked("package_acceptance_public_unavailable")
        if public.get("status") == "already_satisfied":
            return self.blocked("public_change_not_demonstrated_for_package_acceptance", "needs_decision")
        if public.get("status") != "observed_checks_passed":
            state = public.get("status")
            if state not in ("no_verified_patch", "unverified", "needs_decision", "repairable_proposal"):
                state = "unverified"
            return self.blocked("public_checks_incomplete_for_package_acceptance", state,
                                acceptance_state="not_evaluated_public_incomplete")
        try:
            safe = delivery.validate_delivery(public, self.base, self.public, self.public_environment,
                                               preservation_pin=preservation_pin)
        except Exception:
            return self.blocked("package_acceptance_public_binding_or_deadline")
        if safe.get("status") != "observed_checks_passed" or not self._current():
            return self.blocked("package_acceptance_public_binding_or_deadline")
        try:
            patch = safe["patch"]
            candidate = workspace.apply_patch(self.base, patch)
            if candidate.digest != safe["candidate"]:
                return self.blocked("package_acceptance_candidate_binding")
            inverse = workspace.patch(candidate, self.base)
            if workspace.apply_patch(candidate, inverse).digest != self.base.digest:
                return self.blocked("package_acceptance_rollback_binding")

            def final(runner):
                report = engine._final(self.base, candidate, self.approval.private,
                    self.environment, runner, patch, self.reference)
                report["execution"] = runner.summary()
                return delivery.validate_delivery(report, self.base, self.approval.private,
                                                    self.environment)
            private = self._private_phase(final)
            aggregate = acceptance.Gate._aggregate(self, private, candidate)
            if private.get("status") == "no_verified_patch":
                return self.blocked("package_acceptance_failed", "no_verified_patch", aggregate=aggregate)
            if private.get("status") != "observed_checks_passed":
                return self.blocked("package_acceptance_unavailable", aggregate=aggregate)
            n = len(self.approval.private.cases)
            if (aggregate != {"passed": n, "failed": 0, "unavailable": 0, "total": n}
                    or private.get("candidate") != candidate.digest
                    or private.get("patch") != patch
                    or private.get("patch_sha256") != safe["patch_sha256"]
                    or self.contexts_started != 3 or self.contexts_closed != 3
                    or not self._current()):
                return self.blocked("package_acceptance_final_binding")
            proof = private["verification"]
            summary = self._summary("observed_checks_passed", candidate=candidate.digest,
                patch_sha256=private["patch_sha256"], inverse_sha256=sha256(inverse.encode()).hexdigest(),
                evidence_id=proof["evidence_id"], outcomes=aggregate,
                passing_required_candidate_cases=proof["coverage"]["passing_required_candidate_cases"])
            return {**safe, "acceptance": summary}
        except Exception:
            return self.blocked("package_acceptance_private_final_unavailable")
