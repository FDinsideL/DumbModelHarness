"""Opt-in contract profile. The backend, not this counter, isolates each guest."""
import re
import time

from .verify import RunUnavailable, Observation


def validate_profile(base, contract, *, functions=False):
    from . import workspace
    workspace.enforce_regions(base,base,contract)
    paths = tuple(base.files)
    if len(paths) != 1 or base.editable != frozenset(paths):
        raise ValueError("python-wasi requires exactly one editable captured .py file")
    if not functions and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,90}\.py", paths[0]):
        raise ValueError("python-wasi requires one editable ASCII .py script at project root")
    if not functions and (set(paths) != set(contract.read_paths) or
                          base.editable != frozenset(contract.edit_paths)):
        raise ValueError("python-wasi captured scope must match owner read and edit paths")
    if not (2 <= len(contract.cases) <= 8):
        raise ValueError("python-wasi needs 2..8 cases, including a required change and preservation case")
    required = [c for c in contract.cases if c.required]
    if {c.kind for c in required} != {"change", "preserve"}:
        raise ValueError("python-wasi requires both change and preservation evidence")
    for c in contract.cases:
        if c.argv[:2] != ("python", paths[0]):
            raise ValueError("python-wasi accepts only the single captured script")
        if c.required and c.kind == "change" and (
                c.exit_code is None or (c.stdout is None and c.stderr is None)):
            raise ValueError("required change needs an explicit exit code and at least one expected stream")
        if c.exit_code is not None and not 0 <= c.exit_code <= 255:
            raise ValueError("expected exit code must be an ordinary status 0..255")
    if functions:
        from .function_wasi import validate_function_profile
        validate_function_profile(base,contract)


class Observed:
    """Count real, ordinary completed observations; never infer them from case count."""
    def __init__(self, runner, deadline, max_invocations=144):
        self.runner, self.deadline = runner, deadline
        self.limit = max_invocations
        self.attempts = self.completed = 0

    def run(self, snapshot, case, env, *, fresh):
        if fresh is not True or self.attempts >= self.limit or time.monotonic() >= self.deadline:
            raise RunUnavailable("python-wasi measurement cap or deadline reached")
        self.attempts += 1
        result = self.runner.run(snapshot, case, env, fresh=True)
        if time.monotonic() >= self.deadline:
            raise RunUnavailable("python-wasi measurement exceeded deadline")
        if (not isinstance(result, Observation) or type(result.exit_code) is not int
            or not 0 <= result.exit_code <= 255 or type(result.stdout) is not bytes
            or type(result.stderr) is not bytes):
            raise RunUnavailable("python-wasi did not provide a complete ordinary observation")
        self.completed += 1
        return result

    def summary(self):
        return {"backend":"python-wasi", "attempts":self.attempts, "observations":self.completed,
                "fresh_instance_per_case":True, "platform_scope":"pinned WASIp1 Python, not host Python",
                "checkout_mounted":False}
