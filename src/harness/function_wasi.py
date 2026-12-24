"""Opt-in bounded calls to owner-declared public Python functions under a WASI-only profile."""
import base64
import hashlib
from pathlib import Path
from types import MappingProxyType

from . import _function_protocol as protocol
from .python_wasi import PythonWasiRunner, MAX_SOURCE, _wire
from .verify import RunUnavailable

DIR=Path(__file__).resolve().parent
PROFILE="public-function-json/exact-attribute-error-v2"

def _mapping(contract):
    if len(contract.read_paths)!=1 or len(contract.edit_paths)!=1 or contract.read_paths!=contract.edit_paths:
        raise RunUnavailable("function profile requires exactly one selected editable Python module")
    path=contract.read_paths[0]
    if not protocol.source_path(path):
        raise RunUnavailable("function source must be a canonical relative path such as pkg/module.py")
    entries={}
    authorized={s.id for s in contract.sources if s.origin=="owner" or (s.origin=="repo" and s.approved_by)}
    for c in contract.cases:
        if c.source_id not in authorized:
            raise RunUnavailable("each function invocation must have an owner-authorized source")
        if (len(c.argv)!=3 or c.argv[0]!="python" or c.argv[1]!=path or not protocol.symbol(c.argv[2])):
            raise RunUnavailable("each function case must name one owner-listed public symbol")
        if c.exit_code not in (None,0) or c.stderr not in (None,""):
            raise RunUnavailable("function outcome belongs in tagged stdout, not exit status or stderr")
        if c.stdout is None and c.kind=="change":
            raise RunUnavailable("function change cases must specify expected tagged output")
        try:
            inputs=protocol.check_input(protocol.strict(c.stdin.encode(),protocol.MAX_INPUT))
            if c.stdout is not None:
                protocol.check_output(protocol.strict(c.stdout.encode(),protocol.MAX_RESULT),inputs=inputs)
        except (ValueError,UnicodeError) as exc:
            raise RunUnavailable("invalid function contract: "+str(exc)) from exc
        entries[c.id]=(path,c.argv[2],hashlib.sha256(c.stdin.encode()).hexdigest())
        if getattr(c,"guest_fuel_cap",None) is not None:
            entries[c.id]+=(c.guest_fuel_cap,)
    return entries

def validate_function_profile(base,contract):
    from . import workspace
    workspace.enforce_regions(base,base,contract)
    _mapping(contract)
    if set(base.files)!=set(contract.read_paths):
        raise RunUnavailable("function snapshot does not match frozen module scope")

class PythonFunctionRunner(PythonWasiRunner):
    _worker=DIR/"_function_wasi_worker.py"
    def __init__(self,runtime_dir,contract):
        super().__init__(runtime_dir)
        self._cases=MappingProxyType(_mapping(contract))
        self._contract=contract.digest
        self._profile=protocol.observation_profile(contract.cases,PROFILE)
    def __enter__(self):
        super().__enter__()
        self.environment="python-wasi:sha256:"+hashlib.sha256(_wire([
            self.environment, self._profile, self._contract, sorted(self._cases.items()),
            *(hashlib.sha256((DIR/f).read_bytes()).hexdigest()
              for f in ("function_wasi.py","_function_protocol.py","_function_wasi_worker.py"))
        ])).hexdigest()
        return self
    def run(self,snapshot,case,env,*,fresh=True):
        if not self._p or not self._sock or fresh is not True or env!=self.environment:
            raise RunUnavailable("no matching, fresh public-function execution context")
        target=self._cases.get(case.id)
        if (target is None or tuple(case.argv)!=("python",target[0],target[1]) or type(case.stdin) is not str
                or hashlib.sha256(case.stdin.encode()).hexdigest()!=target[2] or set(snapshot.files)!={target[0]}
                or getattr(case,"guest_fuel_cap",None)!=(target[3] if len(target)==4 else None)):
            raise RunUnavailable("function request not listed in owner contract")
        src=snapshot.files[target[0]].data
        if type(src) is not bytes or len(src)>MAX_SOURCE or b"\0" in src:
            raise RunUnavailable("unsupported function source")
        try:
            src.decode()
            inputs=protocol.check_input(protocol.strict(case.stdin.encode(),protocol.MAX_INPUT))
            req=_wire([case.id,target[0],base64.b64encode(src).decode(),target[1],inputs])
            obs=self._observe_payload(req,guest_fuel=True) if len(target)==4 else self._observe_payload(req)
            outcome=protocol.check_output(protocol.strict(obs.stdout,protocol.MAX_RESULT),inputs=inputs)
            if obs.exit_code!=0 or obs.stderr or protocol.dumps(outcome)+b"\n"!=obs.stdout:
                raise ValueError("malformed or noncanonical normalized result")
            return obs
        except (ValueError,UnicodeError) as exc:
            raise RunUnavailable("function result unavailable: "+str(exc)) from exc
