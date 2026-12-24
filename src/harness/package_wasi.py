"""Opt-in fixed public function over a bounded package manifest, not a repo runner."""
import base64
import hashlib
from pathlib import Path
from types import MappingProxyType

from . import _function_protocol as f, _package_protocol as p
from .python_wasi import PythonWasiRunner, _wire
from .verify import RunUnavailable

DIR=Path(__file__).resolve().parent
PROFILE="closed-flat-package/2"

def _mapping(contract):
    try: _,_,mods=p.layout(contract.read_paths)
    except ValueError as e:raise RunUnavailable(str(e)) from e
    if (not contract.edit_paths or not set(contract.edit_paths)<=set(contract.read_paths)
            or mods["__init__"] in contract.edit_paths):
        raise RunUnavailable("package initializer must be read-only; select editable sibling modules")
    if not 2<=len(contract.cases)<=8 or {c.kind for c in contract.cases if c.required}!={"change","preserve"}:
        raise RunUnavailable("package needs 2..8 cases including required change and preserve")
    allowed={s.id for s in contract.sources if s.origin=="owner" or (s.origin=="repo" and s.approved_by)}
    entries={}
    for c in contract.cases:
        if (c.source_id not in allowed or len(c.argv)!=3 or c.argv[0]!="python"
                or c.argv[1] not in contract.read_paths or c.argv[1]==mods["__init__"] or not f.symbol(c.argv[2])):
            raise RunUnavailable("package invocation must name one captured module and an owner-listed public function")
        if (c.exit_code not in (None,0) or c.stderr not in (None,"")
               or (c.kind=="change" and (c.stdout is None or (c.required and c.exit_code!=0)))):
            raise RunUnavailable("package expects tagged public-function output")
        try:
            inputs=f.check_input(f.strict(c.stdin.encode(),f.MAX_INPUT))
            if c.stdout is not None:f.check_output(f.strict(c.stdout.encode(),f.MAX_RESULT),inputs=inputs)
        except (ValueError,UnicodeError) as e:raise RunUnavailable("invalid bounded function contract") from e
        entries[c.id]=(c.argv[1],c.argv[2],hashlib.sha256(c.stdin.encode()).hexdigest())
        if getattr(c,"guest_fuel_cap",None) is not None:
            entries[c.id]+=(c.guest_fuel_cap,)
    return MappingProxyType(entries)

def _manifest(tree,paths,editable):
    if set(tree.files)!=set(paths) or tree.editable!=editable:
        raise RunUnavailable("package snapshot differs from authorized paths")
    if sum(len(e.data) for e in tree.files.values())>p.MAX_TOTAL:
        raise RunUnavailable("package exceeds 64 KiB captured source budget")
    return [[n,e.digest,base64.b64encode(e.data).decode()] for n,e in sorted(tree.files.items())]

def validate_package_profile(base,contract):
    from . import workspace
    workspace.enforce_regions(base,base,contract)
    _mapping(contract)
    _manifest(base,contract.read_paths,frozenset(contract.edit_paths))

def inspect_package_candidate(base,candidate,contract):
    """Structural preflight, NOT a syntax/behavior PASS. Worker validates the entire graph.

    Unsupported package syntax, including malformed changes, is UNKNOWN in this profile.
    No code is imported here. The normal verifier still must run the frozen candidate.
    """
    from . import workspace
    workspace.enforce_regions(base,candidate,contract)
    validate_package_profile(base,contract)
    _manifest(candidate,contract.read_paths,frozenset(contract.edit_paths))
    if any(e.mode!=candidate.files[n].mode or (n not in base.editable and e!=candidate.files[n])
           for n,e in base.files.items()):
        raise RunUnavailable("package proposal changed protected file or mode")
    return None

class PythonPackageRunner(PythonWasiRunner):
    _worker=DIR/"_package_wasi_worker.py"
    def __init__(self,runtime_dir,contract):
        super().__init__(runtime_dir)
        self._contract=contract.digest
        self._cases=_mapping(contract)
        self._profile=f.observation_profile(contract.cases,PROFILE)
        self._paths=tuple(sorted(contract.read_paths))
        self._edits=frozenset(contract.edit_paths)
    def __enter__(self):
        super().__enter__()
        self.environment="python-wasi:sha256:"+hashlib.sha256(_wire([
            self.environment,self._profile,self._contract,sorted(self._cases.items()),self._paths,
            *(hashlib.sha256((DIR/n).read_bytes()).hexdigest() for n in
              ("package_wasi.py","_package_protocol.py","_function_protocol.py","_function_wasi_worker.py"))
        ])).hexdigest()
        return self
    def run(self,snapshot,case,env,*,fresh=True):
        if not self._p or not self._sock or fresh is not True or env!=self.environment:
            raise RunUnavailable("no matching fresh package execution context")
        target=self._cases.get(case.id)
        if (not target or tuple(case.argv)!=("python",target[0],target[1]) or type(case.stdin) is not str
                or hashlib.sha256(case.stdin.encode()).hexdigest()!=target[2]
                or getattr(case,"guest_fuel_cap",None)!=(target[3] if len(target)==4 else None)):
            raise RunUnavailable("package call not authorized by contract")
        manifest=_manifest(snapshot,self._paths,self._edits)
        try:
            data=f.check_input(f.strict(case.stdin.encode(),f.MAX_INPUT))
            req=_wire([case.id,target[0],manifest,target[1],data])
            obs=self._observe_payload(req,guest_fuel=True) if len(target)==4 else self._observe_payload(req)
            result=f.check_output(f.strict(obs.stdout,f.MAX_RESULT),inputs=data)
            if obs.exit_code!=0 or obs.stderr or f.dumps(result)+b"\n"!=obs.stdout:
                raise ValueError("invalid package response")
            return obs
        except (ValueError,UnicodeError) as e:raise RunUnavailable("invalid package observation") from e
