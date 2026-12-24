"""Bounded syntax-only feedback for a rejected *proposal*, never a verification."""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
import platform
import subprocess
import sys

from .execution import validate_profile
from .verify import RunUnavailable


@dataclass(frozen=True)
class SyntaxProblem:
    path: str
    line: int
    column: int
    reason: str
    parser: str

    def to_dict(self):
        return asdict(self)


_WORKER=Path(__file__).with_name("_syntax_worker.py")
_LIMIT=256*1024
_WALL=3


def inspect_candidate(base,candidate,contract,*,functions=False):
    """Return only a new host-compiler syntax diagnostic. No code object is executed.

    None means syntax/static prerequisites passed, NOT behavior checked or accepted.
    Fail closed on unsupported profiles, unreadable/malformed baseline, limits and
    infrastructure. Requires an explicit Linux CPython instance and trusted install.
    """
    if sys.platform!="linux" or sys.implementation.name!="cpython" or type(functions) is not bool:
        raise RunUnavailable("syntax inspection unavailable on this platform")
    try:
        validate_profile(base,contract,functions=functions)
        path,=base.files
        if (set(candidate.files)!={path} or candidate.editable!=base.editable or
                candidate.files[path].mode!=base.files[path].mode):
            raise RunUnavailable("syntax inspection needs matching in-scope files and modes")
        src0,src1=base.files[path].data,candidate.files[path].data
        if any(type(s) is not bytes or len(s)>_LIMIT for s in (src0,src1)):
            raise RunUnavailable("syntax input exceeds profile")
        targets=sorted({c.argv[2] for c in contract.cases}) if functions else []
        request=json.dumps([targets,base64.b64encode(src0).decode(),base64.b64encode(src1).decode()],
                           ensure_ascii=True,separators=(",",":")).encode("ascii")
        digest=hashlib.sha256(request).hexdigest()
        # Fixed trusted worker; only its bounded generated envelope can reach stdout.
        r=subprocess.run([sys.executable,"-IBS",str(_WORKER.resolve(strict=True))],
                         input=request,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         env={},cwd="/",close_fds=True,timeout=_WALL,check=False)
        if r.returncode!=0 or len(r.stdout)>1024:
            raise RunUnavailable("syntax inspection worker limit or abnormal termination")
        msg=json.loads(r.stdout)
        if type(msg) is not list or len(msg)<2 or msg[0]!=digest:
            raise RunUnavailable("syntax inspection response does not match request")
        if msg[1:] == ["ready"]:
            return None
        if len(msg)==3 and msg[1]=="unavailable" and type(msg[2]) is str:
            raise RunUnavailable("syntax inspection unavailable: "+msg[2][:100])
        if (len(msg)==5 and msg[1]=="syntax" and type(msg[2]) is int and 1<=msg[2]<=_LIMIT+1 and
                type(msg[3]) is int and 1<=msg[3]<=_LIMIT+1 and
                type(msg[4]) is str and 0<len(msg[4])<=100 and msg[4].isascii() and msg[4].isprintable()):
            return SyntaxProblem(path,msg[2],msg[3],msg[4],
                                 f"CPython {platform.python_version()} host compile (no execution)")
        raise RunUnavailable("malformed syntax inspection result")
    except (TimeoutError,subprocess.TimeoutExpired) as e:
        raise RunUnavailable("syntax inspection wall-time limit") from e
    except (ValueError,OSError,TypeError,IndexError) as e:
        raise RunUnavailable("syntax inspection requires a complete supported profile") from e
