"""Opt-in single-file Python CLI runner. Only the isolated host helper is started."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .contract import Case
from .verify import Observation, FuelObservation, RunUnavailable, GUEST_FUEL_SCHEMA, _valid_fuel_samples

WORKER = Path(__file__).with_name("_python_wasi_worker.py")
PROFILE = "python-wasip1-single-script/1"
MAX_SOURCE = 256 * 1024
MAX_STDIN = 64 * 1024
MAX_ARGS = 32
MAX_ARG_BYTES = 16 * 1024
MAX_OUTPUT = 8192
INIT_WALL = 60
CASE_WALL = 5
# The parent-to-worker frame contains only source/argv/stdin; no grading information.
REQUEST_LIMIT = 1024 * 1024
RESPONSE_LIMIT = 40 * 1024


def _h(b):
    return hashlib.sha256(b).hexdigest()


def _wire(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _recv(sock, n, deadline):
    data = bytearray()
    while len(data) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        block = sock.recv(n-len(data))
        if not block:
            raise OSError("WASI worker exited without a complete response")
        data.extend(block)
    return bytes(data)


def _packet(sock, deadline, *, strict=False):
    n = struct.unpack("!I", _recv(sock, 4, deadline))[0]
    if not 0 < n <= RESPONSE_LIMIT:
        raise RunUnavailable("invalid worker frame length")
    def unique(pairs):
        if len(pairs)!=len(dict(pairs)):
            raise ValueError("duplicate worker response key")
        return dict(pairs)
    raw=_recv(sock,n,deadline)
    r = json.loads(raw,object_pairs_hook=unique) if strict else json.loads(raw)
    if not isinstance(r, dict):
        raise RunUnavailable("invalid worker response")
    return r


def execution_hold_reason():
    """Read the trusted pinned admission policy, without loading a runtime."""
    if sys.platform != "linux":
        return ("WASI runtime unavailable: native execution held (GHSA-2w65-gj86-pqc2); "
                "requires an independently qualified patched runtime.")
    from . import _python_wasi_worker as worker
    return worker.execution_hold_reason()


def require_execution_available():
    if reason := execution_hold_reason():
        raise RunUnavailable(reason)


class PythonWasiRunner:
    """Explicit one-worker context; no host command fallback or runtime fetching."""
    _worker = WORKER

    def __init__(self, runtime_dir):
        self.runtime_dir = Path(runtime_dir) if runtime_dir else None
        self.environment = None
        self._p = self._sock = self._tmp = None
        self._finished = False

    def __enter__(self):
        if self._p is not None or self.environment is not None:
            raise RunUnavailable("WASI runner cannot be reused")
        if (sys.platform != "linux" or platform.machine() != "x86_64"
                or not self.runtime_dir or not self.runtime_dir.is_absolute()
                or ".." in self.runtime_dir.parts or not hasattr(os, "memfd_create")):
            raise RunUnavailable("python-wasi requires Linux x86-64, memfd and an explicit absolute runtime directory")
        require_execution_available()
        child = None
        try:
            # Parent, not the potentially killed worker, owns all on-disk scratch.
            self._tmp = tempfile.TemporaryDirectory(prefix="harness-wasi-", dir="/tmp")
            self._sock, child = socket.socketpair()
            self._p = subprocess.Popen(
                [sys.executable, "-IBS", str(self._worker.resolve(strict=True)),
                 str(self.runtime_dir), self._tmp.name, str(child.fileno())],
                cwd="/", env={}, pass_fds=(child.fileno(),), close_fds=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            child.close()
            child = None
            r = _packet(self._sock, time.monotonic()+INIT_WALL)
            if not r.get("ready"):
                raise RunUnavailable(str(r.get("reason", "WASI runtime unavailable"))[:160])
            # Worker content binds the exact validated archive hashes, capabilities and limits.
            self.environment = "python-wasi:sha256:" + _h(_wire([
                PROFILE,_h(Path(__file__).read_bytes()),_h(WORKER.read_bytes()),_h(self._worker.read_bytes()),r["identity"],
                sys.implementation.name, list(sys.version_info[:3]), platform.system(),
                platform.release(),platform.machine(),platform.libc_ver(),INIT_WALL,CASE_WALL]))
            return self
        except (ValueError, OSError, KeyError, RunUnavailable) as exc:
            self.close()
            raise RunUnavailable("WASI startup unavailable: "+str(exc)[:200]) from exc
        finally:
            if child is not None:
                child.close()

    def close(self):
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        if self._p is not None:
            if self._p.poll() is None:
                self._p.kill()
            self._p.wait()
            self._p = None
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None

    def finish(self):
        """Require an ordinary exit, not just bytes produced by a subsequently crashed worker."""
        if self._finished:
            return
        if self._p is None or self._sock is None:
            raise RunUnavailable("WASI worker unavailable before final shutdown")
        try:
            deadline = time.monotonic()+CASE_WALL
            payload = _wire({"finish":True})
            self._sock.settimeout(CASE_WALL)
            self._sock.sendall(struct.pack("!I",len(payload))+payload)
            if _packet(self._sock,deadline) != {"finished":True}:
                raise RunUnavailable("invalid WASI shutdown")
            if self._p.wait(timeout=max(0.01,deadline-time.monotonic())) != 0:
                raise RunUnavailable("abnormal WASI worker shutdown")
            self._finished = True
        except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
            raise RunUnavailable("WASI shutdown not confirmed") from exc
        finally:
            self.close()

    def __exit__(self, error, *_):
        if error is None:
            self.finish()
        else:
            self.close()

    def run(self, snapshot, case, env, *, fresh=True):
        if not self._p or not self._sock or fresh is not True or env != self.environment:
            raise RunUnavailable("no live, matching, fresh WASI execution context")
        a = case.argv
        if (not isinstance(a, (list, tuple)) or not 2 <= len(a) <= MAX_ARGS+2
                or a[0] != "python" or type(a[1]) is not str
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,95}\.py", a[1])
                or set(snapshot.files) != {a[1]}):
            raise RunUnavailable("WASI profile accepts exactly one flat SCRIPT.py and argv 'python SCRIPT.py [args]'")
        args = a[2:]
        try:
            if (any(type(x) is not str or "\0" in x for x in args)
                    or sum(len(x.encode()) for x in args) > MAX_ARG_BYTES
                    or type(case.stdin) is not str):
                raise RunUnavailable("unsupported WASI argv or stdin")
            data = case.stdin.encode()
            src = snapshot.files[a[1]].data
            if type(src) is not bytes or b"\0" in src or len(src)>MAX_SOURCE or len(data)>MAX_STDIN:
                raise RunUnavailable("WASI source or stdin outside profile")
            src.decode("utf-8",errors="strict")
            payload = _wire([a[1],base64.b64encode(src).decode(),list(args),
                             base64.b64encode(data).decode()])
            if len(payload)>REQUEST_LIMIT:
                raise RunUnavailable("WASI request exceeds frame budget")
        except (UnicodeError,TypeError) as exc:
            raise RunUnavailable("source and inputs must be UTF-8") from exc
        selected=getattr(case,"guest_fuel_cap",None) is not None
        if selected and not isinstance(case,Case):
            raise RunUnavailable("guest fuel requires an explicit owner case")
        return self._observe_payload(payload,guest_fuel=True) if selected else self._observe_payload(payload)

    def _observe_payload(self,payload,*,guest_fuel=False):
        if guest_fuel:
            # The fresh nonce protects even repeated identical calls from stale responses.
            # Selection is host metadata; neither nonce nor metric nor cap enters guest argv/stdin.
            payload=_wire({"job":json.loads(payload),"observe":GUEST_FUEL_SCHEMA,"nonce":secrets.token_hex(16)})
            if len(payload)>REQUEST_LIMIT:
                raise RunUnavailable("WASI metric request exceeds frame budget")
        request = _h(payload)
        try:
            deadline = time.monotonic()+CASE_WALL
            self._sock.settimeout(CASE_WALL)
            self._sock.sendall(struct.pack("!I",len(payload))+payload)
            r = _packet(self._sock,deadline,strict=True) if guest_fuel else _packet(self._sock,deadline)
            if r.get("request") != request:
                raise ValueError("request identity mismatch")
            if "reason" in r:
                raise RunUnavailable("WASI: "+str(r["reason"])[:160])
            rc = r["exit"]
            out,err = (base64.b64decode(r[s],validate=True) for s in ("stdout","stderr"))
            if type(rc) is not int or not 0<=rc<=255 or max(len(out),len(err))>MAX_OUTPUT:
                raise ValueError("invalid WASI observation")
            if guest_fuel:
                sample=(request,rc,_h(out),_h(err),r["guest_fuel"],r["result"])
                if set(r)!={"request","result","exit","stdout","stderr","guest_fuel"} or not _valid_fuel_samples((sample,),1):
                    raise ValueError("invalid trusted guest fuel observation")
                return FuelObservation(rc,out,err,(sample,))
            if r["result"] != _h(_wire([request,rc,_h(out),_h(err)])):
                raise ValueError("result identity mismatch")
            return Observation(rc,out,err)
        except RunUnavailable:
            raise
        except (TimeoutError, OSError, ValueError, KeyError, TypeError) as exc:
            self.close()  # Stream desync, process death or timeout: discard whole context.
            why = "per-case wall timeout" if isinstance(exc, TimeoutError) else "worker protocol or termination"
            raise RunUnavailable("WASI: "+why) from exc
