"""Private host worker: only the fixed interpreter binary is compiled; no host source exec."""
import ast
import base64
import hashlib
import io
import json
import os
import re
import resource
import signal
import socket
import stat
import struct
import sys
import tempfile
import zipfile
from contextlib import ExitStack
from pathlib import Path,PurePosixPath

ASSETS = (
    ("wasmtime-51.0.0-py3-none-manylinux1_x86_64.whl",9533374,
     "cb4a48bae3de3c0ca99a67e05debbe4bfe48bea7f25ac71ee42fb3fd681ef93c","wheel"),
    ("python-3.14.11-wasi_sdk-24.zip",14414668,
     "b14b2a33a64ab8b48cc21ab0fcc87d6164de8b60edb174d75a031ccea5112a81","cpython"))
FUEL=3_000_000_000
MEM=128<<20
STREAM=8192
MODULES=frozenset({"__future__","argparse","base64","binascii","bisect","collections","collections.abc","csv",
                   "dataclasses","datetime","decimal","enum","fractions","functools","io",
                   "itertools","json","math","operator","re","statistics","string","struct","sys","typing"})
DENIED_NAMES=frozenset({"__import__","import_module","compile","exec","eval","getattr","setattr",
                        "delattr","globals","locals","vars","breakpoint","inputhook"})
class Unsupported(Exception):
    pass

# This exact pinned native profile is held after the upstream advisory.
# A different wheel (even a patched version) must first be independently
# qualified and this policy deliberately revised. No config/env overrides.
_REVOKED_WHEEL_SHA256 = "cb4a48bae3de3c0ca99a67e05debbe4bfe48bea7f25ac71ee42fb3fd681ef93c"
_HELD_REASON = ("WASI runtime unavailable: blocked Wasmtime 51.0.0 (GHSA-2w65-gj86-pqc2); "
                "requires an independently qualified patched runtime.")
_UNQUALIFIED_REASON = ("WASI runtime unavailable: runtime profile held (GHSA-2w65-gj86-pqc2); "
                       "requires an independently qualified patched runtime.")

def execution_hold_reason():
    # Inspect only the trusted fixed profile, not caller files or package state.
    # An unresolved or changed profile is not automatically qualified.
    if isinstance(ASSETS, tuple) and any(isinstance(row, tuple) and len(row) == 4
            and row[2] == _REVOKED_WHEEL_SHA256 for row in ASSETS):
        return _HELD_REASON
    return _UNQUALIFIED_REASON

def require_execution_available():
    if reason := execution_hold_reason():
        raise Unsupported(reason)

def require(value, reason):
    if not value:
        raise Unsupported(reason)
def digest(blob):
    return hashlib.sha256(blob).hexdigest()
def wire(obj):
    return json.dumps(obj,separators=(",",":"),ensure_ascii=True).encode("ascii")
def receive(sock,n):
    buf=bytearray()
    while len(buf)<n:
        block=sock.recv(n-len(buf))
        if not block:
            raise EOFError
        buf.extend(block)
    return bytes(buf)
def reply(sock,obj):
    body=wire(obj)
    sock.sendall(struct.pack("!I",len(body))+body)

def install(src, dest):
    require_execution_available()
    # Verify finite immutable archive bytes first. Never import from the caller's directory.
    dirfd=os.open(src,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        for name, size, sha, sub in ASSETS:
            fd=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dirfd)
            with os.fdopen(fd,"rb") as f:
                s=os.fstat(fd)
                require(stat.S_ISREG(s.st_mode) and s.st_size==size, "runtime artifact missing or wrong size")
                raw=f.read(size+1)
            require(len(raw)==size and digest(raw)==sha, "pinned runtime artifact checksum mismatch")
            folder=dest/sub
            folder.mkdir(mode=0o700)
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                infos=z.infolist()
                require(len(infos)<=1000 and sum(i.file_size for i in infos)<=100_000_000,"runtime archive limits")
                for i in infos:
                    p=PurePosixPath(i.filename)
                    require(p.parts and not p.is_absolute() and ".." not in p.parts and
                            chr(92) not in i.filename and not stat.S_ISLNK(i.external_attr>>16),"runtime archive entry")
                    if sub=="wheel" and p.parts[0]!="wasmtime":
                        continue
                    require(sub!="cpython" or p.parts[0] in {"LICENSE","python.wasm","lib"},"runtime archive layout")
                    q=folder/p
                    if i.is_dir():
                        q.mkdir(parents=True,exist_ok=True)
                    else:
                        q.parent.mkdir(parents=True,exist_ok=True)
                        with q.open("xb") as f:
                            f.write(z.read(i))
    finally:
        os.close(dirfd)

def supported(src, *, local_import=None):
    # Conservative scope filter, not the isolation boundary. Never run a parsed AST on host.
    require(len(src)<=256*1024 and b"\0" not in src,"unsupported source")
    text=src.decode("utf-8-sig")
    for header in text.split("\n",2)[:2]:
        enc=re.match(r"^[ \t\f]*\#.*?coding[:=][ \t]*([-\w.]+)", header)
        require(not enc or enc[1].lower() in {"utf8","utf-8","utf_8"},"non-UTF-8 source encoding")
    try:
        tree=ast.parse(text)
    except (SyntaxError,ValueError,RecursionError) as exc:
        raise Unsupported("source outside supported host/guest Python syntax") from exc
    for node in ast.walk(tree):
        if isinstance(node,(ast.Import,ast.ImportFrom)) and local_import and local_import(node):
            continue  # exact edge validated against the bounded, closed package manifest
        if isinstance(node,ast.Import):
            names=[item.name for item in node.names]
        elif isinstance(node,ast.ImportFrom):
            require(node.level==0 and node.module and all(x.name!="*" and
                    not x.name.startswith("_") for x in node.names),"unsupported relative/star/private import")
            names=[node.module]
        else:
            names=[]
        for n in names:
            require(n in MODULES,"unsupported import: "+n[:60])
        if isinstance(node,ast.Name) and node.id in DENIED_NAMES:
            raise Unsupported("dynamic loading or reflection is outside this profile")
        if (isinstance(node,ast.Attribute) and node.attr=="compile"
                and isinstance(node.value,ast.Name) and node.value.id=="re"):
            continue  # data regex compilation, not Python code compilation
        if isinstance(node,ast.Attribute) and (node.attr in DENIED_NAMES or node.attr.startswith("__")
                or node.attr in {"modules","meta_path","path_hooks","path_importer_cache","load_module",
                                 "getmodule","settrace","setprofile"}):
            raise Unsupported("dynamic loading or reflection is outside this profile")

def engine_setup(dest):
    require_execution_available()
    sys.path.insert(0,str(dest/"wheel"))
    import wasmtime as w
    cfg=w.Config()
    cfg.consume_fuel=True
    cfg.parallel_compilation=False
    cfg.memory_reservation=160<<20
    cfg.memory_reservation_for_growth=0
    cfg.wasm_threads=False
    cfg.wasm_multi_memory=False
    cfg.wasm_memory64=False
    engine=w.Engine(cfg)
    module=w.Module.from_file(engine,str(dest/"cpython/python.wasm"))
    require({x.module for x in module.imports}=={"wasi_snapshot_preview1"},"unexpected interpreter imports")
    require({x.name for x in module.imports if x.name.startswith("sock_")}
            <={"sock_recv","sock_send","sock_accept","sock_shutdown"},"unexpected socket imports")
    return w,engine,module

def observe(ctx,dest,name,source,args,input_bytes,*,driver=None,extra_sources=(),measure_fuel=False):
    require_execution_available()
    w,engine,module=ctx
    # Only the one immutable candidate file is materialized; never mount a project or host runtime_dir.
    with tempfile.TemporaryDirectory(dir=dest,prefix="app-") as t, ExitStack() as fds:
        for path,raw in ((name,source),*extra_sources):
            require(isinstance(path,str) and re.fullmatch(r"(?:[a-zA-Z_][a-zA-Z0-9_]{0,63}/){0,6}[a-zA-Z_][a-zA-Z0-9_-]{0,95}\.py",path),
                    "invalid module materialization path")
            script=Path(t)/path
            script.parent.mkdir(parents=True,exist_ok=True)
            with script.open("xb") as f: f.write(raw)
            script.chmod(0o400)
        store=w.Store(engine)
        store.set_fuel(FUEL)
        store.set_limits(memory_size=MEM,instances=1,tables=2,memories=1,table_elements=65536)
        config=w.WasiConfig()
        entry="/app/"+name
        if driver is not None:
            drivers=Path(fds.enter_context(tempfile.TemporaryDirectory(dir=dest,prefix="driver-")))
            (drivers/"entry.py").write_bytes(driver)
            config.preopen_dir(str(drivers),"/driver",fs_mutable=False)
            entry="/driver/entry.py"
        config.argv=["python","-B","-S","-P",entry,*args]
        config.env=[("PYTHONHOME","/python")]
        config.preopen_dir(str(dest/"cpython/lib"),"/python/lib",fs_mutable=False)
        config.preopen_dir(t,"/app",fs_mutable=False)
        def anon(label):
            fd=os.memfd_create("harness-"+label,os.MFD_CLOEXEC)
            fds.callback(os.close,fd)
            return fd
        inf,out,err=[anon(x) for x in ("in","out","err")]
        if os.write(inf,input_bytes)!=len(input_bytes):
            raise Unsupported("incomplete stdin setup")
        os.lseek(inf,0,0)
        config.stdin_file="/proc/self/fd/"+str(inf)
        config.stdout_file="/proc/self/fd/"+str(out)
        config.stderr_file="/proc/self/fd/"+str(err)
        store.set_wasi(config)
        linker=w.Linker(engine)
        linker.define_wasi()
        inst=linker.instantiate(store,module)
        rc=0
        prior=resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE,(STREAM+1,prior[1]))
        try:
            inst.exports(store)["_start"](store)
        except w.ExitTrap as e:
            rc=e.code
        except w.Trap as e:
            raise Unsupported("guest trap: "+str(e.trap_code)) from e
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE,prior)
        out_bytes=os.pread(out,STREAM+1,0)
        err_bytes=os.pread(err,STREAM+1,0)
        require(max(len(out_bytes),len(err_bytes))<=STREAM,"stream cap exceeded")
        require(type(rc) is int and 0<=rc<=255,"abnormal exit")
        result=rc,out_bytes,err_bytes
        if measure_fuel:
            remaining=store.get_fuel()  # trusted host, never read guest stdout as a metric
            require(type(remaining) is int and 0<=remaining<=FUEL,"invalid guest fuel counter")
            return (*result,FUEL-remaining)
        return result

def serve(*,function_case=None,function_canary=None):
    src=Path(sys.argv[1]);dest=Path(sys.argv[2]);sock=socket.socket(fileno=int(sys.argv[3]))
    try:
        require_execution_available()
        resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
        resource.setrlimit(resource.RLIMIT_CPU,(240,241))  # cumulative across context; fuel/wall limit every case
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
        install(src,dest)
        ctx=engine_setup(dest)
        # Prove capabilities with fixed benign canaries, not candidate-controlled attestations.
        host=dest/"private-canary";host.write_text("not for guest")
        os.environ["HARNESS_CANARY_ONLY"]="present-on-host"
        check=b"""import sys,os,socket
assert sys.platform=="wasi" and "HARNESS_CANARY_ONLY" not in os.environ
for name,mode in [(sys.argv[1],"rb"),("/app/canary.py","ab"),("/python/lib/no-write","wb")]:
 try: open(name,mode).close()
 except OSError: pass
 else: raise RuntimeError("wrong file access")
try: socket.socket().close()
except (AttributeError,OSError): pass
else: raise RuntimeError("unexpected socket")
print("ready:"+sys.stdin.read())
"""
        rc,out,err=observe(ctx,dest,"canary.py",check,[str(host)],b"yes")
        require((rc,out,err)==(0,b"ready:yes\n",b""),"WASI capability preflight failed")
        # Admit a named module only if this exact guest imports the whole published list.
        # Exercise both added binary-data modules as well as representative arithmetic.
        imports = "import " + ",".join(sorted(MODULES)) + "\n"
        checks=imports+"""assert binascii.unhexlify('0f') == b'\\x0f'
assert struct.unpack('>H', struct.pack('>H',259)) == (259,)
assert bisect.bisect_left([2,4,6],4)==1 and math.isqrt(17)==4
assert str(decimal.Decimal('0.1')+decimal.Decimal('0.2'))=='0.3'
assert datetime.date(2000,1,2).isoformat()=='2000-01-02'
assert re.compile('a+').fullmatch('aaaa')
print('stdlib-ok')"""
        rc,out,err=observe(ctx,dest,"modules.py",checks.encode(),[],b"")
        require((rc,out,err)==(0,b"stdlib-ok\n",b""),"WASI standard-library qualification failed")
        if function_canary is not None:
            function_canary(ctx,dest)
        reply(sock,{"ready":True,"identity":[[x[2] for x in ASSETS],FUEL,MEM,STREAM,"source+stdlib:RO/no network/slotted argv/explicit stdin"]})
    except Exception as e:
        reply(sock,{"ready":False,"reason":str(e)[:160] if isinstance(e,Unsupported) else type(e).__name__})
        return
    while True:
        try:
            length=struct.unpack("!I",receive(sock,4))[0]
            require(0<length<=1024*1024,"worker input frame")
            raw=receive(sock,length)
        except (EOFError,OSError,Unsupported):
            return
        if raw==wire({"finish":True}):
            reply(sock,{"finished":True})
            sock.close()
            return
        ticket=digest(raw)
        try:
            job=json.loads(raw)
            measure_fuel=type(job) is dict
            if measure_fuel:
                require(set(job)=={"job","observe","nonce"} and job["observe"]=="guest-fuel-v1"
                        and type(job["nonce"]) is str and re.fullmatch("[0-9a-f]{32}",job["nonce"])
                        and type(job["job"]) is list,"unsupported host observation request")
                job=job["job"]
            if function_case is not None:
                result=function_case(ctx,dest,job,measure_fuel=True) if measure_fuel else function_case(ctx,dest,job)
            else:
                name,enc,args,stdin=job
                require(bool(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,95}\.py",name)),"unsupported source filename")
                src=base64.b64decode(enc,validate=True)
                stdin=base64.b64decode(stdin,validate=True)
                require(len(stdin)<=64*1024 and len(args)<=32 and
                        sum(len(x.encode()) for x in args)<=16*1024 and all("\x00" not in x for x in args),"worker input bounds")
                supported(src)
                result=observe(ctx,dest,name,src,args,stdin,measure_fuel=measure_fuel)
            rc,out,err=result[:3]
            proof=[ticket,rc,digest(out),digest(err)]
            response={"request":ticket,"exit":rc,"stdout":base64.b64encode(out).decode(),"stderr":base64.b64encode(err).decode()}
            if measure_fuel:
                used=result[3]
                require(len(result)==4 and type(used) is int and 0<=used<=FUEL,"missing or malformed guest fuel counter")
                response["guest_fuel"]=used
                proof.extend(["guest-fuel-v1",used])
            # Preserve legacy response key order/wire exactly when not selected.
            reply(sock,{"request":ticket,"result":digest(wire(proof)),**response})
        except (ValueError,RecursionError,MemoryError,OSError,Unsupported) as e:
            reply(sock,{"request":ticket,"reason":str(e)[:150] if isinstance(e,Unsupported) else type(e).__name__})
        except Exception:
            reply(sock,{"request":ticket,"reason":"WASI infrastructure error"})
            return
if __name__=="__main__":
    serve()
