"""Experimental Linux/rootless backend. Not automatically selected by the CLI.

The operator, OS, local package installation, and explicitly pinned runtime
image are trusted. Intended for one user on a dedicated machine, not a service.
Any unknown OCI layout/failed runtime check is unavailability, never a pass.
No host execution of project files and no pulling or installing images.
"""
from __future__ import annotations
import hashlib
import json
import os
import platform
try:
    import pwd
except ImportError:  # Open/run on unsupported systems only yields explicit unavailability.
    pwd = None
import re
import secrets
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from types import MappingProxyType

from . import workspace
from .verify import Observation, RunUnavailable

PODMAN = "/usr/bin/podman"
CRUN = "/usr/bin/crun"
SECCOMP = "/usr/share/containers/seccomp.json"
PYTHON = "/usr/bin/python3"
LIMIT = 128 * 1024                # combined captured bytes per case
MEM = 128 * 1024 * 1024
PIDS = 32
TIMEOUT = 6
NS = ("user", "net", "pid", "ipc", "uts", "mnt", "cgroup")
HEX = re.compile("[0-9a-f]{64}")
# Isolated interpreter imports only the trusted image stdlib *before* exec.
# Do not use bare asserts: preflight must not disappear under optimizations.
GUARD = r"""
import os, sys, json, resource
from pathlib import Path
def need(b):
    if not b: raise ValueError("profile")
try:
    uid, gid, old_ns, tag = json.loads(sys.argv[1])
    need(os.getuid() == uid != 0 and os.getgid() == gid != 0 and os.getpid() == 1)
    for n, old in old_ns.items(): need(os.readlink('/proc/self/ns/'+n) != old)
    status=dict(x.split(':',1) for x in Path('/proc/self/status').read_text().splitlines() if ':' in x)
    need(status['Seccomp'].strip() == '2' and status['NoNewPrivs'].strip() == '1')
    need(all(int(status[k],16) == 0 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')))
    need(set(os.listdir('/sys/class/net')) <= {'lo'})
    need(Path('/proc/self/cgroup').read_text().strip() == '0::/')
    base=Path('/sys/fs/cgroup')
    need(0 < int((base/'memory.max').read_text()) <= 134217728)
    need(int((base/'memory.swap.max').read_text()) == 0)
    need(0 < int((base/'pids.max').read_text()) <= 32)
    quota,period=map(int,(base/'cpu.max').read_text().split())
    need(0 < quota <= period)
    for d in ('/', '/project', '/dev', '/proc', '/sys', '/sys/fs/cgroup', '/etc/resolv.conf'):
        need(os.statvfs(d).f_flag & os.ST_RDONLY)
    for which,lim in ((resource.RLIMIT_FSIZE,8388608),(resource.RLIMIT_NOFILE,64),
                      (resource.RLIMIT_CORE,0),(resource.RLIMIT_MSGQUEUE,0)):
        soft,hard=resource.getrlimit(which)
        need(0 <= soft <= hard <= lim)
    for d,lim,inodes in (('/tmp',8388608,1024),('/run',1048576,128)):
        info=os.statvfs(d)
        need(info.f_blocks * info.f_frsize <= lim and 0 < info.f_files <= inodes)
    need(set(os.environ.items()) <= {('container','podman'),('LC_CTYPE','C.UTF-8'),('LC_CTYPE','C')})
except Exception:
    os._exit(124)
os.write(1,tag.encode('ascii')+b'\n')
os.chdir('/project')
os.execve('/usr/bin/python3',['python','-E','-s','-B',*sys.argv[2:]],
          {'HOME':'/nonexistent','PATH':'/usr/bin:/bin','LANG':'C.UTF-8','TZ':'UTC'})
"""


def need(value, reason):
    if not value:
        raise RunUnavailable(reason)


def _owned_system_file(path):
    p = Path(path).resolve(strict=True)
    for part in (p, *p.parents):
        s = part.stat()
        need(s.st_uid == 0 and not s.st_mode & 0o022, "untrusted runtime package path")
    need(p.is_file(), "missing runtime package file")
    return p


def _file_sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _bounded(argv, env, stdin=b"", cap=LIMIT, timeout=15):
    """No shell, no inherited FDs, stdin and both streams have independent plumbing."""
    deadline = time.monotonic() + timeout
    with subprocess.Popen(argv, cwd="/", env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True, close_fds=True) as p, selectors.DefaultSelector() as sel:
        buffers = [bytearray(), bytearray()]
        try:
            for f, key in ((p.stdout, 0), (p.stderr, 1)):
                os.set_blocking(f.fileno(), False)
                sel.register(f, selectors.EVENT_READ, key)
            pending = memoryview(stdin)
            if pending:
                os.set_blocking(p.stdin.fileno(), False)
                sel.register(p.stdin, selectors.EVENT_WRITE, 2)
            else:
                p.stdin.close()
            while sel.get_map():
                left = deadline - time.monotonic()
                need(left > 0, "container or management command exceeded wall limit")
                for item, _ in sel.select(min(left, 0.5)):
                    f, key = item.fileobj, item.data
                    if key == 2:
                        try:
                            sent = os.write(f.fileno(), pending[:4096])
                        except BrokenPipeError:
                            sent = len(pending)
                        pending = pending[sent:]
                        if not pending:
                            sel.unregister(f)
                            f.close()
                        continue
                    block = os.read(f.fileno(), 32768)
                    if not block:
                        sel.unregister(f)
                        continue
                    need(sum(map(len, buffers)) + len(block) <= cap,
                         "captured output exceeds combined byte limit")
                    buffers[key].extend(block)
            rc = p.wait(timeout=max(0.01,deadline - time.monotonic()))
            return rc, bytes(buffers[0]), bytes(buffers[1])
        except BaseException:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise


def _oci(spec, *, project, resolv, args, uid, gid):
    """Inspect the generated OCI specification before running the image entrypoint."""
    root = spec["root"]
    proc = spec["process"]
    linux = spec["linux"]
    need(root["readonly"] is True and proc["args"] == args and proc["cwd"] == "/"
         and proc["user"]["uid"] == uid and proc["user"]["gid"] == gid
         and not proc["user"].get("additionalGids") and not proc.get("terminal",False)
         and proc["noNewPrivileges"] is True and not any(proc["capabilities"].values())
         and set(proc.get("env",[])) <= {"container=podman","LC_CTYPE=C.UTF-8"}
         and not any(spec.get("hooks",{}).values()),
         "OCI process, hooks or root mount differ from trusted profile")
    need(linux["seccomp"]["defaultAction"] in
         {"SCMP_ACT_ERRNO","SCMP_ACT_KILL","SCMP_ACT_KILL_PROCESS"},
         "missing default-deny seccomp")
    ns = linux["namespaces"]
    need(len(ns)==7 and not any(x.get("path") for x in ns) and
         {x["type"] for x in ns} == {"user","network","pid","ipc","uts","mount","cgroup"},
         "namespace sharing or missing private namespace")
    allowed_devices = {("/dev/null",1,3),("/dev/zero",1,5),("/dev/full",1,7),
                       ("/dev/random",1,8),("/dev/urandom",1,9),("/dev/tty",5,0)}
    for d in linux.get("devices",[]):
        need(d["type"]=="c" and (d["path"],d["major"],d["minor"]) in allowed_devices,
             "unexpected device")
    # No other host bind is accepted, even if it claims to be read-only.
    api = {"/proc": ("proc","proc"), "/dev": ("tmpfs","tmpfs"),
           "/dev/pts": ("devpts","devpts"), "/dev/mqueue": ("mqueue","mqueue"),
           "/sys": ("sysfs","sysfs"), "/sys/fs/cgroup": ("cgroup","cgroup"),
           "/tmp": ("tmpfs","tmpfs"), "/run": ("tmpfs","tmpfs")}
    seen=set()
    for m in spec["mounts"]:
        dest, src, typ, opts = m["destination"], m["source"], m["type"], set(m.get("options",[]))
        need(dest not in seen, "duplicate effective mount")
        seen.add(dest)
        if dest in {"/project","/etc/resolv.conf"}:
            need(src == str(project if dest=="/project" else resolv) and
                 typ in {"bind","none"} and {"ro","nosuid","nodev","noexec"} <= opts
                 and not {"rw","shared","rshared","slave","rslave"} & opts,
                 "unexpected effective bind mount")
        else:
            need(dest in api and (typ,src)==api[dest], "unapproved extra effective mount")
            if dest in {"/tmp","/run"}:
                need({"nodev","nosuid","noexec"} <= opts, "unsafe scratch mount")
            if dest in {"/proc","/sys","/sys/fs/cgroup"}:
                need("ro" in opts and "rw" not in opts, "writable system mount")
    need({"/project","/etc/resolv.conf","/proc","/sys","/sys/fs/cgroup","/tmp","/run"} <= seen,
         "required mounts missing")


class PodmanRunner:
    """Experimental operator-created runner; trusted configuration is not model input."""
    def __init__(self, image_id: str, commands: dict, *, repo_root):
        need(type(image_id) is str and re.fullmatch("sha256:[0-9a-f]{64}", image_id),
             "provide the immutable local image config ID sha256:<64 hex>, not a tag")
        self.image_id = image_id
        self.allow = MappingProxyType({k: tuple(v) for k,v in commands.items()})
        self.repo_root = Path(repo_root).resolve(strict=True)
        need(platform.system()=="Linux" and pwd is not None and hasattr(os,"getuid"),
             "native rootless Podman execution currently requires Linux")
        self.deadline = time.monotonic() + 120   # total lifespan of an evaluation runner
        self.uid, self.gid = os.getuid(), os.getgid()
        need(platform.system()=="Linux" and self.uid and self.gid and
             os.geteuid()==self.uid and os.getegid()==self.gid, "rootless Linux operator required")
        need(all(Path(x).is_file() for x in (PODMAN,CRUN,SECCOMP)),
             "local rootless Podman, crun or packaged seccomp profile not installed")
        binaries = [_file_sha(_owned_system_file(x)) for x in (PODMAN,CRUN,SECCOMP)]
        self.host_home = Path(pwd.getpwuid(self.uid).pw_dir).resolve()
        self.runtime = Path("/run/user") / str(self.uid)
        st = self.runtime.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == self.uid and not st.st_mode & 0o077,
             "private runtime directory unavailable")
        # Do not let agent outputs or runtime state land inside a selected original.
        writes = [Path("/tmp"), self.runtime, self.host_home]
        need(all(x != self.repo_root and self.repo_root not in x.parents for x in writes),
             "input project overlaps runtime output roots")
        for conventional_store in (self.host_home/".local/share/containers",self.host_home/".config/containers"):
            need(self.repo_root != conventional_store and conventional_store not in self.repo_root.parents
                 and self.repo_root not in conventional_store.parents, "project overlaps Podman state")
        self.graph_root = (self.host_home / ".local/share/containers/storage").resolve(strict=True)
        self.run_root = (self.runtime / "containers").resolve(strict=True)
        for loc in (self.graph_root,self.run_root):
            need(loc.is_dir() and self.repo_root not in loc.parents and
                 loc not in self.repo_root.parents and self.repo_root!=loc,
                 "missing or overlapping pre-existing Podman storage")
        self.identity = "podman-v1:" + hashlib.sha256(json.dumps(
            [image_id,binaries,platform.release(),platform.machine(),
             _file_sha(Path(__file__)),self.uid,self.gid], separators=(",",":")).encode()).hexdigest()

    def run(self, snapshot, case, env, *, fresh):
        need(time.monotonic() < self.deadline,"task wall budget exhausted")
        need(fresh is True and env == self.identity, "fresh matched runner identity required")
        argv = tuple(case.argv)
        need(self.allow.get(case.id) == argv and 2 <= len(argv) <= 64 and argv[0]=="python"
             and argv[1] in snapshot.files and not argv[1].startswith("-") and argv[1].endswith(".py"),
             "command not explicitly authorized")
        need(all(type(a) is str and "\0" not in a and len(a.encode())<=1024 for a in argv),
             "command argument outside profile")
        data = case.stdin.encode()
        need(len(data)<=64*1024,"stdin exceeds limit")
        try:
            return self._run(snapshot, argv, data)
        except RunUnavailable:
            raise
        except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as e:
            raise RunUnavailable("local profile could not be verified: "+type(e).__name__) from e

    def _run(self, snapshot, argv, stdin):
        with tempfile.TemporaryDirectory(prefix="weak-harness-",dir="/tmp") as tmp:
            work=Path(tmp)
            project=work/"project"; project.mkdir(mode=0o700)
            for name, entry in snapshot.files.items():
                workspace._name(name)
                p=project/name; p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(entry.data); p.chmod(entry.mode)
            resolv=work/"resolv"; resolv.touch(mode=0o400)
            cfg=work/"xdg/containers"; cfg.mkdir(parents=True)
            (cfg/"mounts.conf").touch()
            config=cfg/"containers.conf"; config.write_text("[engine]\nevents_logger=\"none\"\n")
            hooks=work/"empty-hooks"; hooks.mkdir()
            host_env={"PATH":"/usr/bin:/bin","HOME":str(self.host_home),
                      "XDG_RUNTIME_DIR":str(self.runtime),"XDG_CONFIG_HOME":str(cfg.parent),
                      "CONTAINERS_CONF":str(config),"LANG":"C"}
            cmd=[PODMAN,"--remote=false","--runtime",CRUN,"--hooks-dir",str(hooks),
                 "--root",str(self.graph_root),"--runroot",str(self.run_root)]
            def mg(*argv, cleanup=False):
                left = 4 if cleanup else min(15, self.deadline-time.monotonic())
                need(left>0,"task wall budget exhausted")
                rc,out,err=_bounded(cmd+list(argv),host_env,cap=1024*1024,timeout=left)
                need(rc==0 and not err,"Podman management failed or warned: "+argv[0])
                return out
            info=json.loads(mg("info","--format=json"))
            host=info.get("host",info.get("Host",{})); sec=host.get("security",host.get("Security",{}))
            need(sec.get("rootless",sec.get("Rootless")) is True and
                 host.get("cgroupVersion",host.get("CgroupVersion"))=="v2",
                 "rootless cgroup v2 required")
            store=info.get("store", info.get("Store",{}))
            for field in ("graphRoot","runRoot"):
                raw=store.get(field)
                need(raw and Path(raw).is_absolute(),"unknown Podman storage location")
                loc=Path(raw).resolve()
                need(self.repo_root not in loc.parents and loc not in self.repo_root.parents and
                     loc!=self.repo_root,"Podman storage overlaps input")
            image=json.loads(mg("image","inspect",self.image_id))[0]
            need(image["Id"].removeprefix("sha256:")==self.image_id[7:] and
                 not image.get("Config",{}).get("Volumes"), "image identity or implicit volumes rejected")
            tag=secrets.token_hex(16)
            old_ns={n:os.readlink("/proc/self/ns/"+n) for n in NS}
            pre=json.dumps([self.uid,self.gid,old_ns,tag],separators=(",",":"))
            entry=[PYTHON,"-I","-S","-B","-c",GUARD,pre,*argv[1:]]
            name="weak-harness-"+tag
            label="org.weakharness.run"
            flags=["create","--name="+name,"--label="+label+"="+tag,"--pull=never","--network=none","--pid=private","--ipc=none",
                   "--uts=private","--userns=keep-id","--cgroupns=private","--cgroups=enabled",
                   "--user",f"{self.uid}:{self.gid}","--passwd=false","--cap-drop=all",
                   "--security-opt=no-new-privileges","--security-opt=seccomp="+SECCOMP,
                   "--security-opt=proc-opts=ro,nosuid,nodev,noexec","--read-only",
                   "--read-only-tmpfs=false","--unsetenv-all","--http-proxy=false",
                   "--image-volume=ignore","--no-healthcheck","--no-hosts","--no-hostname",
                   "--init=false","--sdnotify=ignore","--systemd=false","--restart=no",
                   "--log-driver=none","--timeout="+str(TIMEOUT),"--cpus=1",
                   "--memory="+str(MEM),"--cgroup-conf=memory.swap.max=0","--pids-limit="+str(PIDS),
                   "--ulimit=nofile=64:64","--ulimit=fsize=8388608:8388608","--ulimit=core=0:0","--ulimit=msgqueue=0:0",
                   "--tmpfs=/tmp:rw,noexec,nodev,nosuid,size=8388608,nr_inodes=1024",
                   "--tmpfs=/run:rw,noexec,nodev,nosuid,size=1048576,nr_inodes=128",
                   "--volume",str(project)+":/project:ro,nodev,nosuid,noexec,rprivate",
                   "--volume",str(resolv)+":/etc/resolv.conf:ro,nodev,nosuid,noexec,rprivate",
                   "--workdir=/","--interactive","--entrypoint="+PYTHON,self.image_id,*entry[1:]]
            cid=None
            try:
                returned=mg(*flags).decode("ascii").strip()
                need(HEX.fullmatch(returned),"invalid created container ID")
                cid=returned
                mg("container","init",cid)
                obj=json.loads(mg("container","inspect",cid))[0]
                need(obj["Id"]==cid and obj["Image"].removeprefix("sha256:")==self.image_id[7:]
                     and obj["State"]["Status"]=="created","image or init state changed")
                d=Path(obj["StaticDir"]).resolve(strict=True)
                f=Path(obj["OCIConfigPath"]).resolve(strict=True)
                need(d.name=="userdata" and d.parent.name==cid and f==d/"config.json" and
                     f.is_file() and f.stat().st_size<2*1024*1024,"unknown OCI bundle layout")
                _oci(json.loads(f.read_bytes()),project=project,resolv=resolv,args=entry,
                     uid=self.uid,gid=self.gid)
                rc,out,err=_bounded(cmd+["start","--attach","--interactive",cid],host_env,
                                    stdin,cap=LIMIT,timeout=min(TIMEOUT+5, self.deadline-time.monotonic()))
                need(0<=rc<124 and out.startswith(tag.encode()+b"\n"),
                     "guest attestation, deadline, or execution failed")
                after=json.loads(mg("container","inspect",cid))[0]["State"]
                need(after["Status"]=="exited" and after["OOMKilled"] is False and
                     after["ExitCode"]==rc and not after["Error"],"container outcome uncertain")
                return Observation(rc,out[len(tag)+1:],err)
            finally:
                if cid is None:
                    # Even an interrupted/failed create can have created a container.
                    # Reclaim only an exact identity bearing our unpredictable label.
                    rc,out,err=_bounded(cmd+["container","exists",name],host_env,cap=4096,timeout=2)
                    if rc==0 and not err:
                        obj=json.loads(mg("container","inspect",name,cleanup=True))[0]
                        need(obj.get("Name","").lstrip("/")==name and
                             obj.get("Config",{}).get("Labels",{}).get(label)==tag and
                             HEX.fullmatch(obj.get("Id","")), "private container identity uncertain after create")
                        cid=obj["Id"]
                    else:
                        need(rc==1 and not err,"unable to determine private container cleanup")
                if cid:
                    mg("rm","--force","--ignore","--time=0",cid,cleanup=True)
