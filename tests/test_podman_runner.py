"""Mocked protocol tests do NOT qualify a runtime. Optional live test uses our fixture only."""
from __future__ import annotations
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from harness import podman_runner as r
from harness.verify import RunUnavailable
from harness.workspace import FileEntry, Snapshot

IMAGE = "sha256:" + "a"*64
CID = "b"*64
BASE = Snapshot({"show.py":FileEntry(b"import sys\nprint(sys.stdin.read().strip())\n",0o644)},
                frozenset({"show.py"}))
CASE = SimpleNamespace(id="plain",argv=("python","show.py"),stdin="OK\n")
NS = ["mount","user","pid","network","ipc","uts","cgroup"]


def spec(project,resolv,args,uid,gid):
    mounts=[]
    for dest,typ in (("/sys","sysfs"),("/sys/fs/cgroup","cgroup"),("/proc","proc"),("/run","tmpfs"),("/tmp","tmpfs")):
        mounts.append(dict(destination=dest,source=typ,type=typ,options=["nosuid","noexec","nodev","ro"]))
    for dest,src in (("/project",project),("/etc/resolv.conf",resolv)):
        mounts.append(dict(destination=dest,source=str(src),type="bind",options=["ro","noexec","nosuid","nodev"]))
    return {"root":{"readonly":True},"process":{"args":args,"cwd":"/","user":{"uid":uid,"gid":gid},
            "noNewPrivileges":True,"capabilities":{"effective":[]}},
            "linux":{"namespaces":[{"type":n} for n in NS],"seccomp":{"defaultAction":"SCMP_ACT_ERRNO"}},
            "mounts":mounts}


class PodmanTests(unittest.TestCase):
    def test_local_image_identity_required(self):
        for image in ("python:latest","sha256:aa","docker.io/python@"+IMAGE):
            with self.assertRaisesRegex(RunUnavailable,"local image config ID"):
                r.PodmanRunner(image,{},repo_root=".")

    def test_generated_oci_rejects_extra_or_weakened_settings(self):
        project=Path("/x"); config=Path("/resolv")
        checked=dict(project=project,resolv=config,args=["guard"],uid=1000,gid=1000)
        doc=spec(project,config,["guard"],1000,1000)
        r._oci(doc,**checked)
        edits=[
            lambda d:d["mounts"].append(dict(destination="/unexpected",source="/extra",type="bind")),
            lambda d:d["mounts"][-2].update(source="/outside"),
            lambda d:d["mounts"][-2]["options"].append("rw"),
            lambda d:d["mounts"][0]["options"].remove("ro"),
            lambda d:d["process"].update(env=["SENTINEL=unexpected"]),
            lambda d:d["root"].update(readonly=False),
            lambda d:d["process"]["user"].update(uid=0),
            lambda d:d["linux"]["namespaces"][0].update(path="/other"),
            lambda d:d["process"].update(terminal=True),
            lambda d:d.update(hooks={"poststart":[{}]}),
            lambda d:d["linux"]["seccomp"].update(defaultAction="SCMP_ACT_ALLOW"),
            lambda d:d["linux"].update(devices=[dict(type="c",path="/dev/extra",major=5,minor=1)])]
        for i,edit in enumerate(edits):
            changed=deepcopy(doc);edit(changed)
            with self.subTest(case=i), self.assertRaises(RunUnavailable):
                r._oci(changed,**checked)

    def test_streams_and_deadline_bounded(self):
        prefix=[sys.executable,"-I","-S","-B","-c"]
        rc,out,err=r._bounded(prefix+["import sys;sys.stdout.buffer.write(sys.stdin.buffer.read());sys.stderr.write('b')"],
                              {},b"echo",cap=10)
        self.assertEqual((rc,out,err),(0,b"echo",b"b"))
        with self.assertRaisesRegex(RunUnavailable,"byte limit"):
            r._bounded(prefix+["print('bounded fixture')"],{},cap=2)
        with self.assertRaisesRegex((RunUnavailable,TimeoutError),"wall limit|timed out"):
            r._bounded(prefix+["import time;time.sleep(0.3)"],{},timeout=0.03)

    def _stub(self):
        # Deliberately bypass *only for unit testing* unavailable host construction.
        a=object.__new__(r.PodmanRunner)
        a.deadline=time.monotonic()+30;a.allow={"plain":CASE.argv};a.identity="mock-not-qualified";a.image_id=IMAGE
        a.uid=a.gid=1000; a.host_home=Path("/home/mock");a.runtime=Path("/run/user/1000")
        a.repo_root=Path("/example-fixture")
        a.graph_root=Path("/home/mock/.local/share/containers/storage")
        a.run_root=a.runtime/"containers"
        return a

    def test_unknown_command_and_wrong_identity_do_not_start(self):
        a=self._stub()
        with patch.object(a,"_run",side_effect=AssertionError("must not be called")):
            for case,env,fresh in [(CASE,"wrong",True),(CASE,a.identity,False),
                (SimpleNamespace(id="plain",argv=("python","other.py"),stdin=""),a.identity,True)]:
                with self.assertRaises(RunUnavailable):
                    a.run(BASE,case,env,fresh=fresh)

    def _simulate(self, failure=None):
        a=self._stub()
        seq=[]
        with tempfile.TemporaryDirectory() as temp:
            userdata=Path(temp)/CID/"userdata";userdata.mkdir(parents=True)
            state={"Status":"created"}
            tag=None
            name=None
            def fixture(argv,env,stdin=b"",**kw):
                nonlocal tag,name
                i=argv.index("--runroot")+2
                op=argv[i:];seq.append(op[0])
                payload={}
                if op[0]=="info":
                    payload={"host":{"security":{"rootless":failure!="rootful"},"cgroupVersion":"v2"},
                             "store":{"graphRoot":str(a.graph_root),"runRoot":str(a.run_root)}}
                elif op[:2]==["image","inspect"]:
                    payload=[{"Id":IMAGE if failure!="wrongimage" else CID}]
                elif op[0]=="create":
                    self.assertIn("--pull=never",op);self.assertIn("--network=none",op)
                    self.assertNotIn("--privileged",op)
                    name=next(x[7:] for x in op if x.startswith("--name="))
                    binds=[op[j+1].split(":",1)[0] for j,x in enumerate(op) if x=="--volume"]
                    script=[r.PYTHON,*op[op.index(IMAGE)+1:]]
                    uid,gid,hostns,tag=json.loads(script[script.index(r.GUARD)+1])
                    self.assertEqual(set(hostns),set(r.NS))
                    self.assertEqual((Path(binds[0])/"show.py").read_bytes(),BASE.files["show.py"].data)
                    self.assertEqual(Path(binds[1]).read_bytes(),b"")
                    doc=spec(*binds,script,uid,gid)
                    if failure=="extra_mount":
                        doc["mounts"].append(dict(destination="/etc/unknown",source="/secret",type="bind"))
                    (userdata/"config.json").write_text(json.dumps(doc))
                    if failure in {"interrupted_create","foreign_label"}:
                        return 1,b"",b"synthetic fixture interrupted"
                    return 0,(CID+"\n").encode(),b""
                elif op[:2]==["container","exists"]:
                    self.assertEqual(op[-1],name)
                    return 0,b"",b""
                elif op[:2]==["container","inspect"] and op[-1]==name:
                    payload=[{"Id":CID,"Name":name,
                              "Config":{"Labels":{"org.weakharness.run":"other" if failure=="foreign_label" else tag}}}]
                elif op[:2]==["container","inspect"]:
                    payload=[{"Id":CID,"Image":IMAGE[7:],"State":state,"StaticDir":str(userdata),
                              "OCIConfigPath":str(userdata/"config.json")}]
                elif op[0]=="start":
                    self.assertEqual(stdin,b"OK\n")
                    state.update(Status="exited",OOMKilled=(failure=="oom"),ExitCode=0,Error="")
                    if failure=="guard": return 124,b"",b""
                    return 0,tag.encode()+b"\nOK\n",b""
                return 0,json.dumps(payload).encode(),b""
            with patch.object(r,"_bounded",side_effect=fixture):
                if failure:
                    with self.assertRaises(RunUnavailable):
                        a.run(BASE,CASE,a.identity,fresh=True)
                else:
                    result=a.run(BASE,CASE,a.identity,fresh=True)
                    self.assertEqual((result.exit_code,result.stdout,result.stderr),(0,b"OK\n",b""))
        return seq

    def test_mock_transition_protocol_not_live_qualification(self):
        self.assertEqual(self._simulate(),["info","image","create","container","container","start","container","rm"])
        for mode in ("rootful","wrongimage","extra_mount","guard","oom","interrupted_create","foreign_label"):
            seq=self._simulate(mode)
            if mode in ("rootful","wrongimage","extra_mount","interrupted_create","foreign_label"):
                self.assertNotIn("start",seq)
            if mode=="foreign_label":
                self.assertNotIn("rm",seq)
            elif "create" in seq:
                self.assertEqual(seq[-1],"rm")

    def test_expired_task_blocks_all_further_starts(self):
        a=self._stub();a.deadline=time.monotonic()-1
        with patch.object(a,"_run",side_effect=AssertionError("must not be called")):
            with self.assertRaisesRegex(RunUnavailable,"wall budget"):
                a.run(BASE,CASE,a.identity,fresh=True)

    @unittest.skipUnless(os.environ.get("WEAK_HARNESS_PODMAN_SELFTEST")=="yes" and
                         Path(r.PODMAN).exists() and os.environ.get("WEAK_HARNESS_PODMAN_TEST_IMAGE"),
                         "opt-in supported local Podman + pinned preinstalled Python image required")
    def test_live_operator_authorized_benign_fixture(self):
        with tempfile.TemporaryDirectory() as root:
            runner=r.PodmanRunner(os.environ["WEAK_HARNESS_PODMAN_TEST_IMAGE"],
                                  {CASE.id:CASE.argv},repo_root=root)
            # If someone explicitly enables this on a target host, nonqualification
            # is a test failure (never a reported pass).
            result=runner.run(BASE,CASE,runner.identity,fresh=True)
            self.assertEqual((result.exit_code,result.stdout,result.stderr),(0,b"OK\n",b""))
