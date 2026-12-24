"""First-party neutral fixtures only. Host never runs subject functions."""
import json,os,tempfile,time,unittest
from dataclasses import replace
from pathlib import Path
from harness import _function_protocol as p, _function_wasi_worker as host
from harness import contract as C, function_wasi as F, package_wasi as P
from harness import package_acceptance as G, acceptance, engine, verify as V, workspace as W

PATH="fixture/touch.py"
INIT="fixture/__init__.py"
SOURCE=b"""def touch(items, **kwargs):
 meta=kwargs['meta']
 if meta['action']=='error':
  items.append(8)
  raise ValueError('ordinary')
 if meta['action']=='rebind':
  items=[]
  kwargs['meta']={}
  return len(items)
 items.append(3)
 meta['seen']=True
 if meta['action']=='none':return None
 return items
"""
OWNER=C.Source("owner","owner","Observe exact return and actual caller argument values.")
def inp(items,meta,opt=True):
    data={"args":[items],"kwargs":{"meta":meta}}
    if opt:data["observe"]=p.OBSERVE_ARGUMENTS
    return data
def outcome(ret,items,meta,opt=True,*,raises=False):
    tag={"raises" if raises else "return":ret}
    if opt:tag["arguments_after"]={"args":[items],"kwargs":{"meta":meta}}
    return p.dumps(tag).decode()+"\n"
def case(name,items,meta,ret,after,*,opt=True,kind="change",raises=False):
    return C.Case(name,kind,("python",PATH,"touch"),"owner",
                  stdin=p.dumps(inp(items,meta,opt)).decode(),
                  stdout=outcome(ret,*after,opt,raises=raises),stderr="",exit_code=0)
ROWS=(
    case("both",[1],{"action":"append"},[1,3],([1,3],{"action":"append","seen":True})),
    case("none",[],{"action":"none"},None,([3],{"action":"none","seen":True})),
    case("error",[1],{"action":"error"},"ValueError",([1,8],{"action":"error"}),raises=True,kind="preserve"),
    case("rebind",[9],{"action":"rebind"},0,([9],{"action":"rebind"}),kind="preserve"),
    case("legacy",[7],{"action":"append"},[7,3],([7,3],{"action":"append","seen":True}),opt=False,kind="preserve"),
)
def spec(rows=ROWS,package=False,**kw):
    return C.Contract(OWNER.text,C.Permission((INIT,PATH) if package else (PATH,),(PATH,)),
                      (OWNER,),tuple(rows),**kw)
def snap(src=SOURCE,package=False):
    files={PATH:W.FileEntry(src,0o644)}
    if package:files[INIT]=W.FileEntry(b"",0o644)
    return W.Snapshot(files,frozenset({PATH}))

class Static(unittest.TestCase):
    def test_selector_and_exact_owner_chosen_result_shape(self):
        x=inp([1],{"action":"append"});y=json.loads(ROWS[0].stdout)
        self.assertEqual(p.check_input(x),x); self.assertEqual(p.check_output(y,inputs=x),y)
        self.assertEqual(p.invocation(x),inp([1],{"action":"append"},False))
        for bad in (None,False,True,0,[],{},["caller-arguments"],"return",""):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                p.check_input({**x,"observe":bad})
        for bad in (dict(x,unused=1),{"observe":p.OBSERVE_ARGUMENTS,"args":[]},
                    {"observe":p.OBSERVE_ARGUMENTS,"kwargs":{}}):
            with self.assertRaises(ValueError):p.check_input(bad)
        for bad in ({"return":[1,3]}, {"raises":"ValueError"}, {"return":None,"raises":"ValueError","arguments_after":y["arguments_after"]},
                    {"return":1,"arguments_after":None},{"return":0,"arguments_after":{"args":[],"kwargs":x["kwargs"]}},
                    {"return":0,"arguments_after":{"args":[1],"kwargs":{}}},{"return":0,"arguments_after":{"kwargs":x["kwargs"],"args":[1]}},
                    {"return":0,"arguments_after":{"args":[1],"kwargs":x["kwargs"],"observe":True}},
                    {"raises":"RuntimeError","arguments_after":y["arguments_after"]}):
            with self.subTest(bad=bad),self.assertRaises(ValueError):p.check_output(bad,inputs=x)
        with self.assertRaises(ValueError):p.check_output(y,inputs=inp([1],{"action":"append"},False))
        self.assertEqual(p.check_output({"return":0}),{"return":0})
    def test_frame_rejects_wrong_mode_ticket_shape_limits_and_slots(self):
        x=inp([1],{"action":"append"});y=json.loads(ROWS[0].stdout);tok="fixture-ticket"
        packet=p.dumps([tok,y])+b"\n"
        self.assertEqual(host.function_result(0,packet,b"",tok,inputs=x)[1],ROWS[0].stdout.encode())
        for raw,newtok,inputs in ((packet,"wrong",x),(packet,tok,p.invocation(x)),
                                 (p.dumps([tok,{"return":None}])+b"\n",tok,x),
                                 (packet+b"\n",tok,x),
                                 (p.dumps([tok,{"return":0,"arguments_after":{"args":[1],"kwargs":{}}}])+b"\n",tok,x),
                                 (b'["fixture-ticket",{"return":1,"return":2}]\n',tok,x)):
            with self.subTest(raw=raw[:70]),self.assertRaises(host.Unsupported):
                host.function_result(0,raw,b"",newtok,inputs=inputs)
        for rc,err in ((1,b""),(0,b"noise")):
            with self.assertRaises(host.Unsupported):host.function_result(rc,packet,err,tok,inputs=x)
    def test_binding_and_mixed_mode_invocation_collisions(self):
        normal=ROWS[0];legacy=replace(normal,id="legacy_same",stdin=p.dumps(p.invocation(json.loads(normal.stdin))).decode(),stdout='{"return":[1,3]}\n')
        self.assertEqual(C._obligation_input(normal),C._obligation_input(legacy))
        self.assertNotEqual(spec([normal,ROWS[2]]).digest,spec([legacy,ROWS[2]]).digest)
        self.assertEqual(p.observation_profile((legacy,),"base"),"base")
        self.assertEqual(p.observation_profile((normal,),"base"),"base/caller-arguments-v1")
        with self.assertRaises(C.ContractError):
            c=spec([normal,replace(legacy,kind="preserve",stdout=None,stderr=None,exit_code=None,capture=("stdout",))])
            c.validate_capture_inputs(functions=True)
        alt=C.Source("alt","owner","Another obligation")
        with self.assertRaises(C.ContractError):
            C.Contract(OWNER.text,spec().scope,(OWNER,alt),(normal,replace(legacy,source_id="alt")),
                       change_obligations=("owner","alt"))
        for package,mapper in ((False,F._mapping),(True,P._mapping)):
            with self.assertRaises(V.RunUnavailable):mapper(spec([replace(normal,stdout=legacy.stdout),ROWS[2]],package))
            with self.assertRaises(V.RunUnavailable):mapper(spec([replace(legacy,stdout=normal.stdout),ROWS[2]],package))
        public=spec([normal,ROWS[2]],True); private=spec([replace(legacy,id="held"),replace(ROWS[3],id="held_keep")],True)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"private.json";path.write_text(private.canonical_json())
            with self.assertRaisesRegex(acceptance.AdmissionError,"distinct"):
                G.admit(path,G.admission_digest(snap(package=True),public,private),snap(package=True),public)
    def test_capture_requires_selected_argument_shape(self):
        c=replace(ROWS[2],stdout=None,stderr=None,exit_code=None,capture=("stdout",),allow_error=True)
        valid=V.Observation(0,ROWS[2].stdout.encode(),b"")
        self.assertEqual(V._base_status(valid,c,True),"ValueError")
        with self.assertRaises(V.RunUnavailable):V._base_status(V.Observation(0,b'{"raises":"ValueError"}\n',b""),c,True)

@unittest.skipUnless(os.getenv("HARNESS_WASI_TEST_DIR"),"requires pinned WASI assets")
class Native(unittest.TestCase):
    def run_profile(self,package):
        backend=P.PythonPackageRunner if package else F.PythonFunctionRunner
        source=snap(package=package);contract=spec(package=package)
        with backend(os.environ["HARNESS_WASI_TEST_DIR"],contract) as r:
            tmp=Path(r._tmp.name)
            self.assertTrue(r._profile.endswith("/caller-arguments-v1"))
            for row in ROWS:
                with self.subTest(package=package,id=row.id):
                    for _ in range(2):
                        got=r.run(source,row,r.environment)
                        self.assertEqual((got.exit_code,got.stdout,got.stderr),(0,row.stdout.encode(),b""))
            for body in ("items.append(items)", "items.append((1,2))", "items.append(float('nan'))",
                         "items.append('x'*7000)", "items.extend([0]*1019)", "items.append([[[[[[[[[[[[0]]]]]]]]]]]])",
                         "items.extend([0]*600)\n return items", "items.append(2)\n raise RuntimeError()",
                         "while True: pass","print('noise')"):
                bad=b"def touch(items, **kwargs):\n "+body.encode()+b"\n"
                with self.subTest(package=package,body=body),self.assertRaises(V.RunUnavailable):
                    r.run(snap(bad,package),ROWS[0],r.environment)
            # Legacy observation is unchanged even if a new unsupported/cyclic
            # state exists only in a caller argument and return is ordinary.
            bad=b"def touch(items, **kwargs):\n items.append(items)\n return None\n"
            self.assertEqual(r.run(snap(bad,package),ROWS[-1],r.environment).stdout,b'{"return":null}\n')
            with self.assertRaises(V.RunUnavailable):
                r.run(source,replace(ROWS[0],stdin=p.dumps(p.invocation(json.loads(ROWS[0].stdin))).decode()),r.environment)
            self.assertEqual(r.run(source,ROWS[0],r.environment).stdout,ROWS[0].stdout.encode())
        self.assertFalse(tmp.exists())
        self.assertEqual(source.files[PATH].data,SOURCE);self.assertEqual(source.files[PATH].mode,0o644)
    def test_direct(self):self.run_profile(False)
    def test_package(self):self.run_profile(True)
    def test_real_return_only_acceptance_vs_explicit_argument_preservation(self):
        # Return correction succeeds but private caller data is accidentally removed.
        old=b"def touch(items, **kwargs):\n return 'old'\n"
        bad=b"def touch(items, **kwargs):\n if kwargs['meta']['action']=='secret':items.clear()\n return 'new'\n"
        def fixture(opt):
            public=spec([case("change",[1],{"action":"public"},"new",([1],{"action":"public"}),opt=opt),
                         case("keep",[2],{"action":"keep"},"old",([2],{"action":"keep"}),opt=opt,kind="preserve")],True)
            private=spec([case("hidden_change",[7],{"action":"secret"},"new",([7],{"action":"secret"}),opt=opt),
                          case("hidden_keep",[9],{"action":"keep"},"old",([9],{"action":"keep"}),opt=opt,kind="preserve")],True)
            return public,private
        bad=bad.replace(b" return 'new'",b" return 'old' if kwargs['meta']['action']=='keep' else 'new'")
        before,after=snap(old,True),snap(bad,True)
        for opt in (False,True):
            public,private=fixture(opt)
            with tempfile.TemporaryDirectory() as d:
                path=Path(d)/"private.json";path.write_text(private.canonical_json())
                approval=G.admit(path,G.admission_digest(before,public,private),before,public)
                g=G.Gate(approval,before,public,os.environ["HARNESS_WASI_TEST_DIR"],time.monotonic()+150,lambda:True)
                result=g.execute(lambda r,e,deadline:engine.check(before,W.patch(before,after),public,e,r))
                self.assertNotIn("hidden_change",json.dumps(result));self.assertNotIn("hidden_keep",json.dumps(result))
                self.assertNotIn('"secret"',json.dumps(result))
                if opt:
                    self.assertEqual(result["status"],"no_verified_patch",result)
                    self.assertNotIn("patch",result)
                    self.assertEqual(result["acceptance"]["outcomes"],{"passed":1,"failed":1,"unavailable":0,"total":2})
                else:
                    self.assertEqual(result["status"],"observed_checks_passed",result)
                    self.assertEqual(W.apply_patch(before,result["patch"]).digest,after.digest)
                    self.assertEqual(W.apply_patch(after,W.patch(after,before)).digest,before.digest)
                self.assertEqual(before.files[PATH].data,old);self.assertEqual(before.files[PATH].mode,0o644)
