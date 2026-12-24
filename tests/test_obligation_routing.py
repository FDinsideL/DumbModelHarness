"""Measured-public witness routing: deterministic first-party controls, no model."""
import json, unittest
from dataclasses import replace
from harness import engine,guidance,repair,workspace as w
from harness.contract import Contract,Case,Source,Permission
from harness.verify import Observation
def tagged(value):
 return (json.dumps({"return":value},separators=(",",":"))+"\n").encode()
def case(id,kind,src,path,symbol,value):
 return Case(id,kind,("python",path,symbol),src,stdin='{"args":[],"kwargs":{}}',stdout=tagged(value).decode(),stderr="",exit_code=0)
class Routing(unittest.TestCase):
 def setup_subject(self,paths=("neutral.py","neutral.py","neutral.py")):
  funcs=("title","cap","net");sources=[Source("owner","owner","Change three known behaviors.")]
  sources.extend(Source(i,"owner","Change "+i+".") for i in ("trim","limit","fee"))
  cases=[case("trim-case","change","trim",paths[0],funcs[0],"word"),
         case("limit-case","change","limit",paths[1],funcs[1],4),
         case("fee-case","change","fee",paths[2],funcs[2],15),
         case("keep-upper","preserve","owner",paths[0],funcs[0],"ABC"),
         case("keep-mixed","preserve","owner",paths[0],funcs[0],"MiXeD"),
         case("keep-short","preserve","owner",paths[1],funcs[1],2),
         case("keep-zero","preserve","owner",paths[2],funcs[2],18)]
  files={}
  for path,symbol in zip(paths,funcs):
   files[path]=w.FileEntry((files[path].data if path in files else b"")+f"def {symbol}():\n    return 0\n\n".encode(),0o640)
  c=Contract("Change three known behaviors.",Permission(tuple(files),tuple(files)),tuple(sources),tuple(cases),change_obligations=("trim","limit","fee"))
  b=w.Snapshot(files,frozenset(files));return c,b
 def test_observed_original_and_candidate_regression_union(self):
  c,b=self.setup_subject();n=next(iter(b.files));raw=b.files[n].data
  draft=w.edit_exact(b,n,b.files[n].digest,raw,raw.replace(b"return 0",b"return 1",1));patch=w.patch(b,draft)
  class Runner:
   def run(self,t,case,env,*,fresh):
    bad0={"trim-case":" word ","limit-case":11,"fee-case":18}
    bad1={"limit-case":11,"fee-case":18,"keep-upper":"abc","keep-mixed":"mixed"}
    bad=bad0 if t==b else bad1
    return Observation(0,tagged(bad[case.id]) if case.id in bad else case.stdout.encode(),b"")
  rr=Runner();f=engine.observe_frame(b,c,"synthetic",rr,all_spans=True,anchored=True)
  self.assertEqual([r["symbol"] for r in f["source_leads"]["locations"]],["title","cap","net"])
  self.assertEqual(f["source_leads"]["preserve_case_ids"],["keep-upper","keep-mixed","keep-short","keep-zero"])
  self.assertNotIn("additional_preservation_failures",f["witness"])
  q=engine.check(b,patch,c,"synthetic",rr)
  r=repair.frame_after_failure(b,c,patch,q,all_spans=True,anchored=True,function_leads=True,line_ranges=True)
  self.assertEqual(r["candidate"],draft.digest)
  self.assertEqual(r["witness"]["id"],"keep-upper")
  self.assertEqual([v["id"] for v in r["witness"]["additional_preservation_failures"]],["keep-mixed"])
  self.assertIn("mixed",r["witness"]["additional_preservation_failures"][0]["actual"])
  self.assertEqual([row["first_failed_case"] for row in r["witness"]["confirmed_change_evidence"]],[None,"limit-case","fee-case"])
  self.assertEqual([s["symbol"] for s in r["source_leads"]["locations"]],["title","cap","net"])
  self.assertTrue(all(s["issued"].startswith("v1:") for s in r["source_leads"]["locations"]))
  self.assertEqual(w.apply_patch(draft,w.patch(draft,b)),b)
 def test_legacy_single_or_no_obligation_routes_only_primary(self):
  c,b=self.setup_subject()
  n=next(iter(b.files));sp=engine._spans(b,c.edit_paths,0,n)
  for declared in ((),("limit",)):
   one=replace(c,change_obligations=declared)
   wtn={"id":"keep-upper","kind":"preserve","confirmed_change_evidence":[{"source":"limit","first_failed_case":"limit-case"}],
        "additional_preservation_failures":[{"id":"keep-mixed"}]}
   _,_,_,lead=guidance.guided(b,one,wtn,sp,set(sp))
   self.assertEqual([x["symbol"] for x in lead["locations"]],["title"])
   bad={"id":"keep-upper","kind":"preserve","reason":"stdout","expected":"ABC","actual":"abc"}
   proof={"coverage":{"change_obligations":[{"candidate_state":"fail","source_id":"limit","required_case_ids":["limit-case"]}] if declared else []},
          "cases":[{"id":"limit-case","kind":"change","required":True,"verdict":"FAIL","expected":"4","actual":"11","reason":"stdout"},
                   {"id":"keep-mixed","kind":"preserve","required":True,"verdict":"FAIL","expected":"MiXeD","actual":"mixed","reason":"stdout"}]}
   signal=engine._obligation_signal(bad,proof)
   self.assertNotIn("additional_preservation_failures",signal)
   self.assertNotIn("additional_preservation_failures_truncated",signal)
   if not declared:self.assertEqual(signal,bad)
 def test_additional_preservation_summary_bounded_to_required_observations(self):
  wtn={"id":"primary","kind":"preserve","reason":"stdout","expected":"A","actual":"a"}
  changed=[{"id":k,"required":True,"kind":"change","verdict":"PASS"} for k in ("x","y")]
  failures=[{"id":"keep"+str(i),"required":True,"kind":"preserve","verdict":"FAIL","reason":"stdout","expected":"X"*400,"actual":"Y"*400} for i in range(9)]
  optional={**failures[0],"id":"optional","required":False}
  unknown={**failures[0],"id":"unknown","verdict":"UNKNOWN"}
  proof={"coverage":{"change_obligations":[{"candidate_state":"pass","source_id":k,"required_case_ids":[k]} for k in ("x","y")]},
         "cases":[*changed,optional,unknown,*failures]}
  out=engine._obligation_signal(wtn,proof)
  self.assertEqual([r["id"] for r in out["additional_preservation_failures"]],["keep"+str(i) for i in range(7)])
  self.assertTrue(out["additional_preservation_failures_truncated"])
  self.assertTrue(all(len(r["actual"])==180 and len(r["expected"])==180 for r in out["additional_preservation_failures"]))
 def test_read_budget_only_actual_issued_targets_and_owner_source_facts(self):
  c,b=self.setup_subject(("first.py","second.py","third.py"))
  spans=engine._spans(b,c.edit_paths,0,"first.py");first={next(iter(spans))}
  witness={"id":"trim-case","kind":"change","confirmed_change_evidence":[
     {"source":"trim","first_failed_case":"trim-case"},{"source":"limit","first_failed_case":"limit-case"},
     {"source":"wrong","first_failed_case":"fee-case"},{"source":"missing","first_failed_case":"missing"}]}
  _,shown,opened,lead=guidance.guided(b,c,witness,spans,first,spare_reads=0)
  self.assertEqual((shown,opened),(first,0))
  self.assertEqual([r["symbol"] for r in lead["locations"]],["title"])
  self.assertTrue(lead["incomplete_static_resolution"])
  self.assertNotIn("second.py",json.dumps(lead))
  _,shown,opened,lead=guidance.guided(b,c,witness,spans,first,spare_reads=2)
  self.assertEqual(opened,1);self.assertEqual(len(shown),2)
  self.assertEqual([r["symbol"] for r in lead["locations"]],["title","cap"])
  self.assertNotIn("third.py",json.dumps(lead))
  self.assertTrue(all(r["issued"] in shown for r in lead["locations"]))
 def test_bounded_hint_size_no_new_read_authority(self):
  files={};cases=[];sources=[Source("owner","owner","Change all seven behaviors.")];decl=[]
  for i in range(7):
   path=("pack_"+("X"*52)+"/nested_"+("Q"*50)+"/module_"+("Z"*48)+f"{i}.py");symbol="target_"+("Y"*46)+str(i);src=f"change-{i}"
   files[path]=w.FileEntry(f"def {symbol}():\n    return 0\n".encode(),0o640)
   sources.append(Source(src,"owner","Change "+str(i)))
   cases.append(case(src,"change",src,path,symbol,1));decl.append(src)
  cases.append(case("keep","preserve","owner",next(iter(files)),cases[0].argv[2],0))
  c=Contract("Change all seven behaviors.",Permission(tuple(files),tuple(files)),tuple(sources),tuple(cases),change_obligations=tuple(decl))
  b=w.Snapshot(files,frozenset(files));spans=engine._spans(b,c.edit_paths,0,next(iter(files)));show0={next(iter(spans))}
  witness={"id":decl[0],"kind":"change","confirmed_change_evidence":[{"source":s,"first_failed_case":s} for s in decl]}
  _,shown,opened,lead=guidance.guided(b,c,witness,spans,set(spans),spare_reads=0)
  self.assertEqual(opened,0);self.assertEqual(shown,set(spans))
  self.assertLessEqual(len(json.dumps(lead,ensure_ascii=True,separators=(",",":"))),2048)
  self.assertLessEqual(len(lead["locations"]),8)
  self.assertTrue(lead["incomplete_static_resolution"])
if __name__=="__main__":unittest.main()
