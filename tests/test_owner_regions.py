"""Owner region proof is distinct from finite behavioral correctness."""
import base64,json,unittest
from dataclasses import replace
from hashlib import sha256
from harness import workspace as ws,engine,verify,delivery,repair,line_edits as le,diff_packet,range_packet,unified,portable
from harness.contract import Contract,ContractError,Permission

F="toy.py"
RAW=b"""def requested(n):
    return n + 1

def protected(n):
    return n * 2
"""
GOOD=RAW.replace(b"n + 1",b"n + 2")
EXTRA=GOOD.replace(b"n * 2",b"n + n")
START=RAW.index(b"n + 1")
def snap(raw=RAW,mode=0o644):
    return ws.Snapshot({F:ws.FileEntry(raw,mode)},frozenset({F}))
def grant(path=F,raw=RAW,start=START,stop=START+5,operation="replace",mode=0o644,source_id="request"):
    return dict(path=path,start=start,stop=stop,source_sha256=sha256(raw).hexdigest(),mode=mode,operation=operation,source_id=source_id)
def contract(rows=None,*,base=None,with_cases=False):
    base=base or snap()
    d=json.loads(Contract.from_request("change only this part",read_paths=sorted(base.files),edit_paths=sorted(base.editable)).canonical_json())
    if rows is not None:d["scope"]["edit_regions"]=rows
    if with_cases:
        d["cases"]=[dict(id="change",kind="change",argv=["python",F,"requested"],stdout="2\n",exit_code=0,stderr="",source_id="request"),
                    dict(id="preserve",kind="preserve",argv=["python",F,"protected"],stdout="2\n",exit_code=0,stderr="",source_id="request")]
    return Contract.from_dict(d)
def action(span,old,new):
    return json.dumps({"action":"propose","edits":[dict(span=span,old=old,new=new)]})

class WholeContractRegionTests(unittest.TestCase):
    def setUp(self):
        self.b=snap();self.g=snap(GOOD);self.bad=snap(EXTRA)
        self.c=contract([grant()])
    def test_legacy_hash_and_new_roundtrip(self):
        old=contract()
        self.assertEqual(old.digest,"2c8e3d767104c825069dca1988d5b784e00811681dd7a1fe5f3cf1759cd6c7ea")
        self.assertNotIn("edit_regions",json.loads(old.canonical_json())["scope"])
        self.assertEqual(self.c,Contract.from_dict(json.loads(self.c.canonical_json())))
        self.assertNotEqual(old.digest,self.c.digest)
    def test_schema_no_implicit_widen_or_untrusted_source(self):
        for rows in [[],[grant(),grant()],[grant(path="other.py")],[grant(start=True)],[grant(mode=True)],
                     [grant(stop=START)],[grant(operation="insert")],[grant(source_id="missing")]]:
            with self.subTest(rows=rows),self.assertRaises(ContractError):contract(rows)
        d=json.loads(contract().canonical_json());d["scope"]["edit_regions"]=None
        with self.assertRaises(ContractError):Contract.from_dict(d)
        d["scope"]["edit_regions"]=[grant(source_id="guess")]
        d["sources"].append({"id":"guess","origin":"model","text":"not owner"})
        with self.assertRaises(ContractError):Contract.from_dict(d)
    def test_exact_first_region_and_scope(self):
        self.assertEqual(ws.enforce_regions(self.b,self.g,self.c)[0]["current_stop"],START+5)
        with self.assertRaisesRegex(ws.ScopeDenied,"protected_bytes"):ws.enforce_regions(self.b,self.bad,self.c)
        for invalid in [snap(GOOD,0o600),ws.Snapshot({},frozenset()),
                        ws.Snapshot({**self.g.files,"other.py":ws.FileEntry(b"x",0o644)},self.g.editable)]:
            with self.assertRaises(ws.ScopeDenied):ws.enforce_regions(self.b,invalid,self.c)
        # Repeated text does not make alignment ambiguous. Only the selected occurrence can change.
        data=b"X ab X ab X"
        c=contract([grant(raw=data,start=2,stop=4)],base=snap(data))
        ws.enforce_regions(snap(data),snap(b"X ABC X ab X"),c)
        with self.assertRaises(ws.ScopeDenied):ws.enforce_regions(snap(data),snap(b"X ab X ABC X"),c)
    def test_stale_original_or_mode(self):
        for original in (snap(RAW+b"# new\n"),snap(RAW,0o600)):
            with self.assertRaisesRegex(ws.ScopeDenied,"stale_original_pin"):
                ws.enforce_regions(original,original,self.c)
    def test_length_change_empty_overlap_and_operations(self):
        new=RAW[:START]+b"(n + 2) * 1"+RAW[START+5:]
        row=ws.enforce_regions(self.b,snap(new),self.c)[0]
        self.assertEqual(row["current_stop"],START+len(b"(n + 2) * 1"))
        deleted=RAW[:START]+RAW[START+5:]
        with self.assertRaisesRegex(ws.ScopeDenied,"operation_mismatch"):ws.enforce_regions(self.b,snap(deleted),self.c)
        dc=contract([grant(operation="delete")]);ws.enforce_regions(self.b,snap(deleted),dc)
        with self.assertRaises(ws.ScopeDenied):ws.enforce_regions(self.b,self.g,dc)
        ic=contract([grant(stop=START,operation="insert")])
        ws.enforce_regions(self.b,snap(RAW[:START]+b"1+"+RAW[START:]),ic)
        with self.assertRaises(ws.ScopeDenied):ws.enforce_regions(self.b,self.g,ic)
        # Explicit deletion of whole contents is not deletion of the file path.
        wc=contract([grant(start=0,stop=len(RAW),operation="delete")])
        ws.enforce_regions(self.b,snap(b""),wc)
        with self.assertRaises(ws.ScopeDenied):ws.enforce_regions(self.b,ws.Snapshot({},frozenset()),wc)
        ec=contract([grant(raw=b"",start=0,stop=0,operation="insert")],base=snap(b""))
        ws.enforce_regions(snap(b""),snap(b"first"),ec)
        short=b"aaaa";sc=contract([grant(raw=short,start=2,stop=2,operation="insert")],base=snap(short))
        # Prefix and suffix matching alone would allow overlap in 'aaa'; length inequality prevents it.
        with self.assertRaises(ws.ScopeDenied):ws.enforce_regions(snap(short),snap(b"aaa"),sc)
    def test_utf8_crlf_boundaries_and_new_cross_seam(self):
        raw="aβ\r\nZ".encode();b=snap(raw)
        for a,z in [(2,3),(4,5)]:
            c=contract([grant(raw=raw,start=a,stop=z)],base=b)
            with self.assertRaisesRegex(ws.ScopeDenied,"invalid_original_boundary"):ws.enforce_regions(b,b,c)
        raw=b"xY\nz";b=snap(raw);c=contract([grant(raw=raw,start=1,stop=2)],base=b)
        with self.assertRaisesRegex(ws.ScopeDenied,"invalid_candidate_boundary"):ws.enforce_regions(b,snap(b"x\r\nz"),c)
        raw=b"A\rx\nB";b=snap(raw);c=contract([grant(raw=raw,start=2,stop=3,operation="delete")],base=b)
        with self.assertRaisesRegex(ws.ScopeDenied,"invalid_candidate_boundary"):ws.enforce_regions(b,snap(b"A\r\nB"),c)
        with self.assertRaisesRegex(ws.ScopeDenied,"utf8"):ws.enforce_regions(self.b,snap(RAW[:START]+b"\xff"+RAW[START+5:]),self.c)
    def test_multi_file_and_read_only(self):
        base=ws.Snapshot({F:ws.FileEntry(RAW,0o644),"second.py":ws.FileEntry(b"hello",0o600),"keep.txt":ws.FileEntry(b"keep",0o640)},frozenset({F,"second.py"}))
        with self.assertRaises(ContractError):contract([grant()],base=base)
        c=contract([grant(),grant(path="second.py",raw=b"hello",start=0,stop=5,mode=0o600)],base=base)
        good=ws.Snapshot({F:ws.FileEntry(GOOD,0o644),"second.py":ws.FileEntry(b"world",0o600),"keep.txt":base.files["keep.txt"]},base.editable)
        self.assertEqual(len(ws.enforce_regions(base,good,c)),2)
        bad=ws.Snapshot({**good.files,"keep.txt":ws.FileEntry(b"changed",0o640)},base.editable)
        with self.assertRaises(ws.ScopeDenied):ws.enforce_regions(base,bad,c)
    def test_direct_proposals_and_packet_frames(self):
        frame=engine.diagnostic(self.b,self.c,[],anchored=True,all_spans=True)
        self.assertIn("owner_edit_regions",json.dumps(frame["messages"]))
        span=frame["shown"][0]
        good=engine.diagnostic(self.b,self.c,[],anchored=True,all_spans=True,action=action(span,"n + 1","n + 2"),expected_base=self.b.digest,expected_contract=self.c.digest)
        self.assertEqual(ws.apply_patch(self.b,good["diagnostic_patch"]),self.g)
        for anchored,action_ in [(True,action(span,"n * 2","n + n")),
            (False,json.dumps({"action":"propose","edits":[{"span":"v0:s1","replacement":EXTRA.decode()}]}))]:
            with self.assertRaises(ws.ScopeDenied):
                engine.diagnostic(self.b,self.c,[],anchored=anchored,all_spans=True,action=action_,expected_base=self.b.digest,expected_contract=self.c.digest)
        v=le.issue(self.b,self.c,self.b.digest,F,0,len(RAW))
        good=le.apply(self.b,self.c,self.b.digest,{v.id:v},[dict(view=v.id,first=2,last=2,new_lines=["    return n + 2"])])
        self.assertEqual(good,self.g)
        with self.assertRaises(ws.ScopeDenied):
            le.apply(self.b,self.c,self.b.digest,{v.id:v},[dict(view=v.id,first=5,last=5,new_lines=["    return n + n"])])
    def test_retained_repair_and_unified_sparse_static(self):
        for candidate in (self.g,self.bad):
            if candidate is self.bad:
                with self.assertRaises(ws.ScopeDenied):diff_packet.render(self.b,candidate,self.c,[F])
                with self.assertRaises(ws.ScopeDenied):range_packet.render(self.b,candidate,self.c,[(F,1,5)])
            else:
                diff_packet.render(self.b,candidate,self.c,[F]);range_packet.render(self.b,candidate,self.c,[(F,1,5)])
        f=diff_packet.render(self.b,self.b,self.c,[F])
        with self.assertRaises(ws.ScopeDenied):diff_packet.submit(self.b,self.b,self.c,[F],f["frame_digest"],ws.patch(self.b,self.bad).encode())
        rf=range_packet.render(self.b,self.b,self.c,[(F,1,5)])
        with self.assertRaises(ws.ScopeDenied):range_packet.submit(self.b,self.b,self.c,[(F,1,5)],rf["frame_digest"],json.dumps({"action":"propose","edits":[dict(view=rf["view_ids"][0],first=5,last=5,new_lines=["    return n + n"])]}))
        with self.assertRaises(ws.ScopeDenied):repair.compose(self.b,self.c,ws.patch(self.b,self.bad),[],action("v1:s1","n + 2","n + 3"),self.b.digest,self.c.digest,self.bad.digest,anchored=True)
        repair_contract=contract([grant()],with_cases=True)
        with self.assertRaises(ws.ScopeDenied):repair.compose(self.b,repair_contract,ws.patch(self.b,self.g),[],action("v1:s1","n * 2","n + n"),self.b.digest,repair_contract.digest,self.g.digest,anchored=True)
        v=le.issue(self.g,self.c,self.b.digest,F,0,len(GOOD))
        with self.assertRaisesRegex(ws.ScopeDenied,"exact_original_snapshot"):
            le.apply(self.g,self.c,self.b.digest,{v.id:v},[dict(view=v.id,first=2,last=2,new_lines=["    return n + 3"])])
        valid=le.apply(self.g,self.c,self.b.digest,{v.id:v},[dict(view=v.id,first=2,last=2,new_lines=["    return n + 3"])],original=self.b)
        self.assertEqual(valid.files[F].data,RAW.replace(b"n + 1",b"n + 3"))
    def test_sparse_disjoint_regions_readonly_in_memory(self):
        windows=[(F,1,1),(F,2,2),(F,5,5)]
        f=range_packet.render(self.b,self.b,self.c,windows)
        self.assertEqual([item["writable"] for item in f["windows"]],[False,True,False])
        self.assertIsNone(f["windows"][0]["view_id"]);self.assertIsNone(f["windows"][2]["view_id"])
        self.assertEqual(f["view_ids"],[f["windows"][1]["view_id"]])
        self.assertIn("[read-only context; no edit view ID]",f["messages"][1]["content"])
        with self.assertRaisesRegex(ValueError,"no writable range views issued"):
            range_packet.render(self.b,self.b,self.c,[windows[0],windows[2]])
        with self.assertRaisesRegex(ValueError,"no writable range views issued"):
            range_packet.submit(self.b,self.b,self.c,[windows[0],windows[2]],f["frame_digest"],
                                json.dumps({"action":"propose","edits":[]}))
        selected=f["view_ids"][0]
        r=range_packet.submit(self.b,self.b,self.c,windows,f["frame_digest"],
                              json.dumps({"action":"propose","edits":[dict(view=selected,first=1,last=1,new_lines=["    return n + 2"])]}))
        self.assertEqual(ws.apply_patch(self.b,r["diagnostic_patch"]),self.g)
        self.assertEqual(ws.apply_patch(self.g,ws.patch(self.g,self.b)),self.b)
        legacy=range_packet.render(self.b,self.b,contract(),windows)
        self.assertEqual([item["writable"] for item in legacy["windows"]],[True,True,True])

        # An existing, explicitly granted test fixture is editable data, not
        # a request to execute tests. All other proposal limits still apply.
        with self.subTest(existing_fixture=True):
            target,guide="tests/test_fixture.json","tests/reference.json"
            raw=b'{\r\n  "expected": 1,\r\n  "keep": true\r\n}\r\n'
            files={target:ws.FileEntry(raw,0o640),guide:ws.FileEntry(b"{}\n",0o444)}
            base=ws.Snapshot(files,frozenset({target}))
            doc=json.loads(Contract.from_request("Change the existing fixture expected value to 2 only.",
                           read_paths=[target,guide],edit_paths=[target]).canonical_json())
            pos=raw.index(b"1")
            doc["scope"]["edit_regions"]=[grant(path=target,raw=raw,start=pos,stop=pos+1,mode=0o640)]
            c=Contract.from_dict(doc)
            windows=[(target,1,4),(guide,1,1)]
            f=range_packet.render(base,base,c,windows)
            policy=f["messages"][0]["content"]
            restriction="No anchors/diffs, prose, commands, new files or test runs."
            self.assertTrue(policy.endswith(restriction+" This is a proposal, not a verified patch."))
            self.assertEqual(len(restriction.encode()),58)
            self.assertEqual(f["prompt_bytes"],sum(len(m["content"].encode()) for m in f["messages"]))
            self.assertEqual([item["writable"] for item in f["windows"]],[True,False])
            self.assertIsNone(f["windows"][1]["view_id"])
            selected,=f["view_ids"]
            legal=dict(view=selected,first=2,last=2,new_lines=['  "expected": 2,'])
            def submit(obj):
                return range_packet.submit(base,base,c,windows,f["frame_digest"],json.dumps(obj))
            proposed=submit({"action":"propose","edits":[legal]})
            candidate=ws.apply_patch(base,proposed["diagnostic_patch"])
            self.assertEqual(candidate.files,{**files,target:ws.FileEntry(raw.replace(b"1",b"2"),0o640)})
            self.assertEqual(ws.apply_patch(candidate,ws.patch(candidate,base)),base)
            self.assertEqual((proposed["range_receipt"]["observed_checks"],proposed["range_receipt"]["original_written"]),(0,False))
            with self.assertRaisesRegex(ValueError,"expected one range proposal"):
                submit({"action":"propose","edits":[legal],"run_tests":True})
            with self.assertRaisesRegex(ValueError,"invalid window path"):
                range_packet.render(base,base,c,[(target,1,4),("tests/new_fixture.json",1,1)])
            with self.assertRaisesRegex(ws.ScopeDenied,"protected_bytes"):
                submit({"action":"propose","edits":[legal,dict(view=selected,first=3,last=3,
                                                               new_lines=['  "keep": false'])]})
            self.assertEqual(base.files,files)

        # The nonempty array contains one string per physical row, including
        # blank rows. Deletion can retain a compatible adjacent row; the
        # whole array cannot be empty and the owner region still binds bytes.
        target,guide="fixture.txt","reference.txt"
        raw=b"before\r\nobsolete\r\nkeep\r\nafter\r\n"
        files={target:ws.FileEntry(raw,0o640),guide:ws.FileEntry(b"reference\n",0o444)}
        base=ws.Snapshot(files,frozenset({target}))
        start=raw.index(b"obsolete");stop=start+len(b"obsolete\r\n")
        windows=[(target,1,4),(guide,1,1)]
        for operation,last,rows,expected in (
                ("replace",2,["first","","second"],b"before\r\nfirst\r\n\r\nsecond\r\nkeep\r\nafter\r\n"),
                ("replace",2,[""],b"before\r\n\r\nkeep\r\nafter\r\n"),
                ("delete",3,["keep"],b"before\r\nkeep\r\nafter\r\n")):
            with self.subTest(operation=operation,rows=rows):
                doc=json.loads(Contract.from_request(
                    "Replace or remove only the obsolete fixture row as selected.",
                    read_paths=[target,guide],edit_paths=[target]).canonical_json())
                doc["scope"]["edit_regions"]=[grant(path=target,raw=raw,start=start,stop=stop,
                                                  operation=operation,mode=0o640)]
                c=Contract.from_dict(doc)
                f=range_packet.render(base,base,c,windows)
                selected,=f["view_ids"]
                def submit(replacement):
                    wire=json.dumps({"action":"propose","edits":[dict(view=selected,first=2,last=last,
                                                                      new_lines=replacement)]})
                    return range_packet.submit(base,base,c,windows,f["frame_digest"],wire)
                proposed=submit(rows)
                candidate=ws.apply_patch(base,proposed["diagnostic_patch"])
                self.assertEqual(candidate.files,{**files,target:ws.FileEntry(expected,0o640)})
                inverse=ws.patch(candidate,base)
                self.assertEqual(sha256(inverse.encode()).hexdigest(),proposed["inverse_sha256"])
                self.assertEqual(ws.apply_patch(candidate,inverse),base)
                self.assertEqual((proposed["range_receipt"]["observed_checks"],proposed["range_receipt"]["original_written"]),(0,False))
                for separator in ("\n","\r","\r\n","\0"):
                    with self.subTest(separator=repr(separator)),self.assertRaisesRegex(ValueError,"line contents"):
                        submit(["first"+separator+"second"])
                with self.assertRaisesRegex(ValueError,"invalid range or rows"):
                    submit([])
                if operation=="delete":
                    with self.assertRaises(ws.ScopeDenied):
                        submit(["changed adjacent row"])
                self.assertEqual(base.files,files)

    def test_portable_and_structured_fail_closed(self):
        bundle={"schema":1,"contract":json.loads(self.c.canonical_json()),"files":{F:{"base64":base64.b64encode(RAW).decode(),"mode":0o644}}}
        with self.assertRaises(ws.ScopeDenied):
            portable.request("inspect",json.dumps({**bundle,"patch":ws.patch(self.b,self.bad)}).encode())
        ok=portable.request("inspect",json.dumps({**bundle,"patch":ws.patch(self.b,self.g)}).encode())
        self.assertEqual(ok["candidate"],self.g.digest)
        with self.assertRaisesRegex(ValueError,"structured whole-file"):
            portable.request("frame",json.dumps({**bundle,"schema":2,"policy":{}}).encode())
    def test_verifier_precheck_no_subject_and_delivery_independent_gate(self):
        c=contract([grant()],with_cases=True);old=contract(with_cases=True)
        class Runner:
            calls=0
            def run(self,tree,case,env,*,fresh):
                self.calls+=1
                val=b"2\n" if case.kind=="preserve" or b"n + 2" in tree.files[F].data else b"1\n"
                return verify.Observation(0,val,b"")
        r=Runner()
        v=verify.verify(self.b,self.bad,c,"test-env",r)
        self.assertEqual(v.verdict,"UNKNOWN");self.assertEqual(r.calls,0)
        with self.assertRaises(ws.ScopeDenied):engine.check(self.b,ws.patch(self.b,self.bad),c,"test-env",r)
        self.assertEqual(r.calls,0)
        # Even a fully bound otherwise-green report must not deliver this out-of-region patch.
        report=engine.check(self.b,ws.patch(self.b,self.bad),old,"test-env",r)
        self.assertEqual(report["status"],"observed_checks_passed")
        report["contract"]=c.digest;proof=report["verification"]
        proof["binding"]=dict(verify._binding(self.b,self.bad,c,"test-env"))
        del proof["evidence_id"];proof["evidence_id"]=verify._hash(proof)
        sanitized=delivery.validate_delivery(report,self.b,c,"test-env")
        self.assertEqual(sanitized["status"],"unverified");self.assertNotIn("patch",sanitized)
        correct=engine.check(self.b,ws.patch(self.b,self.g),c,"test-env",r)
        safe=delivery.validate_delivery(correct,self.b,c,"test-env")
        self.assertTrue(safe["owner_region_scope"]["protected_original_bytes_unchanged"])

    def test_tampered_diagnostic_delivery_no_artifact(self):
        for tree in (self.g,self.bad):
            patch=ws.patch(self.b,tree)
            report=engine._answer("unverified","diagnostic_proposal_only",self.b,self.c,"not_executed",observed_checks=0,
                     candidate=tree.digest,diagnostic_patch=patch,diagnostic_patch_sha256=sha256(patch.encode()).hexdigest())
            out=delivery.validate_delivery(report,self.b,self.c,"not_executed")
            if tree is self.g:
                self.assertEqual(out.get("diagnostic_patch"),patch)
            else:
                self.assertEqual(out["reason"],"invalid_delivery_binding")
                self.assertNotIn("diagnostic_patch",out)
            stale=delivery.validate_delivery({**report,"candidate":"0"*64},self.b,self.c,"not_executed")
            self.assertNotIn("diagnostic_patch",stale)
