"""Regression controls for static guidance projection; no project execution."""
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from harness import engine, guidance, localize, model, workspace as w
from harness.contract import Case, Contract, Permission, Source


def compact(value):
    return len(json.dumps(value,ensure_ascii=True,separators=(",",":")).encode("ascii"))


def project(snapshot,contract,spans,shown,witness,reads):
    result,served,opened,hint=guidance.guided(snapshot,contract,witness,spans,shown,spare_reads=reads)
    assert opened==len(served-set(shown))<=reads
    assert set(shown)<=served<=set(spans)
    assert served==set(shown)|{loc["issued"] for loc in hint["locations"]}
    assert result==dict(witness,source_leads=hint)
    assert all(spans[loc["issued"]].write==loc["writable"] for loc in hint["locations"])
    return served,opened,hint


def targets(hint):
    return [(loc["path"],loc["symbol"]) for loc in hint["locations"]]


def example(multi=False,many=False):
    entry="catalog/header.py";helper="catalog/render.py";peer="catalog/footer.py"
    files={entry:b"from .render import render\ndef header(value):\n    return render(value)\n",
           helper:b"def render(value):\n    return value\n",peer:b"def footer(value):\n    return value\n"}
    sources=[Source("request","owner","Correct the header."),Source("approved","repo","Preserve approved rendering.","facts.md:1","request"),
             Source("reference","repo","Unauthoritative observation.","facts.md:2")]
    cases=[Case("header-change","change",("python",entry,"header"),"request",stdout="new")]
    if multi:
        sources.append(Source("footer-request","owner","Correct the footer."))
        cases.append(Case("footer-change","change",("python",peer,"footer"),"footer-request",stdout="new"))
    cases.extend(Case(f"render-keep-{i}","preserve",("python",helper,"render"),"request") for i in range(4 if many else 1))
    cases.extend((Case("header-keep","preserve",("python",entry,"header"),"approved"),
                  Case("optional-header","preserve",("python",entry,"header"),"request",required=False),
                  Case("reference-only","preserve",("python",entry,"header"),"reference"),
                  Case("nonexact-header","preserve",("python",entry,"header","extra"),"request")))
    if multi:cases.append(Case("footer-keep","preserve",("python",peer,"footer"),"request"))
    contract=Contract(sources[0].text,Permission(tuple(files),(entry,)),tuple(sources),tuple(cases),
                      change_obligations=("request","footer-request") if multi else ())
    snapshot=w.Snapshot({p:w.FileEntry(b,0o644) for p,b in files.items()},frozenset((entry,)))
    spans=engine._spans(snapshot,contract.edit_paths,0,entry);shown={next(iter(spans))}
    witness={"id":"header-change","kind":"change","verdict":"FAIL"}
    if multi:witness["confirmed_change_evidence"]=[{"source":"request","first_failed_case":"header-change"},{"source":"footer-request","first_failed_case":"footer-change"}]
    return snapshot,contract,spans,shown,witness,(entry,helper,peer)


class GuidanceProjection(unittest.TestCase):
    def test_refill_guards_after_projection_in_both_routes(self):
        for multi in (False,True):
            with self.subTest(multi=multi):
                b,c,sp,shown,wt,(entry,_,_)=example(multi,many=True)
                served,opened,hint=project(b,c,sp,shown,wt,0)
                self.assertEqual((served,opened),(shown,0))
                self.assertEqual(targets(hint),[(entry,"header")])
                self.assertEqual(hint["preserve_case_ids"],["header-keep"])
                self.assertTrue(hint["incomplete_static_resolution"])

    def test_unavailable_ambiguous_and_invalid_locations_mark_incomplete(self):
        b,c,sp,shown,wt,(entry,helper,_)=example()
        missing={k:v for k,v in sp.items() if v.path!=helper}
        duplicate=dict(sp,**{"v0:s99":next(v for v in sp.values() if v.path==helper)})
        for catalogue in (missing,duplicate):
            with self.subTest(catalogue=len(catalogue)):
                served,opened,hint=project(b,c,catalogue,shown,wt,2)
                self.assertEqual((served,opened),(shown,0))
                self.assertEqual(targets(hint),[(entry,"header")])
                self.assertEqual(hint["preserve_case_ids"],["header-keep"])
                self.assertTrue(hint["incomplete_static_resolution"])
        def invalid(*args,**kwargs):
            meta=localize.localize(*args,**kwargs)
            for loc in meta["locations"]:
                if loc["path"]==helper:loc["end"]=1000
            return meta
        with patch.object(guidance,"localize",invalid):
            served,opened,hint=project(b,c,sp,shown,wt,2)
        self.assertEqual((served,opened),(shown,0))
        self.assertEqual(targets(hint),[(entry,"header")])
        self.assertEqual(hint["preserve_case_ids"],["header-keep"])
        self.assertTrue(hint["incomplete_static_resolution"])
        self._check_definition_coverage()

    def _check_definition_coverage(self):
        path="demo.py";owner=Source("request","owner","Correct the result.")
        case=Case("change","change",("python",path,"clean"),"request",stdout="new")
        witness={"id":"change","kind":"change","verdict":"FAIL"}
        for sep,bom,writable in ((b"\n",b"",True),(b"\r\n",b"\xef\xbb\xbf",False)):
            for helper in (False,True):
                with self.subTest(sep=sep,writable=writable,helper=helper):
                    rows=[b"def clean(value):",*([b"    # "+b"x"*80]*20),
                          b"    return helper(value)" if helper else b"    return value"]
                    if helper:rows.append(b"def helper(value): return value")
                    raw=bom+sep.join(rows)+sep
                    editable=(path,) if writable else ()
                    b=w.Snapshot({path:w.FileEntry(raw,0o644)},frozenset(editable))
                    c=Contract(owner.text,Permission((path,),editable),(owner,),(case,))
                    sp=engine._spans(b,editable,0,path);first,tail=sp;shown={first}
                    target={"path":path,"symbol":"clean","start":1,"end":22,
                            "basis":"authorized case target","writable":writable,"issued":first}
                    complete={"basis":"static call sites, not an execution trace",
                              "locations":[target],"preserve_case_ids":[]}
                    if helper:
                        complete["locations"].append(dict(target,symbol="helper",start=23,end=23,
                                                          basis="possible local call",issued=tail))
                    partial={**complete,"locations":[dict(target,definition_complete=False)]}
                    if helper:partial["incomplete_static_resolution"]=True
                    self.assertEqual(project(b,c,sp,shown,witness,0),(shown,0,partial))
                    self.assertEqual(project(b,c,sp,set(sp),witness,0),(set(sp),0,complete))
                    # An ordinary retained helper may already open the remaining bytes.
                    self.assertEqual(project(b,c,sp,shown,witness,1),
                                     (set(sp),1,complete) if helper else (shown,0,partial))
                    if not helper:
                        stale=dict(sp,**{tail:replace(sp[tail],old=b"?"*len(sp[tail].old))})
                        self.assertEqual(project(b,c,stale,set(sp),witness,0),(set(sp),0,partial))
        # The existing chunker omits an oversized physical line. Even every
        # available span being served cannot establish complete source coverage.
        raw=b"def clean(value):\n    # "+b"x"*4000+b"\n    return value\n"
        b=w.Snapshot({path:w.FileEntry(raw,0o644)},frozenset((path,)))
        c=Contract(owner.text,Permission((path,),(path,)),(owner,),(case,))
        sp=engine._spans(b,(path,),0,path);first,tail=sp
        self.assertLess(sp[first].stop,sp[tail].start)
        served,opened,hint=project(b,c,sp,set(sp),witness,0)
        self.assertEqual((served,opened),(set(sp),0))
        self.assertIs(hint["locations"][0]["definition_complete"],False)
        for unavailable in (dict(witness,verdict="UNKNOWN"),dict(witness,id="absent"),{}):
            with self.subTest(unavailable=unavailable):
                self.assertEqual(guidance.guided(b,c,unavailable,sp,{first},spare_reads=2),
                                 (unavailable,{first},0,None))

    def test_target_priority_read_charges_and_complete_guard_order(self):
        b,c,sp,shown,wt,(entry,helper,peer)=example(multi=True)
        served,opened,hint=project(b,c,sp,shown,wt,1)
        self.assertEqual(targets(hint),[(entry,"header"),(peer,"footer")])
        self.assertEqual(hint["preserve_case_ids"],["header-keep","footer-keep"])
        self.assertEqual(opened,1);self.assertTrue(hint["incomplete_static_resolution"])
        served,opened,hint=project(b,c,sp,shown,wt,2)
        self.assertEqual(targets(hint),[(entry,"header"),(peer,"footer"),(helper,"render")])
        self.assertEqual(hint["preserve_case_ids"],["render-keep-0","header-keep","footer-keep"])
        self.assertEqual((served,opened),(set(sp),2));self.assertNotIn("incomplete_static_resolution",hint)

    def test_exact_complete_metadata_boundary_and_dropped_read(self):
        for partial in (False,True):
            with self.subTest(partial=partial):self._check_metadata_boundary(partial)

    def _check_metadata_boundary(self,partial):
        # Public host API boundary; long revision labels are legal, not normal CLI usage.
        prefix="/".join(stem+ch*48 for stem,ch in (("archive_","a"),("catalog_","b"),("entries_","c")))
        paths=[prefix+"/column_"+ch*32+".py" for ch in "def"]
        symbols=["display_"+ch*45 for ch in "ghi"]
        modules=[p[:-3].replace("/",".") for p in paths]
        files={p:(f"from {modules[i+1]} import {symbols[i+1]}\ndef {symbols[i]}(v):\n    return {symbols[i+1]}(v)\n" if i<2 else f"def {symbols[i]}(v):\n    return v\n").encode() for i,p in enumerate(paths)}
        if partial:
            rows=files[paths[0]].splitlines(keepends=True)
            files[paths[0]]=b"".join(rows[:2])+((b"    # "+b"x"*80+b"\n")*20)+b"".join(rows[2:])
        b=w.Snapshot({p:w.FileEntry(v,0o644) for p,v in files.items()},frozenset((paths[0],)))
        sp=engine._spans(b,(paths[0],),10**185,paths[0]);self.assertTrue(all(model._id(k) for k in sp));shown={next(iter(sp))}
        for multi in (False,True):
            with self.subTest(multi=multi):
                source_ids=[f"request-{i}" for i in range(3 if multi else 1)]
                sources=tuple(Source(s,"owner",f"Correct target {i}.") for i,s in enumerate(source_ids))
                changes=[Case(f"change-{i}","change",("python",paths[i],symbols[i]),s,stdout="new") for i,s in enumerate(source_ids)]
                locations=[{"path":p,"symbol":symbols[i],"start":2 if i<2 else 1,"end":3 if i<2 else 2,
                            "basis":"authorized case target" if multi or i==0 else "possible imported call","writable":i==0,
                            "issued":next(k for k,v in sp.items() if v.path==p)} for i,p in enumerate(paths)]
                if partial:locations[0].update(end=23,definition_complete=False)
                expected_shown={loc["issued"] for loc in locations}
                self.assertEqual(len(sp),4 if partial else 3)
                ids=[f"keep{i}" for i in range(4)]
                expected={"basis":"static call sites, not an execution trace","locations":locations,"preserve_case_ids":ids}
                remaining=2048-compact(expected);self.assertGreater(remaining,0)
                # Fix one exact boundary roster by simple known ASCII-length arithmetic.
                for i,k in enumerate(ids):
                    n=min(remaining,128-len(k));ids[i]=k+"z"*n;remaining-=n
                self.assertEqual(remaining,0);self.assertEqual(compact(expected),2048)
                def contract(guards):
                    cases=changes+[Case(k,"preserve",("python",paths[i%3],symbols[i%3]),source_ids[0]) for i,k in enumerate(guards)]
                    return Contract(sources[0].text,Permission(tuple(paths),(paths[0],)),sources,tuple(cases),change_obligations=tuple(source_ids) if multi else ())
                witness={"id":"change-0","kind":"change","verdict":"FAIL"}
                if multi:witness["confirmed_change_evidence"]=[{"source":s,"first_failed_case":f"change-{i}"} for i,s in enumerate(source_ids)]
                c=contract(ids);served,opened,hint=project(b,c,sp,shown,witness,2)
                self.assertEqual(hint,expected);self.assertEqual((served,opened),(expected_shown,2));self.assertNotIn("incomplete_static_resolution",hint)
                wider=list(ids);i=next(i for i,k in enumerate(wider) if len(k)<128);wider[i]+="x"
                c=contract(wider);served,opened,hint=project(b,c,sp,shown,witness,2)
                self.assertLessEqual(compact(hint),2048);self.assertTrue(hint["incomplete_static_resolution"])
                self.assertEqual(targets(hint)[0],(paths[0],symbols[0]));self.assertLess(opened,2)
                if partial:self.assertIs(hint["locations"][0]["definition_complete"],False)
                names=set(targets(hint));self.assertEqual(hint["preserve_case_ids"],[g.id for g in c.cases if g.kind=="preserve" and (g.argv[1],g.argv[2]) in names][:4])
