"""Regression controls for static guidance projection; no project execution."""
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
        # Public host API boundary; long revision labels are legal, not normal CLI usage.
        prefix="/".join(stem+ch*48 for stem,ch in (("archive_","a"),("catalog_","b"),("entries_","c")))
        paths=[prefix+"/column_"+ch*32+".py" for ch in "def"]
        symbols=["display_"+ch*45 for ch in "ghi"]
        modules=[p[:-3].replace("/",".") for p in paths]
        files={p:(f"from {modules[i+1]} import {symbols[i+1]}\ndef {symbols[i]}(v):\n    return {symbols[i+1]}(v)\n" if i<2 else f"def {symbols[i]}(v):\n    return v\n").encode() for i,p in enumerate(paths)}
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
                self.assertEqual(hint,expected);self.assertEqual((served,opened),(set(sp),2));self.assertNotIn("incomplete_static_resolution",hint)
                wider=list(ids);i=next(i for i,k in enumerate(wider) if len(k)<128);wider[i]+="x"
                c=contract(wider);served,opened,hint=project(b,c,sp,shown,witness,2)
                self.assertLessEqual(compact(hint),2048);self.assertTrue(hint["incomplete_static_resolution"])
                self.assertEqual(targets(hint)[0],(paths[0],symbols[0]));self.assertLess(opened,2)
                names=set(targets(hint));self.assertEqual(hint["preserve_case_ids"],[g.id for g in c.cases if g.kind=="preserve" and (g.argv[1],g.argv[2]) in names][:4])
