"""Offline by default, patch-only. No command writes to a user checkout."""
import argparse
from contextlib import nullcontext
from dataclasses import asdict
from hashlib import sha256
import json
import os
import platform
from pathlib import Path
import stat
import sys
import time

from . import __version__, anchors, engine, workspace
from .artifacts import publish as _output
from .contract import load_contract
from .model import LocalAdapter, NativeEditError
from .verify import UnavailableRunner, RunUnavailable
from . import execution, delivery, preservation


def _regular_text(path, limit):
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        meta = os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
            raise ValueError("bounded regular file required")
        raw = f.read(limit+1)
        if len(raw) > limit:
            raise ValueError("input too large")
    return raw.decode("utf-8")


def _emit(value):
    print(json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False))


def _args(argv):
    p = argparse.ArgumentParser(prog="weak-harness", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    subs = p.add_subparsers(dest="command", required=True)
    subs.add_parser("doctor", help="report execution readiness; never run project code")
    subs.add_parser("intent",help="review an owner decision; intent --help for options")
    portable = subs.add_parser("portable",help="static source bundle from stdin; no host file access")
    portable.add_argument("operation",choices=("frame","propose","inspect"))
    for action in ("check","inspect","run","frame","propose","capture","find","diff-frame","import-diff"):
        sub = subs.add_parser(action)
        sub.add_argument("--repo",required=True,type=Path,help="input project (read-only)")
        sub.add_argument("--contract",required=True,type=Path,help="trusted, owner-provided JSON contract")
        sub.add_argument("--out",type=Path,help="new output directory, strictly outside the input project")
        if action in ("diff-frame","import-diff"):
            sub.add_argument("--file",required=True,action="append",dest="diff_paths",help="owner-selected full writable file; repeatable; 32 KiB total with context")
            sub.add_argument("--context-file",action="append",default=[],dest="diff_context_paths",help="explicit owner-granted full read-only context file; repeatable; no edit grant")
            sub.add_argument("--from-patch",type=Path,help="retained canonical patch relative to captured original")
            sub.add_argument("--candidate-digest",help="required with --from-patch")
            if action=="import-diff":
                sub.add_argument("--frame-digest",required=True,help="pin from the full diff frame previously issued by the host")
                sub.add_argument("--action",type=Path,required=True,help="finished model response: raw unified diff, not a shell command")
        if action=="find":
            sub.add_argument("--literal",required=True,help="case-sensitive literal on one physical line")
            sub.add_argument("--path",help="optional exact file in the authorized read scope")
            sub.add_argument("--windows",dest="suggest_windows",action="store_true",help="return advisory physical-window metadata only; no source text or edit grant")
            sub.add_argument("--remaining-bytes",type=int,default=4096,help="remaining display allowance; max 4096 UTF-8 bytes")
            sub.add_argument("--base-digest");sub.add_argument("--contract-digest")
            sub.add_argument("--from-patch",type=Path);sub.add_argument("--candidate-digest")
        if action in ("check","run","frame","propose"):
            sub.add_argument("--line-ranges",action="store_true",help="also allow line replacements in issued, writable numbered source views")
            sub.add_argument("--legacy-spans",action="store_true",help="v0.4 full-span protocol instead of anchored edits")
        if action in ("check","run","frame"):
            sub.add_argument("--public-text-case",action="append",default=[],metavar="CASE_ID",help="show first differing text bytes for an explicitly public change example; native measured frame/repair/run only")
            sub.add_argument("--preservation",nargs=2,metavar=("REPORT","PIN"),
                             help="capture report and independently retained original fingerprint")
        if action in ("check","run"):
            sub.add_argument("--acceptance", nargs=2, metavar=("PRIVATE_CONTRACT","OWNER_APPROVAL"),
                             help="separate owner-pinned final cases, never shown to model; direct or explicit native package Python WASI")
        if action in ("check","run","capture","frame"):
            sub.add_argument("--python-wasi",type=Path,metavar="RUNTIME_DIR",
                             help="opt in: pinned local Python WASI archives for one pure Python script")
            profiles=sub.add_mutually_exclusive_group()
            profiles.add_argument("--call-functions",action="store_true",
                             help="opt in to fixed JSON calls to exact owner-declared functions; requires --python-wasi")
            profiles.add_argument("--call-package",action="store_true",
                                  help="opt in to fixed JSON function calls over a complete declared pure Python package")
        if action in ("frame","check","propose"):
            sub.add_argument("--large-view",action="store_true",help="only with --all: opt into 32 KiB/32 spans instead of 16 KiB/16 spans")
            sub.add_argument("--all",dest="all_spans",action="store_true",
                             help="show all gap-free source bytes, limited to 16 KiB and 16 spans")
        if action == "check":
            sub.add_argument("--repair-frame",action="store_true",
                             help="on measured failure show current candidate and one failing public case")
            sub.add_argument("--read",action="append",default=[],help="extra candidate span IDs in repair frame")
        if action in ("check","inspect"):
            sub.add_argument("--patch",required=True,type=Path,help="strict unified diff relative to the captured bytes")
        elif action in ("frame","propose"):
            sub.add_argument("--window",dest="windows",action="append",nargs=3,metavar=("PATH","FIRST","LAST"),default=[],
                             help="explicit sparse physical line window, inclusive; stateless range-only proposal, at most 32 KiB total source")
            if action == "frame":
                sub.add_argument("--from-patch",type=Path,help="with --window: retained canonical patch relative to original")
                sub.add_argument("--candidate-digest",help="with --window and --from-patch: exact retained candidate")
            else:
                sub.add_argument("--frame-digest",help="required for --window: exact sparse range frame previously issued by host")
            sub.add_argument("--read",action="append",default=[],help="extra current span ID (at most two)")
            if action == "propose":
                sub.add_argument("--action",required=True,type=Path,help="JSON proposal file; diagnostic only")
                sub.add_argument("--base-digest",required=True)
                sub.add_argument("--contract-digest",required=True)
                sub.add_argument("--from-patch",type=Path,help="resume from the patch in a measured repair frame")
                sub.add_argument("--candidate-digest",help="required with --from-patch; unchanged captured candidate")
        elif action=="run":
            sub.add_argument("--retain-read-windows",action="store_true",help="reissue previously paid unchanged source windows under fresh revision IDs; existing frame/read limits apply")
            sub.add_argument("--unified-diffs",action="store_true",help="also accept raw unified diffs for completely shown writable files; scoped numeric hunk metadata recovery only")
            sub.add_argument("--endpoint",help="explicit loopback model URL, no implicit network calls")
            sub.add_argument("--model",help="single model identity; requires --endpoint")
    return p.parse_args(argv)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["intent"]:
        from .intent import main as intent_main
        return intent_main(argv[1:])
    args = _args(argv)
    try:
        if args.command == "portable":
            from .portable import MAX_BUNDLE, request
            result=request(args.operation, sys.stdin.buffer.read(MAX_BUNDLE+1))
            _emit(result)
            return 4 if result.get("status")=="needs_decision" else 0  # static only
        sandbox = workspace.probe()
        if args.command == "doctor":
            _emit({"status":"unverified","sandbox":asdict(sandbox),
                   "project_execution":False,"original_written":False,"version":__version__,
                   "platform":platform.system(),"python":platform.python_version(),
                   "portable_static_bundle":True,
                   "native_capture":asdict(workspace.capture_capability())})
            return 3
        capability=workspace.capture_capability()
        if not capability.available:
            _emit({"status":"unverified","reason":capability.reason,"portable_alternative":"portable frame|propose|inspect",
                   "original_written":False})
            return 3
        # Refuse first, even if the source would otherwise fail to compile.
        if args.out:
            raw_repo = args.repo.resolve(strict=True)
            output = args.out.absolute()
            if output == raw_repo or raw_repo in output.parents or output in raw_repo.parents or output.exists() or output.is_symlink():
                raise ValueError("--out must be a new directory outside the input repository")
        ranges=getattr(args,"line_ranges",False)
        if ranges and getattr(args,"legacy_spans",False):
            raise ValueError("--line-ranges requires the anchored protocol, not --legacy-spans")
        if ranges and args.command=="check" and not args.repair_frame:
            raise ValueError("--line-ranges on check requires --repair-frame")
        range_opts={"line_ranges":True} if ranges else {}
        retain_opts={"retain_read_windows":True} if getattr(args,"retain_read_windows",False) else {}
        large_view=getattr(args,"large_view",False)
        if large_view and not args.all_spans:
            raise ValueError("--large-view is only for explicit --all")
        contract = load_contract(args.contract)
        base = workspace.capture(args.repo, contract.read_paths, contract.edit_paths)
        workspace.enforce_regions(base,base,contract)
        env = sandbox.backend
        # Stop at an explicit material decision before assembling any proposal frame,
        # reading an action, or setting up a measured frame. Find/inspect stay read-only.
        if args.command in ("frame","propose","diff-frame","import-diff","run","check","capture") and (q:=contract.next_question()):
            _emit(engine._answer("needs_decision",q,base,contract,"not_executed",observed_checks=0))
            return 4
        runtime_dir = getattr(args,"python_wasi",None)
        if runtime_dir is not None:
            # No private approval data, model work or native setup while held.
            from .python_wasi import require_execution_available
            require_execution_available()
        anchored = not getattr(args,"legacy_spans",False)
        chosen = getattr(args,"public_text_case",[])
        if chosen:
            from .verify import public_text_case_ids
            if (runtime_dir is None or (args.command=="check" and not args.repair_frame)
                    or len(chosen)!=len(set(chosen)) or not set(chosen)<=public_text_case_ids(contract)):
                raise ValueError("public text evidence requires distinct authorized exact change cases and a measured frame, repair frame or run")
        saved=None; pinned=None
        approval=None
        package_approval=False
        acceptance_pair=getattr(args,"acceptance",None)
        if acceptance_pair:
            if (runtime_dir is None or args.call_functions
                    or args.command not in ("check","run")):
                raise ValueError("--acceptance requires direct or explicit native package --python-wasi check or run")
            if args.call_package:
                from . import package_acceptance
                approval=package_acceptance.admit(*acceptance_pair,base,contract)
                package_approval=True
            else:
                from . import acceptance
                approval=acceptance.admit(*acceptance_pair,base,contract)
        measured_frame = args.command=="frame" and (runtime_dir is not None or args.call_functions or args.call_package or args.preservation)
        windows = getattr(args,"windows",[])
        if windows:
            # Sparse is diagnostic-only and does not replace measured frame/run.
            if measured_frame or args.read or args.all_spans or args.large_view or not anchored:
                raise ValueError("--window cannot combine with measured frames, --read, --all or --legacy-spans")
            if args.command == "propose" and not args.frame_digest:
                raise ValueError("--window requires --frame-digest on propose")
        elif (args.command=="propose" and args.frame_digest) or (args.command=="frame" and (args.from_patch is not None or args.candidate_digest is not None)):
            raise ValueError("sparse frame options require --window")
        if args.command in ("run","check","capture") or measured_frame:
            package=args.call_package
            functions=args.call_functions or package
            if measured_frame and (runtime_dir is None or (not functions and not contract.change_obligations)):
                raise ValueError("observed frame requires --python-wasi and --call-functions or --call-package")
            selected=preservation.marked(contract)
            pair=getattr(args,"preservation",None)
            if args.command=="capture" or selected or pair:
                if runtime_dir is None: raise ValueError("preservation requires an explicit qualified --python-wasi profile")
                preservation.plan(base,contract,functions=functions)
                if args.command!="capture":
                    if not pair: raise ValueError("explicit preservation cases require --preservation REPORT ORIGINAL_PIN")
                    pinned, saved=preservation.read_pin(*pair)
                    if (pinned["binding"]["base"]!=base.digest or pinned["binding"]["contract"]!=contract.digest):
                        raise ValueError("stale preservation receipt: source or contract differs")
            if functions and runtime_dir is None:
                raise ValueError("a function or package profile requires explicit --python-wasi RUNTIME_DIR")
            # Validate shapes before worker setup; pending owner decisions never launch guests or models.
            adapter = None
            if args.command == "run":
                if bool(args.endpoint) != bool(args.model):
                    raise ValueError("--endpoint and --model must be supplied together")
                if args.model and approval is None:
                    adapter = LocalAdapter(args.endpoint,args.model)
            patch_text = None
            if args.command == "check":
                if args.repair_frame and runtime_dir is None:
                    raise ValueError("a measured repair frame requires --python-wasi")
                if (args.all_spans or args.read) and not args.repair_frame:
                    raise ValueError("--read/--all on check requires --repair-frame")
                patch_text = _regular_text(args.patch, workspace.MAX_DIFF)
                if contract.scope.edit_regions is not None:
                    workspace.enforce_regions(base,workspace.apply_patch(base,patch_text),contract)
            question = contract.next_question()
            if approval is not None and approval.unresolved and not question:
                question="Resolve independent acceptance owner decisions before execution."
            if question:
                result = engine._answer("needs_decision",question,base,contract,"not_executed")
            else:
                deadline = time.monotonic() + 150
                if runtime_dir is None:
                    ctx = nullcontext(UnavailableRunner(sandbox.reason))
                else:
                    if package:
                        from .package_wasi import validate_package_profile
                        validate_package_profile(base,contract)
                    else: execution.validate_profile(base,contract,functions=functions)
                    if not runtime_dir.is_absolute():
                        raise ValueError("--python-wasi requires an explicit absolute runtime directory")
                    if patch_text is not None:
                        workspace.apply_patch(base,patch_text)  # preflight, never start guest for malformed diff
                    if package:
                        from .package_wasi import PythonPackageRunner
                        ctx=None if package_approval else PythonPackageRunner(runtime_dir,contract)
                    elif functions:
                        from .function_wasi import PythonFunctionRunner
                        ctx = PythonFunctionRunner(runtime_dir,contract)
                    else:
                        from .python_wasi import PythonWasiRunner
                        ctx = PythonWasiRunner(runtime_dir)
                syntax = None
                if anchored and runtime_dir is not None:
                    from functools import partial
                    from .syntax_feedback import inspect_candidate
                    if package:
                        from .package_wasi import inspect_package_candidate
                        syntax=inspect_package_candidate
                    else: syntax=partial(inspect_candidate,functions=functions)
                if package_approval:
                    def public_current():
                        return (not workspace.drift(args.repo,base)
                                and load_contract(args.contract).digest==contract.digest
                                and (saved is None or preservation.read_pin(*pair)[1]==saved))
                    gate=package_acceptance.Gate(approval,base,contract,runtime_dir,deadline,public_current)
                    def public_action(runner,env,phase_deadline):
                        if chosen: runner.public_text_cases=frozenset(chosen)
                        if pinned is not None:
                            preservation.bind(pinned,base,contract,env,runner,functions=True)
                        if not public_current() or not approval.current(base,contract):
                            return engine._answer("unverified","package_acceptance_stale",base,contract,env)
                        if args.command=="check":
                            result=engine.check(base,patch_text,contract,env,runner,syntax_inspector=syntax)
                        else:
                            if time.monotonic()>=phase_deadline:
                                return engine._answer("unverified","package_acceptance_deadline",base,contract,env)
                            adapter=LocalAdapter(args.endpoint,args.model) if args.model else None
                            seconds=min(engine.Limits().seconds,phase_deadline-time.monotonic())
                            if seconds<=0:
                                return engine._answer("unverified","package_acceptance_deadline",base,contract,env)
                            result=engine.run(base,contract,env,runner,adapter,anchored=anchored,
                                syntax_inspector=syntax,function_leads=True,limits=engine.Limits(seconds=seconds),
                                **({"unified_diffs":True} if args.unified_diffs else {}),**range_opts,**retain_opts)
                        if pinned is not None:
                            result["preservation_digest"]=pinned["digest"]
                        return result
                    result=gate.execute(public_action,preservation_pin=pinned["digest"] if pinned is not None else None)
                    env=approval.environments.public
                else:
                    with ctx as runner:
                        gate=None
                        private_stop=None
                        if runtime_dir is not None:
                            env = runner.environment
                            if approval is not None:
                                gate=acceptance.Gate(approval,base,contract,env,runner,deadline)
                                private_stop=gate.preflight()
                            runner = execution.Observed(runner,deadline)
                            if chosen: runner.public_text_cases=frozenset(chosen)
                        if pinned is not None:
                            preservation.bind(pinned,base,contract,env,runner,functions=functions)
                        if gate is not None and private_stop is None:
                            if (workspace.drift(args.repo,base)
                                    or load_contract(args.contract).digest!=contract.digest
                                    or not approval.current(base,contract)
                                    or time.monotonic()>=deadline):
                                private_stop=gate.blocked("independent_acceptance_source_or_deadline")
                            elif args.command=="run" and args.model:
                                adapter=LocalAdapter(args.endpoint,args.model)
                        if private_stop is not None:
                            result=private_stop
                        elif args.command=="capture":
                            result=preservation.capture(base,contract,env,runner,functions=functions)
                        elif measured_frame:
                            result=engine.observe_frame(base,contract,env,runner,args.read,all_spans=args.all_spans,anchored=anchored,large_view=large_view,symbol_leads=functions,**range_opts)
                        elif args.command == "check":
                            result = engine.check(base,patch_text,contract,env,runner,syntax_inspector=syntax)
                        else:
                            time_opts=({"limits":engine.Limits(seconds=max(0.0,min(
                                engine.Limits().seconds,deadline-time.monotonic())))}
                                if gate is not None else {})
                            result = engine.run(base,contract,env,runner,adapter,anchored=anchored,syntax_inspector=syntax,function_leads=functions,**({"unified_diffs":True} if args.unified_diffs else {}),**time_opts,**range_opts,**retain_opts)
                        if pinned is not None:
                            result["preservation_digest"]=pinned["digest"]
                        if runtime_dir is not None:
                            result["execution"] = runner.summary()
                            if functions:
                                from .function_wasi import PROFILE as function_profile
                                from ._function_protocol import observation_profile
                                result["execution"]["profile"]=observation_profile(contract.cases,"package-function-json" if package else function_profile)
                                if package:
                                    result["execution"]["original_files"]={p:f.digest for p,f in base.files.items()}
                                result["execution"]["symbols"]={c.id:c.argv[2] for c in contract.cases}
                            if gate is not None and private_stop is None:
                                result=gate.finish(result,preservation_pin=pinned["digest"] if pinned is not None else None)
                            if (args.command=="check" and args.repair_frame and result["status"]=="no_verified_patch"
                                    and (gate is None or result.get("reason")=="candidate_checks")):
                                from .repair import frame_after_failure
                                repair = frame_after_failure(base,contract,patch_text,result,args.read,all_spans=args.all_spans,anchored=anchored,function_leads=functions,large_view=large_view,**range_opts)
                                if repair is not None:
                                    result["repair_frame"] = repair
                if runtime_dir is not None and time.monotonic() >= deadline:
                    result = delivery.invalidate_delivery(result,"python_wasi_session_deadline")
        elif windows:
            from . import range_packet
            selected=[]
            for path,lo,hi in windows:
                if any(len(x)>6 or not x.isascii() or not x.isdecimal() for x in (lo,hi)):
                    raise ValueError("window rows must be bounded positive decimal integers")
                selected.append((path,int(lo),int(hi)))
            current=base
            if (args.from_patch is None)!=(args.candidate_digest is None):
                raise ValueError("retained sparse frame requires the exact candidate digest")
            if args.from_patch is not None:
                current=workspace.apply_patch(base,_regular_text(args.from_patch,workspace.MAX_DIFF))
                if current.digest!=args.candidate_digest:
                    raise ValueError("stale retained candidate for sparse frame")
            if args.command=="frame":
                payload=range_packet.render(base,current,contract,selected)
                result=engine._answer("unverified","sparse_range_frame",base,contract,"not_executed",
                                      candidate=current.digest,observed_checks=0,**payload)
            else:
                if args.base_digest!=base.digest or args.contract_digest!=contract.digest:
                    raise ValueError("stale base or contract identifier")
                try:
                    payload=range_packet.submit(base,current,contract,selected,args.frame_digest,
                                                _regular_text(args.action,24000),native_labels=True)
                except NativeEditError as exc:
                    if type(exc) is not NativeEditError or exc.detail["reason"] not in ("view_field","range_bounds","range_rows"):
                        raise  # Other native labels have the existing legacy reason text.
                    _emit({"schema":1,"status":"unverified","reason":"invalid range or rows",
                           "original_written":False,"edit_diagnostic":exc.detail})
                    return 3
                result=engine._answer("unverified","diagnostic_proposal_only",base,contract,"not_executed",observed_checks=0,**payload)
        elif args.command in ("diff-frame","import-diff"):
            from . import diff_packet
            current=base
            if (args.from_patch is None)!=(args.candidate_digest is None):
                raise ValueError("retained patch requires its captured candidate digest")
            if args.from_patch is not None:
                current=workspace.apply_patch(base,_regular_text(args.from_patch,workspace.MAX_DIFF))
                if current.digest!=args.candidate_digest:
                    raise ValueError("stale retained candidate for diff frame")
            if args.command=="diff-frame":
                payload=diff_packet.render(base,current,contract,args.diff_paths,context_paths=args.diff_context_paths)
                result=engine._answer("unverified","complete_file_diff_frame",base,contract,"not_executed",candidate=current.digest,observed_checks=0,**payload)
            else:
                data=_regular_text(args.action,24000).encode("utf8")
                payload=diff_packet.submit(base,current,contract,args.diff_paths,args.frame_digest,data,context_paths=args.diff_context_paths)
                result=engine._answer("unverified","diagnostic_proposal_only",base,contract,"not_executed",observed_checks=0,**payload)
        elif args.command == "find":
            from .source_context import find_context
            pinned_view = args.base_digest is not None or args.contract_digest is not None
            if pinned_view and (args.base_digest != base.digest or args.contract_digest != contract.digest):
                raise ValueError("base or contract key missing or stale for source lookup")
            view = base
            if args.from_patch is not None or args.candidate_digest is not None:
                if not pinned_view or args.from_patch is None or args.candidate_digest is None:
                    raise ValueError("candidate lookup needs patch and all three snapshot keys")
                view=workspace.apply_patch(base,_regular_text(args.from_patch,workspace.MAX_DIFF))
                workspace.enforce_regions(base,view,contract)
                if args.candidate_digest!=view.digest:
                    raise ValueError("stale candidate for source lookup")
            if args.suggest_windows:
                from .source_context import suggest_windows
                advisory,charged=suggest_windows(view,contract,args.literal,path=args.path,remaining=args.remaining_bytes,original=base)
                result=engine._answer("unverified","literal_window_advice",base,contract,"not_executed",
                                      candidate=view.digest,advisory=advisory,display_bytes=charged,observed_checks=0)
            else:
                text,charged=find_context(view,args.literal,path=args.path,remaining=args.remaining_bytes)
                result=engine._answer("unverified","literal_source_lookup",base,contract,"not_executed",
                                      candidate=view.digest,context=text,display_bytes=charged,observed_checks=0)
        elif args.command == "frame":
            result = engine.diagnostic(base, contract, args.read,all_spans=args.all_spans,anchored=anchored,proposal_only=True,large_view=large_view,**range_opts)
        elif args.command == "propose":
            action = _regular_text(args.action,262144)
            if args.from_patch is not None or args.candidate_digest is not None:
                if args.from_patch is None or args.candidate_digest is None:
                    raise ValueError("--from-patch and --candidate-digest must be provided together")
                from .repair import compose
                result = compose(base,contract,_regular_text(args.from_patch,workspace.MAX_DIFF),args.read,action,
                                 args.base_digest,args.contract_digest,args.candidate_digest,all_spans=args.all_spans,anchored=anchored,large_view=large_view,**range_opts)
            else:
                result = engine.diagnostic(base,contract,args.read,action=action,all_spans=args.all_spans,anchored=anchored,
                                           expected_base=args.base_digest,expected_contract=args.contract_digest,proposal_only=True,large_view=large_view,**range_opts)
        else:  # inspect is always static
            patch_text = _regular_text(args.patch,workspace.MAX_DIFF)
            draft = workspace.apply_patch(base, patch_text)
            workspace.enforce_regions(base,draft,contract)
            result = {"schema":1,"status":"unverified","reason":"patch_applies_in_memory_only",
                      "observed_checks":0,"base":base.digest,"candidate":draft.digest,
                      "patch_sha256":sha256(patch_text.encode()).hexdigest(),"contract":contract.digest,
                      "changed_paths":[k for k in base.files if base.files[k] != draft.files[k]],
                      "original_written":False}
        result = delivery.validate_delivery(result,base,contract,env,**({"preservation_pin":pinned["digest"]} if pinned is not None else {}))
        if args.command in ("frame","propose","run","check") and anchored:
            result["edit_wire"]="sparse-ranges-v1" if windows else "anchors-v1"
        changed = workspace.drift(args.repo, base)
        try:
            contract_changed = load_contract(args.contract).digest != contract.digest
        except (OSError, UnicodeError, ValueError):
            contract_changed = True
        if saved is not None:
            try:
                receipt_changed = preservation.read_pin(*pair)[1] != saved
            except (OSError,UnicodeError,ValueError):
                receipt_changed = True
            if receipt_changed:
                result = delivery.invalidate_delivery(result,"preservation_receipt_changed_since_capture")
        if changed or contract_changed:
            result = delivery.invalidate_delivery(result,"contract_changed_since_capture" if contract_changed
                                                  else "source_changed_since_capture",changed=changed)
        if approval is not None:
            if not approval.current(base,contract):
                result=delivery.invalidate_delivery(result,"independent_acceptance_contract_changed")
            elif result.get("status")=="observed_checks_passed":
                summary=result.get("acceptance",{})
                if (summary.get("status")!="observed_checks_passed"
                        or summary.get("approval")!=approval.pin
                        or summary.get("private_contract")!=approval.private.digest
                        or summary.get("public_contract")!=contract.digest
                        or summary.get("base")!=base.digest
                        or summary.get("candidate")!=result.get("candidate")
                        or summary.get("patch_sha256")!=result.get("patch_sha256")
                        or summary.get("environment")!=env
                        or (package_approval and not approval.final_summary_matches(summary,env))):
                    result=delivery.invalidate_delivery(result,"independent_acceptance_delivery_missing_or_stale")
        if package_approval and result.get("status")=="observed_checks_passed" and time.monotonic()>=deadline:
            result=delivery.invalidate_delivery(result,"package_acceptance_session_deadline")
        if args.out and (approval is None or result.get("status")=="observed_checks_passed"):
            _output(output, result, raw_repo)
        _emit(result)
        if result.get("status")=="needs_decision":
            return 4
        if measured_frame:
            return 0 if result.get("reason")=="observed_original_frame" else 3
        if result.get("reason")=="material_changes_need_a_measured_frame":
            return 3
        if args.command in ("inspect","frame","propose","find","diff-frame","import-diff") and not changed and not contract_changed:
            return 0  # command succeeded; NOT a behavioral pass
        return {"reference_captured":0,"observed_checks_passed":0,"already_satisfied":0,"no_verified_patch":1,
                "unverified":3,"needs_decision":4,"repairable_proposal":2}.get(result["status"],3)
    except anchors.AnchorError as exc:
        _emit({"schema":1,"status":"unverified","reason":exc.code,"edit_diagnostic":exc.detail,
               "original_written":False})
        return 3
    except (OSError, UnicodeError, ValueError, RuntimeError, RunUnavailable) as exc:
        _emit({"schema":1,"status":"unverified","reason":str(exc)[:512],"original_written":False})
        return 3


if __name__ == "__main__":
    sys.exit(main())
