# Experimental single-file Python CLI runner

> **Execution held: do not use the native setup below today.** Wasmtime 51.0.0 in this exact pin is affected by [GHSA-2w65-gj86-pqc2](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-2w65-gj86-pqc2). The shared host and worker reject it before startup, archive loading or guest preflight, including function/package profiles, preservation and independent acceptance. Otherwise-ready native requests report unverified / unavailable (CLI exit 3), with no model, guest, patch delivery or fallback. Static diagnostic operations without --python-wasi remain available. Historical artifact hashes and prospective fingerprint calculations are retained as identity information, not readiness or a current security claim. A replacement must be separately approved, pinned and independently qualified, and old runtime-bound preservation/acceptance evidence must not be reused as new evidence. Never rely on a configuration bypass or install a replacement into this pin. No exploitation has been demonstrated here.
>
> **Upstream status (2026-12-24):** Wasmtime 51.0.1 fixes the December 4 advisory above. For the December 17 advisories [GHSA-2fwf-9c8x-wc25](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-2fwf-9c8x-wc25), [GHSA-pjcp-54pf-p75p](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-pjcp-54pf-p75p), and [GHSA-gcf4-4grr-pjg8](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-gcf4-4grr-pjg8), the patched core releases in the 51.x and 52.x series are [51.0.2](https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.2) and [52.0.1](https://github.com/bytecodealliance/wasmtime/releases/tag/v52.0.1), respectively. The official [Python distribution](https://pypi.org/project/wasmtime/) and its [build source](https://github.com/bytecodealliance/wasmtime-py/blob/main/ci/download-wasmtime.py) still use 51.0.0. No patched Python binding with verified provenance and independently qualified compatibility is available to this runner. The standalone 52.0.1 CLI is not interchangeable: its [directory preopens are read-write](https://github.com/bytecodealliance/wasmtime/blob/f2806c6e85233af950703a0b7df4a804458563ed/src/common.rs#L356-L358), and its [process-exit handling](https://github.com/bytecodealliance/wasmtime/blob/f2806c6e85233af950703a0b7df4a804458563ed/src/commands/run.rs#L494-L517) differs from this worker's typed observations. Published asset hashes and release attestation listings do not by themselves qualify a replacement.

This page documents the disabled native profile and its historical artifact identities. It does not provide a runnable setup.

`check --python-wasi /absolute/runtime-dir` explicitly opts into execution **inside a CPython WebAssembly guest**. Without it, no project code is run. Nothing is installed on demand or on the host Python path. The supported host is a trusted single-user Linux x86-64/glibc installation with Python ≥3.11, procfs, memfd, a private temporary directory and resource limits. No claim for macOS, Windows, production multi-tenancy or arbitrary repositories.

## Historical runtime artifact identities

These were the formerly pinned distributions. Do not download, install, extract, or execute them for this project while the hold is active. The historical artifacts are not shipped.

| Filename | Size (bytes) | SHA-256 | Provenance |
|---|---:|---|---|
| `wasmtime-51.0.0-py3-none-manylinux1_x86_64.whl` | 9533374 | `cb4a48bae3de3c0ca99a67e05debbe4bfe48bea7f25ac71ee42fb3fd681ef93c` | [Wasmtime project's PyPI wheel](https://pypi.org/project/wasmtime/51.0.0/#files) |
| `python-3.14.11-wasi_sdk-24.zip` | 14414668 | `b14b2a33a64ab8b48cc21ab0fcc87d6164de8b60edb174d75a031ccea5112a81` | [Brett Cannon's CPython WASI build](https://github.com/brettcannon/cpython-wasi-build/releases/tag/v3.14.11), **not a PSF-published binary** |

Pinned bytes establish artifact identity, not an independent source build, software audit or update policy. Check upstream vulnerabilities/licences before operational adoption. [Wasmtime's security model](https://docs.wasmtime.dev/security.html) describes the underlying boundary.

A patched replacement requires a distinct review and qualification before native execution can be enabled.

## Historical supported profile (disabled)

- One declared root-level file with a name such as `rows.py`. The captured snapshot contains **exactly this file**, up to 256 KiB of UTF-8 Python source. Cases use `["python","rows.py", ...]`. The real guest executable sees `sys.argv[0] == "/app/rows.py"`, with at most 32 additional UTF-8 args (16 KiB combined), and up to 64 KiB supplied UTF-8 stdin. Stdin and output are transported as exact bytes, not normalized lines.
- Each guest sees only a fresh read-only `/app` containing the frozen candidate and a pinned read-only Python stdlib at `/python/lib`. No native extension installs, relative module imports, extra project data files, ordinary host filesystem, inherited sockets, credentials, shell or host environment. The only configured guest environment pair is `PYTHONHOME=/python`. Guest clocks/random are not frozen; a repeated matching observation is not proof of universal deterministic behavior.
- Supported explicit import names: `__future__, argparse, base64, binascii, bisect, collections, collections.abc, csv, dataclasses, datetime, decimal, enum, fractions, functools, io, itertools, json, math, operator, re, statistics, string, struct, sys, typing`. A whole-list import and fixed arithmetic/binary-data/regex examples must run on startup. Undeclared imports are outside profile even inside a conditional or `try`. Host-side inspection *parses* the source with the trusted host Python grammar; it never executes or imports it. Common dynamic import/reflection forms are rejected. These syntactic restrictions narrow compatibility; **they are not a security sandbox or a proof against obfuscation**. WASI's capability boundary and external limits are responsible for isolation.
- This is a Python **CLI** observation, not arbitrary function or package testing. A library that silently exits as a script cannot establish a function fix. Matching an exit code alone does not establish unchanged stdout, performance or hidden behavior. A check of a Python 3.14 WASI guest is not a proof of native OS-specific semantics.

## Historical caps, termination, and evidence

1. An isolated-mode trusted host Python helper starts from `/` with an empty environment, no inherited application streams and only an explicit private protocol socket. It verifies the exact archive bytes **before** extracting into a newly created private directory and before loading the pinned Wasmtime library. It never resolves packages from the checked project. It compiles only the pinned CPython WASM module once; no user-supplied WebAssembly, native code or precompiled cache is loaded.
2. Before accepting source it checks read/write denials, missing inherited env, socket denial and stdin round trip using **known fixtures**. Each actual observation creates a new WASI store/instance, separate input and outputs, a new frozen source directory, and no network preopens. Limit: 3 billion fuel, 128 MiB guest linear memory, one memory/instance, at most two tables and 65,536 table elements. Each output stream allows 8,192 bytes; a single sentinel byte detects truncation. Host resource limits: 2 GiB address space, 240s soft/241s hard cumulative CPU, 128 open FDs, zero core size. The parent enforces 60s startup, 5s wall per request, and bounded shutdown (also covers blocking guest calls).
3. On an ordinary guest exit, the parent verifies request/result identities and sends exact stdout/stderr/exit to the separate verifier; expected output is never included in the worker request. Trap, timeout, malformed/truncated IPC, capture overflow, declined dependency, failed preflight and incomplete shutdown are not observations. There is **no native fallback**. A guest can catch a memory-allocation failure or exit with a normal nonzero validation status: these are observable behavior, not automatic success. Acceptance depends on all authorized required comparisons.
4. The runtime identity includes both asset hashes, adapter and worker source, profile and limits, host platform/interpreter information. The final evidence also binds the base, candidate, contract and fixtures. A normal finish requires an explicit acknowledgement **and** clean worker exit before publishing; the parent normally cleans the private temporary directory on success, error or worker timeout. An external kill/power failure of the parent can leave private temp files; the original repo is never written by this adapter.

### Optional owner absolute guest fuel cap

In a complete owner contract with a separate required change oracle, optionally
add `"guest_fuel_cap": 1200000000` to a required `preserve` case. The number
illustrates JSON syntax only, not a recommended/default threshold. This field
requires an actual owner-selected input and owner source, integer 1 through
3,000,000,000, explicit expected exit status (0–255) and at least one expected
output stream, not `capture`. Omit the field for ordinary checks. It works only
with this trusted `--python-wasi` runner, including the existing
`--call-functions` and `--call-package` profiles; their other restrictions
still apply. It adds no source access or execution authority.

The trusted host obtains consumed fuel from the fresh Wasmtime store after
ordinary exit; only a validated ordinary result becomes an observation. The
cap is per invocation, including interpreter startup, the fixed driver where
used, and guest output, not just the target function. The original and candidate
are each observed twice; both samples must be at or below the cap, and the
ordinary observations must still satisfy their respective behavior checks.
Fuel counts need not be identical. An original above the cap is UNKNOWN (ask
the owner to resolve the contradictory expectation); a complete consistent,
otherwise passing candidate above the cap is FAIL. Missing, malformed,
inconsistent, trapped, timed-out, or unsupported observations are UNKNOWN.
No verified patch is released for a required FAIL/UNKNOWN. Keep the independent
wall deadline: fuel does not interrupt a blocked host call.

This is an absolute sampled guest resource bound for the listed input and
pinned runtime/host/profile, not an automatic threshold, relative no-regression
or asymptotic complexity promise, or host CPU, memory or wall-speed bound.
Requalify a changed runtime/configuration or input; changed runner/worker bytes
invalidate old environment receipts even for unselected cases.

## Requalification (not available now)

The implementation contains opt-in canaries for ordinary results, fresh state,
mount isolation, resource limits, and failure handling. Leave the native test
environment variable unset. The old runtime must not be run; tests which need
a separately qualified replacement cannot establish readiness today.
