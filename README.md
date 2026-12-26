# DumbModelHarness

**An experimental, static-first patch harness for smaller coding models.** The goal is to make a limited model's work easier to trust: give it only the authorized context, reject ambiguous or out-of-scope edits, protect the original, and release a patch only when the available evidence supports it. This is research software, not a claim of universal correctness, model uplift, or production isolation.

> **Native WASI execution is on security hold.** The previously pinned Wasmtime 51.0.0 is affected by [GHSA-2w65-gj86-pqc2](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-2w65-gj86-pqc2). All three native execution profiles fail closed until a patched runtime is independently qualified. No verified runtime patch, model-driven run on that substrate, native guest execution, or fallback to host execution is available on this pin. Do not try to bypass the hold. [Runtime status and design](docs/python-wasi.md).

## Quick start

Python 3.11+ and its standard library are sufficient for the static features. From the source directory:

```sh
python3 -B examples/structured-settings/demo.py
```

The demo permits an explicitly approved Boolean field and rejects an invented extra field. It prints a policy result and **unverified** behavioral status. It does not run the example program, invoke a model, or write the input source.

Try the portable interface with a self-contained example bundle:

```sh
PYTHONPATH=src python3 -B -m harness portable frame < examples/csvjson/portable-frame.json
```

On Windows PowerShell from the checkout root (Python 3.11+ installed):

```powershell
$env:PYTHONPATH = 'src'
Get-Content -Raw examples/csvjson/portable-frame.json | python -B -m harness portable frame
```

To try the complete portable code-change cycle, use the existing CSV fixture and
its supplied reference action. There is no need for a model or an API key.
The following Python command works in PowerShell with the environment setting
above; in a POSIX shell set `export PYTHONPATH=src` and use `python3` if needed.

```sh
python -B -c "import json, pathlib, subprocess, sys
fixture = pathlib.Path('examples/csvjson')
bundle = json.loads((fixture / 'portable-frame.json').read_bytes())
action = json.loads((fixture / 'reference-action.json').read_bytes())
def call(operation, request):
    result = subprocess.check_output([sys.executable, '-B', '-m', 'harness', 'portable', operation], input=json.dumps(request).encode('utf-8'))
    return json.loads(result)
frame = call('frame', bundle)
pinned = dict(bundle, base_digest=frame['base'], contract_digest=frame['contract'])
proposal = call('propose', dict(pinned, action=action))
inspection = call('inspect', dict(pinned, patch=proposal['diagnostic_patch']))
print(proposal['diagnostic_patch'])
print(inspection['status'], inspection['observed_checks'], inspection['original_written'])"
```

This uses the portable version-1 bundle format: source bytes and integer file modes
belong to the trusted caller; the model supplies only an action using the issued
span IDs. If using your own model, send only the `messages` from the frame, retain
the original bundle and both digests, and put the returned JSON action in
`action` when proposing. Inspection checks whether the diagnostic diff applies
to those supplied bytes. Expected final line: `unverified 0 False`. No fixture
code runs; the real checkout is not attested or modified.

Or, on a supported Linux checkout, inspect a supplied fixture patch:

```sh
export PYTHONPATH=src
python3 -B -m harness inspect --repo examples/csvjson/project \
  --contract examples/csvjson/contract.json --patch bench/smoke/patches/reference.diff
```

An applicable patch is still **unverified**, with zero observed behavior checks. Portable mode works on explicitly provided bytes in memory; it does not certify the on-disk checkout. Native filesystem capture requires supported Linux file-descriptor and mount semantics. Windows/macOS execution and native capture are not qualified.

For a local editable installation of the harness itself (not the target project), use a Python virtual environment and `python -m pip install -e .`. Packaging uses setuptools; static runtime has no third-party dependencies. The installed CLI retains the original `weak-harness` command, equivalent to `python -m harness`. No model or runtime downloads are automatic.

## How it works

1. **Intent and authorization.** An owner supplies the desired behavior, protected behavior, exact allowed files/regions and, when necessary, a material choice. The model cannot grant itself permission.
2. **Bounded evidence and edits.** A frame includes scoped current source. Anchors, line views and qualified diff inputs bind edits to exact current bytes. Ambiguous, stale, unauthorized and incomplete actions are refused. Numeric diff headers can be corrected only when existing text matches uniquely; code content is not guessed.
3. **Preserve the baseline.** A patch is built and applied to a separate in-memory snapshot; exact reverse replay is checked where specified. The target checkout is never rewritten by this CLI. Final drift detection re-reads the full declared scope twice and refuses an unstable or unconfirmed capture. This is not an atomic filesystem snapshot, so recheck the original before applying a proposed diff separately.
4. **Verify independently (execution held).** The intended verifier compares explicit changed and preserved cases, and refuses unknown, inconsistent or failed observations. It distinguishes a diagnostic proposal from a verified deliverable. The runtime-backed verification profiles are currently disabled.

A passing static policy is not a behavioral test. A passing future behavioral check would cover only its approved finite inputs and observable facets; it cannot establish arbitrary regression freedom or a complete user intent.

## Features available today

- Portable frame/propose/inspect adapters and Linux scoped snapshot capture.
- Explicit structured JSON and limited TOML policy edits.
- User-owned choice resolution, approved change obligations, read-only context discovery, exact anchor and line-range edits, and static diff replay.
- In-memory patch construction and rejection of stale scope, ambiguous text and unauthorized edits.
- Independent verifier/acceptance implementation and controlled host-side unit tests. Actual runtime-backed verification is **held**, not replaced by a mock or unsandboxed fallback.

## Tests and examples

The bundled CSV and flat-package examples are self-authored fixtures, not private benchmark tasks. Keep real owner contracts, held-out tests, outputs, credentials and model transcripts outside the repository. To run the default host-side test suite, leave the native and container opt-in variables unset:

```sh
unset HARNESS_WASI_TEST_DIR HARNESS_TEST_WASI_DIR WEAK_HARNESS_PODMAN_SELFTEST WEAK_HARNESS_PODMAN_TEST_IMAGE
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
```

This includes ordinary host-side tests, mocked loopback/runner protocol tests and fixed self-authored smoke fixtures. Live native tests must not be enabled on the held runtime. Optional Podman execution is not wired into the CLI and is not qualified. A skipped test is not evidence of readiness. No model inference or external subject code execution is needed for the default tests.

## Documentation

- [Intent and owner approval](docs/intent.md), [change obligations](docs/obligations.md), [structured policy](STRUCTURED.md)
- [Anchors](docs/anchors.md), [line ranges](docs/line-range-cli.md), [unified diffs](docs/unified-diff.md), [source search](docs/source-find.md)
- [Preservation](docs/preservation.md), [contrast cases](docs/preserve-contrasts.md), [syntax feedback](docs/syntax-feedback.md), [localization](docs/localization.md)
- **Held execution design:** [WASI runner](docs/python-wasi.md), [function profile](docs/wasi-functions.md), [package profile](docs/wasi-packages.md), [independent script acceptance](ACCEPTANCE.md), [package acceptance](PACKAGE-ACCEPTANCE.md), [experimental container profile](ROOTLESS-RUNNER.md)

See the [architecture reset proposal](docs/architecture-reset.md) for the maintenance-task completion gap and proposed next slice, [ROADMAP.md](ROADMAP.md) for unproven goals, [CONTRIBUTING.md](CONTRIBUTING.md) for scoped contributions, and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## License

DumbModelHarness's authored source is licensed under the [MIT License](LICENSE). External runtime distributions are not bundled and remain subject to their own terms. No claim of sponsorship by the linked upstream projects is made.
