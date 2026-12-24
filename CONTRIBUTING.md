# Contributing to DumbModelHarness

This is an experimental static-first patch harness. Keep changes small, tied to a concrete problem, and independently reviewable.

- Before proposing a fix, describe the requested change and the behavior that must stay the same. Clarify material ambiguities rather than inventing requirements.
- Prefer a minimal reproducer and a first-party synthetic fixture. Add regression coverage for the intended effect, protected behavior, and meaningful failure cases. Keep third-party code out unless its license/provenance is reviewed and its notices are preserved.
- Do not commit real owner data, private contracts, unshared test cases, logs, prompts, model outputs, credentials, archive assets or local evidence.
- Keep the native WASI execution hold intact. Do not run the old runtime, change its pin or disable checks to make tests pass. Runtime requalification is a separate security-reviewed task.

## Where to make a change

Start with the smallest relevant boundary in `src/harness/`; the test modules are separate from the application.

| Concern | Start here |
| --- | --- |
| CLI, portable input and model protocol | [`cli.py`](src/harness/cli.py), [`portable.py`](src/harness/portable.py), [`model.py`](src/harness/model.py) |
| Owner intent, scope and captured source | [`contract.py`](src/harness/contract.py), [`intent.py`](src/harness/intent.py), [`workspace.py`](src/harness/workspace.py) |
| Issued source context and edits | [`anchors.py`](src/harness/anchors.py), [`line_edits.py`](src/harness/line_edits.py), [`unified.py`](src/harness/unified.py), [`source_context.py`](src/harness/source_context.py) |
| Structured JSON/TOML edits | [`structured.py`](src/harness/structured.py), [`structured_frame.py`](src/harness/structured_frame.py), [`structured_render.py`](src/harness/structured_render.py) |
| Proposal loop and failure feedback | [`engine.py`](src/harness/engine.py), [`repair.py`](src/harness/repair.py), [`guidance.py`](src/harness/guidance.py) |
| Verification, preservation and delivery | [`verify.py`](src/harness/verify.py), [`preservation.py`](src/harness/preservation.py), [`delivery.py`](src/harness/delivery.py), [script and package acceptance](ACCEPTANCE.md) |
| Held native runtime and worker protocols | [`python_wasi.py`](src/harness/python_wasi.py), [`function_wasi.py`](src/harness/function_wasi.py), [`package_wasi.py`](src/harness/package_wasi.py), [runtime status](docs/python-wasi.md) |

Follow an existing focused test under `tests/`. The [smoke lab](bench/smoke/README.md) and `examples/` contain first-party fixtures. A static proposal is not a verified patch; runtime execution remains held.

## Local host tests

Use Python 3.11+ from a checkout, with no native/container test opt-ins:

```sh
unset HARNESS_WASI_TEST_DIR HARNESS_TEST_WASI_DIR WEAK_HARNESS_PODMAN_SELFTEST WEAK_HARNESS_PODMAN_TEST_IMAGE
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
```

For behavior-driving changes, distinguish static diagnostics, mocked outcomes, fixed fixture observations and genuine isolated executions. Do not report skipped, timed-out, unknown, or unrun checks as passes. Attach only sanitized publicly shareable reproductions.

Submit a focused issue or pull request describing scope, evidence, limits, and what has not been verified. For sensitive vulnerabilities, follow [SECURITY.md](SECURITY.md) rather than posting exploit details or credentials publicly. By contributing project-authored code, you agree to make that contribution available under the repository's [MIT License](LICENSE); preserve applicable third-party licenses.
