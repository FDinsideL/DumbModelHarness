# Contributing to DumbModelHarness

This is an experimental static-first patch harness. Keep changes small, tied to a concrete problem, and independently reviewable.

- Before proposing a fix, describe the requested change and the behavior that must stay the same. Clarify material ambiguities rather than inventing requirements.
- Prefer a minimal reproducer and a first-party synthetic fixture. Add regression coverage for the intended effect, protected behavior, and meaningful failure cases. Keep third-party code out unless its license/provenance is reviewed and its notices are preserved.
- Do not commit real owner data, private contracts, unshared test cases, logs, prompts, model outputs, credentials, archive assets or local evidence.
- Keep the native WASI execution hold intact. Do not run the old runtime, change its pin or disable checks to make tests pass. Runtime requalification is a separate security-reviewed task.

Use Python 3.11+ from a checkout, with no native/container test opt-ins:

```sh
unset HARNESS_WASI_TEST_DIR HARNESS_TEST_WASI_DIR WEAK_HARNESS_PODMAN_SELFTEST WEAK_HARNESS_PODMAN_TEST_IMAGE
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
```

For behavior-driving changes, distinguish static diagnostics, mocked outcomes, fixed fixture observations and genuine isolated executions. Do not report skipped, timed-out, unknown, or unrun checks as passes. Attach only sanitized publicly shareable reproductions.

Submit a focused issue or pull request describing scope, evidence, limits, and what has not been verified. For sensitive vulnerabilities, follow [SECURITY.md](SECURITY.md) rather than posting exploit details or credentials publicly. By contributing project-authored code, you agree to make that contribution available under the repository's [MIT License](LICENSE); preserve applicable third-party licenses.
