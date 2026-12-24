# Independent final acceptance (experimental, explicit opt-in)

> **Native WASI security hold.** Direct WASI final acceptance is temporarily disabled. The workflow and measured examples below are historical; prospective fingerprints can still be calculated but are not proof of runtime availability. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](docs/python-wasi.md).

A public-only `observed_checks_passed` receipt says that the listed public inputs and compared facets passed. It does not prove that a patch solves every requirement. For a stronger finite test, a trusted owner can provide a second ordinary JSON Contract containing independent cases that the proposed patch must pass before delivery.

This page describes the **direct, single-file Python WASI CLI** profile (held) with `check` or `run`. The direct gate does not enable the function, package, Podman, sparse external observer or other execution profiles. The separate [flat-package acceptance profile](PACKAGE-ACCEPTANCE.md) is also held. Do not add acceptance cases to the model-visible public contract or public intent.

1. Prepare independent, private required change and preserve cases using the existing Contract schema. Same exact owner intent and source read/edit scope as the public contract; different case IDs and exact argv/stdin invocations. Use 2–8 cases, explicit owner-authorized exit and at least one stream expectation; no captured-facet cases. Resolve material owner questions in both contracts first.
2. Retain the source snapshot and both canonical contract digests independently. Compute an approval pin from the exact canonical payload (all values are strings; no final LF):

       {"base":"BASE_DIGEST","environment":"QUALIFIED_ENVIRONMENT","private":"PRIVATE_CONTRACT_DIGEST","profile":"direct-python-wasi","public":"PUBLIC_CONTRACT_DIGEST","schema":"independent-final-acceptance-v1"}

   This is the SHA-256 of UTF-8/ASCII JSON with keys sorted and separators `,` and `:`. The trusted local API `harness.acceptance.admission_digest(base, public, private)` computes the same value; `harness.acceptance.expected_environment()` predicts the prospective direct-runtime identity from the installed trusted parent/worker source hashes, fixed pinned WASI artifacts/capabilities and current host interpreter/platform, without a guest. The owner retains the pin; a model must not approve its own private oracle. The actual runtime is explicitly selected with `--python-wasi`; its archive bytes are independently verified during live startup, and the live identity must equal the owner-pinned expected environment. A changed host/runtime/product identity requires a new owner pin.
3. Run the ordinary command with one extra option:

       python -m harness check --repo PROJECT --contract public.json --patch proposed.diff --python-wasi /absolute/qualified-runtime --acceptance private.json OWNER_APPROVAL_PIN --out NEW_DIR

   `run` accepts the same opt-in flag. The host validates the approval, both contracts and source identities, and measures the private original before creating the model adapter. The actor receives only the public contract and public evidence.
4. If public checks complete successfully, the exact delivered candidate must also pass all the private required cases in a fresh independent replay against the preserved private original reference. The host revalidates the source and both contracts before publication. A private mismatch, unknown result, resource/deadline cutoff, missing discriminating original example or stale identity does not export a patch. The requested output directory is not created for failed acceptance.

The final receipt contains compact acceptance identity and observed counters, not the private inputs, streams or failure witnesses. If a complete bound private verifier result is available, its outcome summary counts passed, failed and unavailable out of the required total. A mixed failure and unavailable test remains withheld; if the independent final proof itself is unavailable no per-case aggregate is asserted. Public-incomplete outcomes are also strictly redacted at the acceptance boundary: no candidate, patch, verification details or recovery frame is returned by that opted-in final gate. Private feedback never becomes a model retry instruction. Public-only operation is unchanged.

The public observation allowance is unchanged (144); this explicit opt-in reserves at most 48 additional ordinary private observations under the same session deadline, with the same fixed runtime and per-case safety bounds. A timeout cannot authorize a successful result.

## Evidence limits shared by both profiles

Independent acceptance is **finite independent measurement** of explicitly approved cases and compared facets, not authenticated model behavior, universally correct intent inference, complete input coverage, production environment equivalence, general sandbox assurance, proof against a deliberately malicious candidate, or increased model solve rate. Owner-selected public and independent examples can still be inadequate. See the [package-specific workflow](PACKAGE-ACCEPTANCE.md) for its separate environment identities, sequential worker contexts and deadline reservations. Both profiles remain on hold.
