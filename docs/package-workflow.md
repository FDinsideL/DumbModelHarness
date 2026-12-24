# Inspect the original, then a bad and a good patch

> **Native WASI security hold.** Native package execution is temporarily disabled. Measured verification and runtime-backed repair are unavailable. Static diagnostic frames without a runtime still work. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

The bundled three-file example is first-party. A caller provides strings to
`labels/report.py:label_for` (read-only). It delegates to
`labels/formatting.py:key` (editable). Only ordinary end spaces should be
trimmed. Tabs, accents and internal spaces stay intact. All expected results
come from the visible owner contract; there is no model-generated oracle.

For the bundled first-party example, inspect a patch structurally on supported Linux without a runtime:

```sh
PYTHONPATH=src python3 -B -m harness inspect --repo examples/package_labels/project --contract examples/package_labels/contract.json --patch examples/package_labels/reference.diff
```

Even though this candidate applies exactly, it remains unverified. The owner-approved functional inputs illustrate what a future independent runtime would need to measure.

A static `frame` without a selected runtime never executes code. An unknown original produces no observed model frame. For larger sources `--all` refuses when the existing context cap is exceeded; it never silently clips. Partial static frames only show symbol information already in an issued window. In the metered `run` loop opening a new source window consumes the existing read quota. Empty or unsupported symbol analysis leaves the evidence unchanged. Ambiguous/static calls are not a runtime trace and are not proof of causation. Source, behavioral oracle and receipts have distinct roles.

The receipt authenticates neither the owner nor a future checkout: it records the captured snapshot, full manifest digest, contract and runtime. Recheck exact bytes and modes before applying any diff separately. External diff tools need not preserve nonstandard permission bits; this harness never applies to the checkout.
