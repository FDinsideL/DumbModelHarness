# Opt-in legacy Python declaration compatibility

> **Native WASI security hold.** Native function execution is temporarily disabled. The compatibility and measured examples below describe the prior profile; static eligibility and framing remain available. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

The held single-source `--call-functions` profile has base identifier `public-function-json/exact-attribute-error-v2`; if any selected case uses `"observe":"caller-arguments"`, the profile adds `/caller-arguments-v1`. Different profile/source bytes produce a different environment fingerprint and old receipts are not reusable.

Why: older pure-Python modules often spell the implicit builtin base explicitly: `class Amount(object): ...`. Such a module can expose ordinary module-level functions with JSON inputs and results without asking the harness to construct or serialize arbitrary objects on the user's behalf.

The compatibility exception admits the bare builtin name only as the sole base of an undecorated, module-level class with no class keywords or type parameters. Any other occurrence as an identifier, including bindings, aliases or arguments elsewhere, disqualifies that spelling. The class body is limited to a docstring, pass, and plain function declarations with literal defaults. Only ordinary method names and the two legacy special methods `__init__` and `__repr__` qualify in that class. Method bodies still undergo the existing single-function checks. A returned instance is not JSON and is unverified, not automatically converted. Package mode does not inherit this allowance.

This permits an additional spelling; it does not give the subject additional mounts, imports, process or network access. Same pinned read-only WASI runtime, expected outputs outside the guest, fresh instances, bounded streams/fuel/time/memory. Package capability changes, general Python object behavior, native execution, cross-platform equivalence and guarantees about opaque code are not claimed. A host-only parser/eligibility pass is not a performed guest observation.

## Source access in this compatibility snapshot

Native frame/propose/check repair accepts an explicit `--large-view --all` for at most 32KiB/32 complete source windows. Both the default ceiling (16KiB) and the prompt byte cap remain enforced; if any source byte cannot be issued, the complete view is refused. Reissue the same view and content IDs when proposing. Ordinary clients can access the identical source before proposing. This option is an input byte limit, not a token count or a model capability claim.

For a partial **measured** function frame, at most two available windows are automatically opened on statically identifiable, owner-authorized function leads. `reads_for_proposal` contains the exact IDs to pass back with `propose --read ID`; no evidence is reconstructed from user/model claims. This host read decision costs source bytes; users can instead request a full bounded view. A diagnostic patch from this stage never verifies behavior.
