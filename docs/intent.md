# One question, one decision (v0.3 prototype)

When the user says “retry three times,” a config expecting *additional* retries can mean either 2 (three attempts total) or 3 (initial attempt plus three). Ask about the actual outcome, not implementation details. If the user already gave an exact example **and** authorized that exact edit scope, do not ask again.

The trusted host supplies the user's request and selected file bytes. An operator or intake adapter proposes **one** material ambiguity, one input, two different expected outputs and the alternative edit groups. Use ordinary v2 directly if no material interview is needed and the policy is already known. This release does **not** autonomously discover ambiguity in natural language, look up manuals, authenticate a person, or turn many open decisions into one. The included tests use operator-declared examples. Existing v1/v2 protocols remain standalone and do not prove owner readiness.

## Preflight preservation expectations (operator workflow)

Before freezing a new change contract or dispatching an actor, distinguish a
verified contradictory original behavior from a missing or unsupported
observation. If a trusted fresh original check actually returns X where a
declared preservation expectation requires Y, resolve that material decision
through the existing contract/owner OpenItem: is Y an additional requested
change, or should the existing X be preserved? Unknown execution is not a
contradiction and must not invent an expected value. For a performance
requirement, check the actual original algorithm or supported measured
workload first; a stricter improvement and preservation of existing behavior
are different requests. This is an operator preflight rule, not automatic
natural-language inference, a new model step, or a general performance
verification capability. Re-freeze any approved revised expectations and
scope before assigning work.

## Quick use

Use `python -m harness intent` (or standalone `python -m harness.intent`) under an installation or with `PYTHONPATH=src`. Input is one JSON document on stdin. Here is an entire retry example; the source bytes decode to `retry = 1\n`.

```json
{
  "version": 1, "request": "재시도 세 번으로",
  "files": {"config.toml": {"base64": "cmV0cnkgPSAxCg==", "mode": 420}},
  "formats": {"config.toml": "toml"},
  "shapes": {"two": {"const": 2}, "three": {"const": 3}},
  "groups": {
    "set2": {"file": "config.toml", "parent": [], "keys": ["retry"], "op": "replace", "shape": "two"},
    "set3": {"file": "config.toml", "parent": [], "keys": ["retry"], "op": "replace", "shape": "three"}
  },
  "assumptions": [],
  "witness": {
    "question": "최초 시도를 포함해서 3번인가요, 아니면 실패한 뒤 3번 더인가요?",
    "input": {"initial_attempt": 1},
    "options": [
      {"id": "total3", "label": "최초 시도 포함 3번", "expected": 3, "groups": ["set2"]},
      {"id": "extra3", "label": "최초 시도 후 3번 더", "expected": 4, "groups": ["set3"]}
    ]
  }
}
```

1. `weak-harness intent < draft.json` returns `needs_decision` (exit 4), the verbatim request, explicitly untrusted assumptions, two outcomes **on the same input**, policy shapes, grouped exact target keys and target counts. No bundle, model frame or patch is returned. Groups expand local keys deterministically; no globs, new files, undeclared paths, or new operational permissions. Neither the human nor the model must hand-author a separate rule for every sibling.
2. After the user selects the outcome **and sees the associated scope**, the trusted interface supplies `weak-harness intent --choose total3 --review REVIEW_DIGEST < draft.json`. It returns `owner_ready` (exit 0), the exact revision, selected witness and policy, plus `frame.messages` and a v2 `bundle`. Send the **ready frame** to the model; it contains the selected material outcome as a separately labelled interpretation alongside the verbatim owner source. Use the bundle with v2 propose/inspect to consume the returned action. Bare generic v2 re-framing does not reconstruct the interview-enriched frame. This is **not** a verified behavior or an automatic write.
3. If a trusted owner-facing integration already holds an *exact* example and a real approval for the selected option's `scope_grant`, use `--owner-example '{"input":{"initial_attempt":1},"expected":3}' --approved-policy GRANT`. The owner doesn't have to answer the outcome question again. The plain `policy_digest` is not a grant. The grant is bound to the full current draft, source bundle, choice and exact policy. Matching outcome without scope approval requests only scope; a different input/output remains unresolved. A reviewed grant's mere existence in program output is **not** authorization: an adapter must obtain the owner's consent separately. Never put a model-supplied choice or grant into these trusted CLI flags. Do not expose sensitive examples in process-list-visible command lines; trusted in-process hosts can call `intent.resolve(...)` instead.

If a validated contract already contains a material open question, the normal diagnostic, structured, repair, full-file diff and sparse-range proposal commands stop before issuing a proposal frame or patch. The CLI returns exit 4 (needs_decision) with the recorded question; no model or measurement is started. Read-only source lookup and patch inspection remain possible. This gate honors recorded decisions; it does not infer whether the caller omitted another ambiguity. The full-file diff frame includes additional owner sources verbatim after resolution.

Changes to the request, source, witness, draft assumptions or rules invalidate a stale `--review` or scope grant. If the user rejects both answers or corrects the request, preserve their correction, generate a **new** draft and present the revised effect. No guessing a third option or silently broadening scope. Review digests are fingerprints, not identities or secret capabilities. An already returned receipt stays valid only for its frozen revision; stateless tools cannot globally revoke copies or detect a newer choice without a trusted caller supplying the current revision.

Checks establish structural validity, complete target binding, source/candidate identity downstream, and distinct declared outputs. They do not prove the proposed question is genuinely necessary, that it exhausts all interpretations, or that a natural-language sentence entails any example. The selected witness remains separate from a behavior oracle; an end-to-end behavior claim still needs an independent, trusted comparator on a qualified profile.
