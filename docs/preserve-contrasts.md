# Pair a requested change with something that must stay unchanged

> **Native WASI security hold.** Native preservation capture and measured checks are temporarily disabled. This contract design remains available, but measured workflows are historical. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

Use a counterpart only where the owner or an approved specification identifies a relevant distinction. For example, a marker should start a label, but an **escaped** marker stays literal. If the actual request or trusted specification already states both, do not ask it again. Freeze the request unchanged, then add this optional map to the ordinary contract:

```json
{"change_obligations":["open"], "preserve_contrasts":{"open":"literal-left"}}
```

Here `open` names an owner or owner-approved repo Source; an existing required change case references it via `source_id`. `literal-left` names an existing **required preserve Case**, itself owner- or approved-spec-authorized. Prefer selecting the ordinary input and `capture:["exit_code","stdout","stderr"]`: existing capture runs the original twice, refuses disagreement, and requires its immutable receipt/pin thereafter. No one needs to guess or restate the output. An existing trusted explicit expected facet is also accepted: baseline must satisfy it and the original preservation comparator then checks the candidate against the observed baseline. For a function case, use the tagged stdout and preserve status. Do not choose stdout alone if status or stderr matters. No new runner, shell action, target file or oracle execution is granted.

Up to three **declared** counterexamples; a partial map protects only its named pairs. Omission means no paired claim, not a proven absence of regressions. The map cannot supply a missing case, promote a model guess, or count the same invocation as both a change and its opposite. Reuse of a preserve case/input across obligations is refused. Raw input bytes never change; function-shaped JSON argument envelopes are normalized conservatively only to detect duplicate inputs. Real unrelated examples may still be bad counterexamples: the program cannot prove a semantic contrast from names, source lines or examples. Check a proposed boundary with a known overbroad wrong change before a prospective trial.

Existing unlinked preservation and legacy receipts behave exactly as before. Changing a link, guard case, selected facets or source changes the contract digest and invalidates old pins. The guarantee remains limited to independently measured inputs/facets in the current snapshot and runtime.
