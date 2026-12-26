# DumbModelHarness roadmap

Our goal is to make a smaller coding model's changes trustworthy within explicit, measurable limits, not to replace that model with a stronger one or claim that every possible task is solvable.

## Immediate priorities

- Keep diagnostic edits precise: authorized bytes only, unique matching, small scoped context, exact forward/reverse replay and unchanged original.
- Keep material intent choices owner-controlled; distinguish unknown requirements from contradictory examples.
- Maintain fail-closed delivery on missing evidence, failed preservation or scope violations.
- Independently qualify a patched runtime before enabling native execution. Preserve the current hold and never use host execution as fallback.
- Improve static portability and test it on supported platforms, including newline and Unicode handling.

## Maintenance-first research track

Prioritize bounded changes to existing code over greenfield work. The [architecture reset proposal](docs/architecture-reset.md) identifies the missing pre-enrollment intake denominator and the held delivery path, and separates static model attempts from measured verification without bypassing the execution hold. Use the [maintenance-first evaluation protocol](docs/maintenance-evaluation.md) for all prospectively enrolled tasks, and also count incoming requests before eligibility and the human effort to make them admissible. Do not add another edit protocol before establishing where task attempts actually fail. This is a testable direction, not a claim of frontier-model equivalence.

## Evidence-driven development

- Select harder real-world tasks prospectively, with distinct issue families and reproducible references.
- Compare an identical small model under matched inputs, access, budgets and conditions with and without harness changes. Report equal, worse, uncertain and better outcomes, without using stronger models to hide failures.
- Evaluate exact requested behavior, preservation of existing cases and owner-authorized resource bounds. Track solver outcomes separately from tool/safety outcomes, observed checks and cost.
- Keep independent held-out inputs outside the editable source and model context. Use publicly shareable synthetic fixtures for reproducibility, not as a stand-in for sealed evaluation.
- When the intended task cannot be completed under the approved constraints, return a clear failure or unknown and leave the original unchanged.

These are research goals, not promises of complete coverage, reliability, model improvement, performance, or release dates.
