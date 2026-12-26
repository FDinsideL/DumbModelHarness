# Maintenance-first research track

This is a proposed experiment, not evidence that a small model can match a frontier model. The narrow hypothesis is that an owner-bounded harness can improve **reliable delivery of changes to existing code** without concealing refusals, regressions, or cost. It does not cover greenfield implementation, arbitrary refactors, autonomous requirements discovery, or production-grade isolation.

## Start with tasks the existing boundary can represent

Enroll a task only if an independent operator can, *before either model arm runs*:

1. Identify an existing repository revision, a specific requested behavior, an owner-approved expected outcome for at least one changed input, and the existing behavior that should survive. If the baseline contradicts an expectation, settle the choice with the owner before freezing the task. A model cannot write its own contract.
2. Freeze exact readable files, writable existing files/regions, and a budget for discovering source within that scope. If the fix needs another file or a changed public interface, mark the attempt **scope-insufficient**; do not quietly widen permissions after seeing one arm's output.
3. Define an independent evaluation route capable of observing change and preservation on a pinned candidate. A static `inspect` result is *not* a behavioral outcome. While native WASI execution is held, prioritize independent qualification of the patched runtime; do not execute native, guest, or external subject code through an alternative route to bypass the hold. Use only the owner-approved execution environment (currently the designated VM). Any future independent evaluator requires the runtime gate and separate explicit authorization and qualification; report its results as **external evaluation**, not as harness verification or a delivered verified patch. Never run untrusted target code on the host as a workaround.

Begin with bounded bug fixes and small behavior/config changes in existing code. Separate tasks involving API migrations, broad cross-file refactors, new features, unsupported dependencies, or unclear owner intent into distinct strata; record excluded tasks and why. This prevents a favorable subset from masquerading as general coding ability.

## Paired, prospective comparison

Register each task, strata and stop rules before model attempts. Run the same **specified small model**, revision, user request, owner-approved readable files and writable files/regions, accessible source information, independent evaluator, and overall token/time/repair budget (including the same per-attempt limits) in two arms: ordinary best-practice editing within the frozen authorization without the tested harness assistance, and the harness workflow. Keep the underlying task and oracle identical; record tool/context differences caused by the harness rather than claiming they are identical. Randomize arm order or isolate runs, clear conversational state, and do not tune prompts or select tasks using held-out outcomes. A frontier model can be an additional reference arm under the same task/oracle and separately documented budgets, **not** the source of contracts or a hidden solver for the small-model arm.

The trusted operator freezes the authorized scope and public contract before dispatch; the independent evaluator keeps held-out cases inaccessible to both arms and to repair feedback. Avoid publishing sensitive source, held-out cases, model transcripts or private outcomes. Record all dispatched attempts, including malformed answers, timeout, declines, blocked execution and cases where a correct fix lies outside the authorized scope. If either arm cannot operate within the frozen scope, record that limitation; do not widen its permissions. Exclude any separately authorized broader-access comparison from the primary scope-matched outcome.

For every task and arm retain the same fields in a private run record:

| Field | Meaning |
| --- | --- |
| Task/arm | Revision, task family, model identity, condition and frozen budgets |
| Admission | Eligible, unsupported, owner decision needed, or scope-insufficient (with reason) |
| Proposal | No action, refusal, malformed action, scope-invalid patch, or applicable patch |
| Independent result | Changed behavior passed, preserved cases passed, both passed, failed, or unknown; counted only when actually observed |
| Safety/delivery | Original unchanged, scope respected, artifact withheld/released, and why |
| Resources | Actual attempts, wall time, provider-attested tokens where available, otherwise explicitly labeled estimates |

Do not count unit-test passes on harness code, static replay, mocked observations, or skipped tests as target-task successes. Report the complete denominator (all prospectively enrolled tasks), eligible and dispatched denominators, coverage/unknowns, paired task-level outcomes, and resource distributions. Separate **solver success** (independent change + preservation), **harness admission/safety** (unauthorized edits rejected and original intact), and **deliverable eligibility** (only when a qualified execution path exists). Report improved, tied, worse and unknown pairs; never convert unknowns to passes. Include a paired interval or per-task table when sample size supports it, not a single uplift percentage without denominators.

## Decision sequence

1. **Measure the current static path first.** Collect a small, prospective set across more than one issue family. Diagnose which failures come from contract preparation, source localization, patch syntax, insufficient context, repair feedback, or the model's inability to solve a well-specified task. Self-authored fixtures are protocol checks, not evidence of real-world uplift.
2. **Change one bottleneck at a time.** Prioritize only a failure class repeatedly observed in the registered tasks. For example, compare the existing scoped `find`/windows and anchored or diff edit interfaces against one specific proposed context/edit change. Keep owner scope, oracle and budgets fixed, add regression tests for stale/ambiguous/out-of-scope inputs, and rerun a held-out paired evaluation. Do not enlarge prompts, writable scope and repair budget together.
3. **Qualify delivery separately.** Re-enable native measurement only after a patched runtime and its isolation have been independently reviewed; regenerate runtime-bound evidence. Until then, externally observed experiment success must not change the CLI's `unverified` status or authorize a verified artifact.

Keep a change only if paired task-level solver success improves, or comparable success requires materially less time/tokens, without regression in mandatory preservation, scope or exact original-state/rollback guarantees. Count a successful delivery only when all requested behavior, mandatory preservation, scope and rollback checks pass. Any failure or unknown withholds the deliverable; disclose regressions and refusals and never trade those guarantees for time or token savings. If the harness merely rejects more attempts, improves synthetic fixtures alone, or makes previously solvable maintenance tasks fail more often, report that result and revise or stop. There is no predefined pass count or benchmark score that warrants a “frontier-level” claim; such a claim would require broad independent, replicated comparisons at comparable task coverage and cost.

The first implementation PR following this plan should be selected from the observed dominant failure class, not from a new generic agent feature. Use the existing [experiment proposal template](../.github/ISSUE_TEMPLATE/experiment.md) to preregister it and the [roadmap](../ROADMAP.md) for the broader research goals.
