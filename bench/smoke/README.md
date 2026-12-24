# Independent CSV smoke lab (one authored task, not a model benchmark)

This lab fixes the public project at `examples/csvjson/project` and keeps the
six test-only cases and their expected values outside that project. The cases
are published to make the demonstration reproducible, so they cannot serve as
permanently private benchmark data. Do **not** mount this directory or expose
its outputs to any model under evaluation. Testing a real claim requires fresh,
privately held-out tasks on independent repositories.

`make_fixtures.py` regenerates reviewed diffs from the synthetic base: a
reference, no-op, wrong column order, changed UTF-8 output, broken CSV quoting,
hardcoded public columns, and editing an unauthorized file. The reference
implements only the stated case of distinct, existing column names. An empty
diff is intentional for the no-op; an out-of-scope diff tests structural
rejection, not a behavioral defect. Public UTF-8 and hardcoded-column errors can
look fine on ASCII examples. Escaping non-ASCII characters is semantically valid
JSON but changes the *previous CLI's bytes* when no flag is provided.

`grader.py` consumes actual externally supplied observations, never imports or
executes candidate code. A missing, duplicate, skipped, aborted, nonzero, or
malformed case is not a pass. A fresh process must observe the exact candidate
snapshot for each case, with input over stdin and only that case's argument
values given to the program. The evaluator checks return code and stderr
separately; original CLI bytes are exact; changed JSON compares ordered keys and
string values, with non-semantic JSON whitespace allowed. An arbitrary caller's
claimed observations do not constitute a trusted receipt.

From repository root:

    PYTHONPATH=src python -B -m unittest discover -s tests -p test_smoke_oracle.py -v
    PYTHONPATH=src python -B -m unittest discover -s tests -p test_e2e_critic.py -v
    PYTHONPATH=src python -B -m harness inspect --repo examples/csvjson/project \
        --contract examples/csvjson/contract.json --patch bench/smoke/patches/reference.diff

The first command tests the grader with **constructed observations**, and golden
patch replay without executing a candidate. The CLI suite creates disposable
dirty working copies and uses the real CLI to test its static path, source drift,
output directory rules, and fail-closed path if isolation is unavailable. Only a
qualified backend can validate project execution. A successful `inspect` means a
patch applies in memory; it says nothing about desired runtime behavior.

## First-party fixture observations

The separate QA-only `pinned_lab.py` executes only six individually pinned,
self-authored benign CSV fixtures using fixed inputs. It is **not a sandbox**,
never accepts arbitrary source or patches, and is never imported by the
application. The out-of-scope diff is deliberately not executed. These public
fixtures test the grader and illustrate why public cases alone can miss
regressions. They are not an independent model benchmark or runtime
qualification. No historical receipt or model output is included.
