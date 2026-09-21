# Corpus

Three directories, and the separation is the evaluation methodology.

## `dev/` — development cases

Historical CVEs with known triggers. Used to **build and debug** the oracle.
Never used to score it.

The reason is training leakage: everyone building this — you, and every agent
you hand it to — already knows the CVE-2026-23111 trigger. "The model caught
it on iteration one" demonstrates that the trigger was encoded, not that the
method works.

Seed set:

| Case | Revert | Mechanism |
|---|---|---|
| CVE-2026-23111 | `f41c5d151078` | abort path fails to restore `chain->use` for catchall verdict elements |
| CVE-2024-27011 | `86a1471d7cde` | abort path leaks map element references |
| CVE-2023-4569 | `90e5b3462efa` | catchall element deactivated twice |

## `mutants/` — synthetic seeded defects

**This is the real evaluation.** Unlimited, in nobody's training data, and they
give a kill rate rather than a binary.

Mutation operators: remove a reference release; duplicate a deactivate; take
the wrong abort branch; omit an unlink; omit an RCU wait; accept stale GC work;
drop mutex protection.

A case counts only when the produced trace **fails on the mutant revision,
does not fail on its clean parent, reproduces, and minimises**. All four.

## `holdout/` — blinded historical cases

Selected by someone, or something, with no access to the model repository. The
exact triggers are withheld from the generator and used only as blinded tests.
