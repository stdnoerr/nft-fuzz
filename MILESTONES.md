# Milestones

Each milestone has an exit criterion that gates the next. Do not start the next one
early; the whole point of the gates is that they are allowed to say stop.

---

## M0 — the rig and the oracle · *target: 1 week*

Prove that a batch goes in and trustworthy kernel state comes out.

- [ ] `hack/provision.sh` runs clean on the fuzzing host
- [ ] `kernel/build.sh` produces a bootable KASAN kernel at the pinned SHA with the
      state-oracle patch applied
- [ ] `hack/run-vm.sh` boots it in under 15 s
- [ ] `cmd/smoke` creates a table + chain over raw nfnetlink, quiesces, reads
      `/sys/kernel/debug/nf_tables/dump`, deletes the table, quiesces, and confirms
      the dump returns to baseline
- [ ] 1000 consecutive quiet iterations produce a byte-identical normalised dump

**Exit:** the last box. If the dump is not stable at rest, every divergence you see
later is noise and nothing downstream is meaningful.

---

## M1 — action IR and wire codec · *target: +1 week*

- [ ] `ir.Action` / `ir.Outcome` frozen enough to build against
- [ ] Allocation tokens: identity is a monotonically fresh token; name, handle and
      address slot are separate attributes that may be reused, the token never is
- [ ] Raw encode/decode for table, chain, rule, set, element, object, flowtable
- [ ] Round-trip tests: encode → send → dump → decode → compare
- [ ] Normalisation: strip sequence numbers, PIDs, clocks; **keep** handles and
      generation info

**Exit:** a hand-written trace of 10 actions executes and every ACK and dump field
is accounted for.

---

## M2 — transaction symmetry matrix · *target: +3 days*

Machine-extract from `nf_tables_commit()` and `__nf_tables_abort()`, for every
message type: activate / deactivate / use± / link / unlink / register / unregister /
retire / destroy / notify, by PREPARE, COMMIT, ABORT, RELEASE. Flag missing inverses
and duplicated authority.

Useful even if the model is never finished, and it diffs across commits as a
variant-analysis tool. **Caveat:** extracted from the implementation, it finds
*asymmetries*, not *wrong* inverses. Human review of every row.

**Exit:** a reviewed matrix checked into `spec/`, with each row carrying a source
anchor.

---

## M3 — the shadow model · *target: +3 weeks*

- [ ] `Step(State, Action) -> set of Outcome`. A **set**, because validation ordering
      and legitimate nondeterminism mean several errnos can be correct. Reply classes
      (accept / reject / unsupported / retryable) are the contract; exact errno is
      secondary until the slice is stable.
- [ ] Four axes tracked separately: logical generation, physical linkage, backend
      view version, data-plane reachability. Publication is four ordered points in
      `nf_tables_commit()`, not one flip.
- [ ] The three core invariants + the ~50 the kernel itself asserts
- [ ] Differential-test against the kernel on the nftables `tests/shell` corpus

**Exit:** zero divergences across the `tests/shell`-derived corpus on a known-good
kernel. Until that holds, every later divergence is a model bug.

---

## M4 — mutants, holdouts, and the first real score · *target: +1 week*

- [ ] Mutant generator: remove a reference release, duplicate a deactivate, take the
      wrong abort branch, omit an unlink or an RCU wait, accept stale GC work, drop
      mutex protection
- [ ] A case counts only when the trace fails on the mutant, does **not** fail on the
      clean parent, reproduces, and minimises
- [ ] Blinded holdouts selected by someone (or something) with no access to the model

**Exit:** a mutant kill rate exists and is above the pre-registered floor.

---

## M5 — fault injection · *target: +2 weeks*

The highest-expected-value component. 39% of transaction-path memory-safety bugs are
reachable only through abort, and abort is only reliably reached by an allocation
failing mid-batch.

- [ ] `/proc/thread-self/fail-nth` driver (thread-local, **not** `/proc/self`)
- [ ] Scope to netfilter via the stacktrace filter — `fail-nth` still honours it, so
      *N* counts only allocations whose stack passes through netfilter. Turns a
      300-allocation syscall into ~12 failure points.
- [ ] Exhaustive *N* enumeration per corpus batch; quiesce, dump, diff after each
- [ ] Optional: `ALLOW_ERROR_INJECTION()` annotations on `nft_trans_alloc`,
      `nf_tables_commit_chain_prepare`, `nft_chain_validate`, `nft_data_init`

**Exit:** full small-scope corpus enumerated, every divergence triaged.

---

## M6 — arms A–E under equal budget · *target: +2 weeks*

| Arm | Configuration |
|---|---|
| A | Corrected syzkaller descriptors (baseline) |
| B | A + seeds |
| C | B + dependency-aware duplicate and metamorphic mutator |
| D | B + standalone model generation and minimisation |
| E | D + lifecycle feedback and controlled schedules |

**D must beat C** on deep-accepted rate, abstract transition pairs and blinded
holdout time. Otherwise keep the cheap mutator and stop expanding the model. Note
that stock KCOV does not attribute async GC and destroy work to the originating
program, so semantic events are the first feedback for those paths, not coverage.

---

## M7 — concurrency

Pull **one** GC-gate experiment forward to the M6 gate rather than waiting.
CVE-2024-26925 (autoload unlock inside the GC bracket) is the first validation case.
Every gate needs a source-backed justification that the region it splits is not
atomic in the real design; findings replay passively or on an uninstrumented kernel;
event loss invalidates the verdict rather than becoming a violation.

Rationale for not deferring: 2023 had 17 of 24 memory-safety bugs needing a multi-op
batch and 1 of 24 needing concurrency. 2026 has 4 of 16 and 9 of 16.
