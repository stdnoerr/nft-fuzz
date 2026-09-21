# Session kickoff prompts

Paste one of these as the first message of a Claude Code session in the repo
root. `CLAUDE.md` loads automatically, so these are deliberately short — they
set the objective and the stopping condition, nothing else.

Start a **fresh session per milestone**. Context exhaustion is the main way
these sessions degrade, and the milestones are designed to be independently
resumable.

---

## Session 1 — M0, bring up the rig

```
Bring up M0. The repo is fresh on this machine and nothing has been built here
yet.

Work in this order and stop at the first thing that fails:

1. Read CLAUDE.md and MILESTONES.md (M0 only).
2. Run hack/provision.sh. Report anything it refuses on.
3. Start the kernel build in the background, logging to /tmp/kbuild.log, and
   poll it. While it builds, read cmd/smoke/main.go, oracle/dump.go and the
   oracle hunk of kernel/patches/0001-* so you know what the smoke test is
   actually asserting and what the dump format is.
4. When the build finishes: mkinitramfs, run the VM, and paste me the full
   console output.
5. Triage every failing check. The dump format and the smoke assertions were
   written without ever being run against a booted kernel, so early failures
   are most likely mine, not the kernel's.

The M0 exit criterion is the 1000-quiet-iteration stability check. Do not
start any M1 work, and do not touch model/ — if you finish early, tell me and
stop.
```

---

## Session 2 — M1, action IR and wire codec

```
M0 is green. Implement M1: the action IR and the wire codec.

Read ir/action.go and runner/doc.go first — the contracts are there. Then read
docs/model_spec.md §7 (the enumerable action alphabet) and §1 (object
inventory). Do not read the whole spec.

Scope for this session:
- raw encode/decode for table, chain, rule, set, element, object, flowtable
- round-trip tests: encode -> send -> dump -> decode -> compare
- normalisation that strips sequence numbers, PIDs and clocks but KEEPS
  handles and generation information

Constraints from CLAUDE.md that apply hard here: stdlib only, identity is
ir.Token and never a handle or name.

Exit: a hand-written 10-action trace executes and every ACK and dump field is
accounted for. Show me the trace and the output.
```

---

## Session 3 — M2, transaction symmetry matrix

```
Build the transaction symmetry matrix (M2).

Machine-extract from nf_tables_commit() and __nf_tables_abort() in $SRC, for
every NFT_MSG_* type, the effects by phase (PREPARE / COMMIT / ABORT /
RELEASE): activate, deactivate, use increment, use decrement, link, unlink,
register, unregister, retire, destroy, notify.

Emit a machine-readable table into spec/, with a source anchor on every row.
Flag missing inverses and duplicated authority.

Two things to keep straight:
- This is extracted FROM the implementation, so it finds asymmetries, not
  wrong inverses. A filled-but-incorrect cell looks fine. Say so in the output.
- Use a subagent to do the source reading and report back. Do not pull
  nf_tables_api.c (12k lines) into your own context.

Exit: the matrix, checked in, plus a list of the rows you could not determine
mechanically and want human review on.
```

---

## Session 4+ — M3, the shadow model

```
Implement the L1 shadow model (M3, first half).

Read model/doc.go — the contract is there and it is not negotiable without
discussing it with me first. Then read docs/model_spec.md §2 (genmask
protocol) and §3 (transaction lifecycle). Use a subagent for anything else you
need from the spec or from $SRC.

L1 scope only: object existence, the four generation axes, reference edges,
use counts, bound and dead flags, nelems, the pending-transaction list. No
errno prediction yet.

The rule from CLAUDE.md that matters most today: do not derive the model from
the implementation. Every transition gets a source anchor AND an independent
ownership rationale that does not cite the code. If you cannot write the
rationale, that transition is not understood yet — flag it rather than
guessing.

Exit: zero divergences on the dev corpus against an unpatched kernel. Any
divergence at this stage is a model bug and I want to see it before you "fix"
either side.
```

---

## Reusable: triaging a divergence

```
The oracle reported a divergence. Before anything else:

1. Confirm it reproduces. Run it 5 times.
2. Confirm quiesce ran before the dump.
3. Minimise the trace by hand or with minimize/ if it exists.
4. Check the fixed and vulnerable kernels if this came from corpus/dev or
   corpus/mutants — a case only counts if it fails on one and not the other.

Then tell me which of these it is, with your reasoning:
  (a) model bug        — our expectation is wrong
  (b) harness bug      — encoding, parsing, or a missing quiesce
  (c) kernel behaviour we do not understand yet
  (d) a real defect

Do not change any invariant or assertion in this session. If it is (d), write
up the minimal reproducer and stop.
```

---

## Reusable: resuming after a break

```
Orient me. Without changing anything:

- git log --oneline -10 and the current diff
- which milestone we are on per MILESTONES.md and which exit criteria are met
- whether the kernel at $SRC is still at the pinned SHA with the patch applied
- whether the VM still boots and the smoke test still passes

Then propose the next single piece of work and wait.
```
