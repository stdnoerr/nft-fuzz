# nft-fuzz

A bounded object-graph model of nf_tables object lifetimes, used as a **differential
state oracle** against a real kernel.

The thesis in one paragraph: nf_tables reference counts (`nft_table.use`,
`nft_chain.use`, `nft_set.use`, `nft_object.use`, `nft_flowtable.use`) are plain
`u32`, not `refcount_t`. A leaked one produces no crash, no warning, no leak report
and no observable symptom — KASAN sees nothing freed, kmemleak sees a reachable
object, and there is no saturation check. The corruption sits silently until
something later trips over it. So the instrument is not a faster fuzzer; it is an
oracle that reads kernel state after every batch and compares it against a model
that knows what the state should be.

Read `docs/00-primer.md` first. Then `MILESTONES.md`. Then `docs/model_spec.md`,
which is the implementation reference.

## Status

**M0 — rig and oracle.** In progress. Nothing below M0 is written yet.

## Quickstart (fresh machine)

```sh
./hack/provision.sh              # toolchain, qemu, deps
./kernel/build.sh                # fetch pinned tree, apply patch, build KASAN kernel
./hack/mkinitramfs.sh            # build initramfs containing the smoke binary
./hack/run-vm.sh                 # boot; the smoke test runs and prints PASS/FAIL
```

`kernel/build.sh` will want ~40 GB of disk and takes 20–90 minutes the first time.

## Layout

| Path | What |
|---|---|
| `kernel/patches/` | The out-of-tree state-oracle patch. Never goes upstream in this form. |
| `kernel/config-fragment` | The debug config. Merged with `defconfig` by `build.sh`. |
| `hack/` | Provisioning, initramfs, VM launch. |
| `ir/` | The stable action/outcome interface. Everything else talks in these types. |
| `model/` | The shadow model: `Step(State, Action) -> set of Outcome`. |
| `wire/` | Raw nfnetlink encode/decode. No `nft` userspace dependency. |
| `oracle/` | Parses the debugfs dump; diffs model state against kernel state. |
| `runner/` | Guest agent: netns setup, batch send, ACK collection, quiesce, dump. |
| `mutate/` | Duplicate-action and metamorphic mutators. |
| `minimize/` | Model-aware trace minimiser. |
| `syzkaller/` | Descriptor patches and seed export. Kept isolated. |
| `corpus/dev` | Development cases. **Used to build the oracle, never to judge it.** |
| `corpus/holdout` | Blinded historical cases. Triggers withheld from the generator. |
| `corpus/mutants` | Synthetic seeded defects. This is the real evaluation. |
| `spec/` | Supported-feature manifest and invariant statements. |
| `docs/` | Primer, model spec, bug taxonomy, infrastructure notes, prior art. |

## Two standing rules

**1. AI must not become the oracle.** A model derived by reading
`nf_tables_api.c` will faithfully reproduce whatever the abort path forgets, and
will then agree with the kernel exactly where the kernel is wrong. Every invariant
needs three things: a pinned source anchor, an independent ownership rationale that
does *not* cite the implementation, and an executable conformance test. A failing
kernel trace never automatically weakens an invariant — it opens a question.

**2. Development cases are not evaluation.** The CVEs in `corpus/dev` are known to
everyone building this, agents included. "The model caught CVE-2026-23111" proves
only that the trigger was encoded. Scoring happens on `corpus/mutants` and
`corpus/holdout`.

## Credits

The plan this implements merges two independent analyses. The experimental design
— equal-budget arms, blinded holdouts, the mutant suite, allocation tokens,
set-valued outcomes — comes substantially from the second one.

## Running a Claude Code session here

`CLAUDE.md` loads automatically and carries the thesis, the two standing rules,
the build commands and the gotchas. `docs/KICKOFF.md` has a short prompt per
milestone — paste one as the first message and start a **fresh session per
milestone**, because context exhaustion is the main way these degrade.
