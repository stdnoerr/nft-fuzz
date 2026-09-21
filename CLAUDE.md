# nft-fuzz — agent context

Read this fully before your first tool call. It is short on purpose; the long
documents are in `docs/` and you should read them **on demand, not up front**.

---

## What this project is

A bounded object-graph model of nf_tables object lifetimes, used as a
**differential state oracle** against a real kernel running in QEMU.

We are hunting use-after-free and reference-count bugs in the nf_tables control
plane — the netlink transaction machinery, not the packet path.

## The one fact everything rests on

`nft_table.use`, `nft_chain.use`, `nft_set.use`, `nft_object.use` and
`nft_flowtable.use` are **plain `u32`**, not `refcount_t`:

```c
static inline void nft_use_dec(u32 *use)
{ WARN_ON_ONCE((*use)-- == 0); }        /* warns, then underflows anyway */
```

So a leaked reference count produces **no crash, no warning, no leak report**.
KASAN sees nothing freed. kmemleak sees a reachable object. There is no
saturation check. The corruption sits silently until something later trips over
it.

That is why this project exists and why its shape is what it is:

> **The model is an oracle, not a generator.** We are not building a faster
> fuzzer. We are building something that reads kernel state after every batch
> and knows what that state should be. Throughput is not the bottleneck — a
> published snapshot fuzzer did 1.9M nfnetlink iterations in 15 hours and found
> nothing real.

---

## Two rules that override everything else

### 1. You must not become the oracle

A model derived by reading `nf_tables_api.c` will faithfully reproduce whatever
the abort path forgets, and will then agree with the kernel exactly where the
kernel is wrong. That is the one failure mode that makes the whole project
worthless while looking like success.

Every invariant and every model transition needs **three** things:

1. a pinned source anchor (`file:line`) so it is auditable,
2. an **independent ownership rationale that does not cite the
   implementation** — a sentence about what ownership *requires*, written as if
   specifying the subsystem from scratch,
3. an executable conformance test.

A failing kernel trace **never** automatically weakens an invariant. It opens a
question. If the kernel disagrees with the model, the two possibilities are
"model bug" and "kernel bug", in that order of prior probability — but you
resolve it by reasoning about ownership, not by editing the invariant until the
test passes. **Never** relax an assertion to make a run go green. Stop and say
what you found.

### 2. Development cases are not evaluation

`corpus/dev/` holds historical CVEs whose triggers are in your training data.
They are for **building and debugging** the oracle. They prove nothing about
whether the method works.

Scoring happens on `corpus/mutants/` (synthetic seeded defects, unlimited, in
nobody's training data) and `corpus/holdout/` (blinded historical cases).

If you find yourself about to report "the model caught CVE-2026-23111" as
evidence the approach works — don't. It caught a trigger someone encoded.

---

## Where you are and what exists

| | |
|---|---|
| Pinned kernel | `704340f1cd0dcef829eb62f5b48ae95a2ce17bdf` (v7.3-rc4 window) |
| Kernel source | `$SRC`, default `~/src/linux`. **Grep it. Never recall struct layouts from memory.** |
| Language | Go, end to end. Guest binaries are **stdlib-only** and build `CGO_ENABLED=0`. |
| Current milestone | See `MILESTONES.md`. Nothing past M0 is implemented. |

Built and verified: `kernel/patches/0001-*` (compiles clean, zero warnings),
`kernel/config-fragment`, `hack/*.sh`, `wire/` (raw nfnetlink codec),
`oracle/` (dump parser + differ), `ir/` (action IR), `cmd/smoke`.

Stubs with contracts only, not implemented: `model/`, `runner/`, `mutate/`,
`minimize/`, `syzkaller/`. Read their `doc.go` before writing them — the
contract is there and it is not negotiable without discussion.

---

## Which document to read, and when

Do **not** read these up front. They are large and will eat your context.

| Read | When |
|---|---|
| `docs/00-primer.md` | Once, if you do not already understand the genmask/transaction protocol. |
| `docs/model_spec.md` | Writing `model/` or `wire/`. 1,573 lines, source-anchored. **This is the reference.** Read the section you need, not the file. |
| `docs/cve_taxonomy.md` | Building `corpus/`, or arguing about which bug class something belongs to. |
| `docs/infrastructure.md` | Changing kernel config, fault injection, or the VM. |
| `docs/prior_art.md` | Writing anything up, or deciding whether an idea is novel. |
| `spec/manifest.md` | Deciding whether something is in scope. It probably isn't. |

For source questions, **spawn a subagent** to grep `$SRC` and report back
rather than reading large kernel files into your own context.

---

## How to build and run

### The kernel build does not fit in a tool-call timeout

`./kernel/build.sh` takes 20–90 minutes. Do not run it in the foreground.

```sh
nohup ./kernel/build.sh > /tmp/kbuild.log 2>&1 &
# then poll:
tail -20 /tmp/kbuild.log
```

For a change to the oracle patch only, you do **not** need a full rebuild:

```sh
cd $SRC && make -j$(nproc) net/netfilter/nf_tables.ko   # ~1 min, catches all C errors
```

Do that before every full rebuild. A syntax error found in 60 seconds instead
of 40 minutes is the difference between a good day and a bad one.

### The loop

```sh
./hack/mkinitramfs.sh && ./hack/run-vm.sh     # ~30 s total
```

`run-vm.sh` boots, runs the guest binary, prints results, powers off. Read the
console output. `SMOKE_EXIT=0` is the pass signal.

### Before any commit

```sh
gofmt -l .        # must be empty
go vet ./...      # must be silent
CGO_ENABLED=0 go build ./...
```

---

## Gotchas that will cost you hours

Each of these has already bitten someone.

**Quiesce before you read state.** nf_tables defers a lot: a per-netns destroy
worker that itself does `synchronize_rcu()`, a global GC transaction worker,
and `call_rcu()` callbacks. Reading the dump without writing to
`/sys/kernel/debug/nf_tables/quiesce` first produces differences that are *work
not yet done*, not defects. `oracle.Quiesce()` then `oracle.Read()`, always.

**Publication is four ordered points, not one flip.** In `nf_tables_commit()`:
set backend views, then chain rule blobs, then `smp_store_release(base_seq)`,
then the gencursor. `nft_set_do_lookup` samples `base_seq` with an acquire load
and *retries* if it changed — that retry exists because a reader can straddle
the sequence. Never assert every observer sees all-old or all-new.

**The nfnetlink replay trap.** `nfnetlink_rcv_batch()` has `replay:` labels and
re-executes the whole batch after module autoload. The same input runs once or
twice depending on module state. `hack/mkinitramfs.sh` preloads every `nft_*`
module for this reason. If you add a module, add it there too, or your runs
become irreproducible for reasons unrelated to any bug.

**Elements XOR their genmask; objects assign it.**
`nft_set_elem_change_active` is `ext->genmask ^= nft_genmask_next(net)` — call
it twice in one transaction and you are back where you started. Catchall
elements use `nft_clear()` instead, which is idempotent. Not interchangeable.

**Two element destructors, opposite semantics, near-identical names.**
`nft_set_elem_destroy` *drops* key/data/objref references;
`nf_tables_set_elem_destroy` deliberately does *not*. Picking wrong is a
refcount bug by construction.

**`fail-nth` is thread-local.** Use `/proc/thread-self/fail-nth`, not
`/proc/self/fail-nth` — the latter resolves to the thread-group leader. It is
also gated on `in_task()`, so it never fires in softirq or workqueue context;
GC-worker allocations need probability mode plus the stacktrace filter.

**kmemleak cannot see our bug class.** It reports *unreachable* allocations. A
leaked `use` count keeps the object fully reachable. It is in the config for a
different class entirely; do not reach for it when chasing a leak.

**Do not create a netns per iteration in the throughput lane.** Teardown is
serialised through a single-threaded `netns_wq` and costs
`synchronize_rcu_expedited()` plus `rcu_barrier()`. Two lanes: fresh netns for
determinism/replay, one long-lived netns reset by `DELTABLE` for bulk
exploration. See `runner/doc.go`.

**Identity is `ir.Token`, never a handle or a name.** Handles are monotonic and
per-table, names are reusable, both get recycled. Keying the model by either
silently merges two incarnations and makes the ABA class invisible *to the
model* — which is worse than not looking. `ir/action.go` explains why.

---

## Conventions

- **No new dependencies** without asking. `wire/`, `oracle/` and anything that
  runs in the guest are stdlib-only so the binary is static and drops into an
  initramfs. The module currently has zero third-party imports; keep it that way
  unless there is a real reason.
- **Comment the *why*, never the *what*.** Every non-obvious constant, ordering
  constraint or workaround gets a sentence saying which kernel behaviour forced
  it, ideally with a `file:line`. Future-you will not remember.
- Keep `BASELINE.md` honest. If you move off the pinned SHA, update it in the
  same commit and record what broke.
- The kernel patch is **out-of-tree forever**. It deliberately exports internal
  state. Do not try to make it upstreamable.

## When to stop and ask

Stop, report, and wait rather than guessing, when:

- the model and kernel disagree and you cannot explain which is wrong
- you want to change an invariant, a `doc.go` contract, or `ir/`
- an exit criterion in `MILESTONES.md` is not met and you are tempted to
  proceed anyway
- a run produces a KASAN report, a `WARN_ON` from `nft_use_dec`, or a lockdep
  splat — **that is potentially the finding; do not "fix" past it**
- you are about to add a dependency, a new package, or a second language
- you have been going for a while without a green `go vet` and a booting VM

Partial progress plus an honest description of the blocker is worth more than a
plausible-looking implementation nobody has run.
