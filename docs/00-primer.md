# How nf_tables Breaks

*A primer. Read this first, then the campaign plan, then `model_spec.md`.*

nf_tables is a transactional database that has to undo itself correctly, by hand, on every
error path — while a packet is reading it. Nearly everything that has gone wrong in it for
five years is a failure of that undo. This document explains the machine, the failure, and
what it would mean to model it.

Grounded in torvalds/linux @ `704340f1cd0d` (v7.3-rc4, 2026-09-13) and a corpus of 76
nf_tables memory-safety bugs from 2021 to Sept 2026.

---

## Part I — The machine, from first principles

nf_tables is not a firewall in the sense people usually mean. It is a small object database
with a two-phase commit protocol, exposed over a netlink socket, being read concurrently by
the packet-forwarding path at every instant. Almost every design decision in it follows from
that last clause.

### The objects

| Object | What it is |
|---|---|
| `nft_table` | Top container, per netns and address family. Owns chains, sets, objects, flowtables. |
| `nft_chain` | Ordered list of rules. Three flavours that behave very differently: a **base chain** registers a netfilter hook and is entered from the packet path; a **regular chain** is only reachable by jump/goto; a **binding chain** (`NFT_CHAIN_BINDING`) is an anonymous inline chain owned by the rule that created it. |
| `nft_rule` | Packed array of expressions. Immutable once committed — an "update" is a new rule plus a delete. |
| `nft_expr` | One operation inside a rule. ~40 types. The ones that matter here are the ones that *hold references*: `nft_immediate` (verdict, possibly a jump to a chain), `nft_lookup` (references a set), `nft_objref` (references a stateful object), `nft_dynset` (writes into a set). |
| `nft_set` | Keyed container with a pluggable backend (rhashtable, rbtree, pipapo, bitmap). Plain set or **map**, where elements carry data. Verdict-typed data means elements point at chains. **Named** or **anonymous** — an anonymous set is created inline by a rule and bound to it. |
| set element | Key, optional data, optional timeout, optional stateful expressions. Plus a special **catchall** element matching anything, stored separately from the backend. |
| `nft_object` | Named stateful thing — counter, quota, limit, ct helper, synproxy — referenced through `nft_objref`. |
| `nft_flowtable` | Fast-path offload table bound to a list of netdevs. |

The reference edges between these are what the whole project is about:

```
rule ──(immediate verdict: jump/goto)──> chain
rule ──(lookup)───────────────────────> set
rule ──(objref)───────────────────────> nft_object
set element ──(verdict-map data)──────> chain
set ──(bindings)──────────────────────> nft_set_binding
chain ──(hook)────────────────────────> netdev
flowtable ────────────────────────────> netdev
```

### How references are counted — the crux

When a rule jumps to a chain, the chain's reference count goes up; when the rule goes away it
comes back down. Standard. What is not standard is *how*:

```c
/* include/net/netfilter/nf_tables.h */
static inline bool nft_use_inc(u32 *use)
{ if (*use == UINT_MAX) return false; (*use)++; return true; }

static inline void nft_use_dec(u32 *use)
{ WARN_ON_ONCE((*use)-- == 0); }

static inline void nft_use_inc_restore(u32 *use)
{ WARN_ON_ONCE(!nft_use_inc(use)); }
```

`nft_table.use`, `nft_chain.use`, `nft_set.use`, `nft_object.use` and `nft_flowtable.use` are
**plain `u32`**. Not `refcount_t`. Protected only by the nfnetlink mutex, and the only
automatic check anywhere is that `WARN_ON_ONCE` on underflow — which warns *and then
underflows anyway*.

> **Hold onto this.** A leaked reference count produces no crash, no warning, no leak report,
> and no observable symptom at all. The object stays perfectly reachable, so kmemleak never
> sees it. Nothing is freed, so KASAN never sees it. There is no `refcount_t`, so there is no
> saturation check. The corruption sits in the kernel silently until something later trips
> over it.

### The transaction protocol

Configuration arrives as a **batch**: `NFNL_MSG_BATCH_BEGIN`, a sequence of `NFT_MSG_*`
operations, `NFNL_MSG_BATCH_END`. The batch is atomic — every operation applies or none does.
That atomicity is why the subsystem is hard.

The obvious way to get atomicity is a lock, but the packet path cannot take one. So nf_tables
uses a generation counter instead. Every object carries two bits saying which generations it
is *inactive* in. The kernel's own comment:

```c
/*
 * The gencursor defines two generations, the currently active and the
 * next one. Objects contain a bitmask of 2 bits specifying the generations
 * they're active in. A set bit means they're inactive in the generation
 * represented by that bit.
 *
 * New objects start out as inactive in the current and active in the
 * next generation. When committing the ruleset the bitmask is cleared,
 * meaning they're active in all generations. When removing an object,
 * it is set inactive in the next generation. After committing the ruleset,
 * the objects are removed.
 */
```

The commit is: build the next generation alongside the current one, then publish it.
No lock, no torn state for any single object.

**But publication is not one atomic flip**, and this is the part most descriptions get wrong.
`nf_tables_commit()` has four ordered publication points, and a reader can straddle them:

```c
/* step 2.  Make rules_gen_X visible to packet path */
nft_set_commit_update(&ctx, nft_net);            // 1 · set backend views
    ... nf_tables_commit_chain(net, chain);      // 2 · chain rule blobs

/* pairs with smp_load_acquire in nft_lookup_eval */
smp_store_release(&net->nft.base_seq, base_seq); // 3 · base sequence
gc_seq = nft_gc_seq_begin(nft_net);

/* step 3. Start new generation, rules_gen_X now in use. */
net->nft.gencursor = nft_gencursor_next(net);    // 4 · generation cursor
```

The read side proves it: `nft_set_do_lookup` samples `base_seq` with an acquire load and
*retries the whole lookup* if it changed. That retry loop exists because a set lookup can
genuinely observe a torn view across the sequence. A chain evaluation, meanwhile, holds one
sampled rule blob for its whole traversal.

So the model cannot assert that every observer sees all-old or all-new. It has to track four
things separately — **logical generation, physical linkage, backend view version, and
data-plane reachability** — and prove dependency safety across the combinations the
publication order actually permits. The five-state automaton below is a projection of those
axes, not a replacement for them.

For one object with `gencursor = 0`:

| genmask | meaning | set by | state |
|---|---|---|---|
| `0b01` | inactive in gen 0, active in gen 1 | `nft_activate_next()` | newly created, not yet committed |
| `0b00` | active in both | `nft_clear()` | live |
| `0b10` | active in gen 0, inactive in gen 1 | `nft_deactivate_next()` | deleted, not yet committed |

`genmask == 0` — active in both generations — is the steady state.

### What a batch actually does

```
BEGIN ──> [ NEWSET · NEWRULE · DELCHAIN · … ] ──> END ──┬──> COMMIT
             each appends an nft_trans to                │
             commit_list; objects mutate NOW:            └──> ABORT
             genmask set, use counts inc/dec
             immediately

COMMIT  nf_tables_commit()
  1. validate, prepare chain blobs
  2. FLIP GENCURSOR          <- data plane switches here
  3. nft_clear() survivors, drop dead ones
  4. queue destroy_work — frees happen later, on a workqueue,
     after a grace period

ABORT  __nf_tables_abort()
  walk commit_list IN REVERSE and undo every operation,
  one trans type at a time:
    · NEW* -> destroy, decrement referents
    · DEL* -> nft_clear(), RESTORE referents
  then an inline, unconditional synchronize_rcu()
  <- this is the branch where the bugs are
```

An abort can be triggered by any failing op, or by `ENOMEM` anywhere — which is why fault
injection reaches it and ordinary fuzzing rarely does.

**The asymmetry worth noticing:** the commit path has one job and does it in a fixed order.
The abort path has to know the correct inverse of every one of ~40 operation types, in
reverse, including all the reference-count restoration — and it runs only when something has
already gone wrong.

---

## Part II — Where the bugs come from

Given the above, the failure mode is almost predictable. Someone adds a new operation, gets
the forward path right, and gets the inverse subtly wrong — or gets it right for the ordinary
case and wrong for the catchall variant, or the anonymous variant, or the bound variant.
Nothing tests it, because nothing can see it.

### Worked example: CVE-2026-23111, one exclamation mark

Set up a table with a regular chain `c`, and a verdict map `m` holding a **catchall** element
whose data is `jump c`. Because that element points at the chain, the chain's use count is 1.

Now send a batch that deletes the map, and make it fail.

| # | what happens | model `c->use` | kernel `c->use` | agree |
|---|---|---|---|---|
| 0 | at rest — map catchall element holds `jump c` | 1 | 1 | ✓ |
| 1 | `BATCH_BEGIN` | 1 | 1 | ✓ |
| 2 | `DELSET m` → walks elements, `nft_use_dec(&c->use)` | 0 | 0 | ✓ |
| 3 | a later op fails → batch aborts | 0 | 0 | ✓ |
| **4** | **abort restores the map — but skips catchall elements** | **1** | **0** | **✗** |
| **5** | `DELCHAIN c` | **rejected, EBUSY** | **succeeds, chain freed** | **✗** |
| 6 | a packet traverses the map | — | use-after-free | ✗ |

The whole bug: `nft_map_catchall_activate()` had an inverted genmask test, so on abort the
catchall element's reference was never restored. One character.

**Read row 4 carefully, because it is the argument for this entire project.** At that moment
the kernel is *already corrupted* and there is no symptom whatsoever:

- No crash.
- No warning — `nft_use_dec`'s `WARN_ON_ONCE` only fires on underflow *past* zero, and this
  stopped exactly at zero.
- Nothing is freed, so KASAN is silent.
- The object is still on every list it belongs to, so kmemleak is silent.
- The ruleset dumps identically to a healthy one, because `nft list ruleset` does not show
  use counts.

A crash-oracle fuzzer has to get from row 4 to row 6 by chance: construct the batch, cause it
to abort, then delete the chain, then reach it from the packet path. Four conditional steps
with no feedback signal between them — coverage doesn't change, so a coverage-guided fuzzer
has no reason to pursue it.

A state oracle notices at row 4, on the first attempt, from one comparison. And it would
notice again at row 5 from the return code alone, without reading kernel memory at all.

### The same shape, over and over

Of 76 nf_tables memory-safety bugs from 2021 to now:

- **39% of transaction-path bugs are abort-only** — unreachable except through error unwinding.
- **45% required two operations on the same object inside one batch**, or the same operation
  repeated. This is the single most common shape.
- **24% needed genuine concurrency** — a GC worker, a netlink dumper, or the packet path
  racing the config path.

A bitter irony worth knowing: `NFT_TRANS_PREPARE_ERROR`, the mechanism Pablo added in 6.5
specifically *to fix* abort-path unwinding, itself introduced CVE-2023-4015.

### Three invariants cover most of it

**Invariant 1 — abort symmetry.** After an abort completes, every object's use-count and
genmask equals its value before the batch began.

> Covers CVE-2022-48643, 2023-3390, 2023-3610, 2023-4015, 2023-4563, 2023-4569, 2023-52433,
> 2024-26809, 2024-27011, 2024-27012, 2026-23111, 2026-23278, 2026-23385, 2026-72252.

**Invariant 2 — no double deactivation.** An object may not be deactivated twice without an
intervening activation.

> Covers CVE-2023-4244, 2023-4569, 2023-6817, 2024-0193, 2024-1085, 2024-26581, 2024-26924.

**Invariant 3 — binding monotonicity.** Within a batch, `bound` only goes from false to true;
a bound chain accepts no independent add or delete of its rules.

> Covers CVE-2022-39190, 2023-3610, 2023-3777, 2023-4015, 2023-4147, 2023-5197 — the entire
> chain-binding class.

Three sentences covering roughly a third of five years of nf_tables memory-safety bugs. None
of them are checked by anything today.

---

## Part III — What "modelling" has to mean here

The word covers four quite different things. The project succeeds or fails on picking the
right one.

### ✕ Firewall policy verification

A large, mature, 25-year literature: Margrave, FIREMAN, ITVal, Firmato, and even a full
Isabelle/HOL formalisation of iptables semantics. Every one is about *which packets a ruleset
accepts*. None says anything about kernel memory safety, object lifetimes, refcounts or the
netlink control plane. Different problem — but expect it to come up, so name it and set it
aside.

### ✕ A monolithic DFA of the subsystem

The original framing, and it can't be built. nf_tables is infinite-state: objects are created
dynamically and without bound, and the interesting state lives in the *edges between them*,
not in any one object. Enumerating "all the states" means enumerating all possible rulesets.
There is no finite automaton whose alphabet is the netlink API and whose states are subsystem
configurations.

### ✕ A full reference implementation

Reimplement nf_tables, run both, diff. Metis did this for filesystems with RefFS and it works
— but their reference was 3,993 lines for a much simpler interface. Model nf_tables'
expression semantics and you have written a second nf_tables, which has its own bugs, and
every divergence you investigate will turn out to be yours. gVisor already went partway: ~4.7
kLOC of Go, and its source says plainly `// We don't support transactions/generations of
tables` — it stopped exactly where the interesting part starts.

### ✓ A per-object typestate automaton plus a reference graph

Each object individually has a five-state automaton driven by two bits — that *is* finite and
small:

```
ABSENT --NFT_MSG_NEW*--> NEW --commit--> LIVE --NFT_MSG_DEL*--> DYING --commit--> FREED
   ^      activate_next()  |   nft_clear()  ^    deactivate_next()  |   call_rcu()
   |                       |                |                       |
   +------abort------------+                +--------abort----------+
    nft_trans_destroy                        nft_clear() +
    + nft_use_dec()                          nft_use_inc_restore()
                                             ^^^ CVE-2026-23111 lives here
```

On top of it, a directed graph of reference edges and an integer per node. The explosion lives
in the *product* of many objects, and you handle the product by bounding it, not by
enumerating it. Buildable in 3–5 kLOC.

### Why bounding works

The small-scope hypothesis: if a design has a flaw, it almost always shows up in a small
instance. It holds unusually well here — the historical bugs need two objects and a reference
between them, not two hundred. Exploration bounds: **≤2 tables, ≤3 chains, ≤2 sets, ≤4
elements, batch length ≤6**. With symmetry reduction over object names, that space is
genuinely enumerable rather than sampled.

This is the difference between "fuzzing nf_tables" and what the plan describes. A fuzzer
samples an infinite space and hopes. A bounded model-driven explorer *exhausts* a small one
and knows when it's done.

### What the model deliberately does not know

The scoping decision matters more than any implementation choice, because it keeps this finite:

- **Packet matching.** The model knows `nft_lookup` holds a reference to a set. It has no idea
  what the set matches, and never needs to.
- **Backend data structures.** Pipapo's clone is modelled as a *state* — `CLONE_NEW`,
  `CLONE_MOD`, `CLONE_ERR` — not as a data structure. The rbtree's interval array is not
  reimplemented.
- **Expression payloads**, beyond the handful of flags that change lifetime behaviour:
  anonymous vs named set, timeout present, map vs set, chain binding, base vs regular chain.
- **Hardware offload**, except where it touches the transaction list.

> A useful test for whether a piece of state belongs in the model: **does getting it wrong
> cause memory unsafety, or just a wrong packet verdict?** Wrong verdicts are someone else's
> problem. Only lifetime state goes in.

---

## Part IV — The oracle, mechanically

The model on its own finds nothing. It becomes an instrument when you can compare it, cheaply
and trustworthily, against the real kernel after every single batch.

```
for each generated batch:
    reset       # DELTABLE every table in the long-lived netns
    quiesce     # drain workqueues, force RCU grace periods

    predicted    = model.apply(batch)        # post-state AND expected errno
    actual_errno = sendmsg(nfnetlink_sock, batch)

    quiesce
    actual = read("/sys/kernel/debug/nf_tables/<ns>/dump")

    if predicted != actual:
        minimise, triage — you have something
```

### Why "quiesce" is not optional

Read kernel state at an arbitrary moment and you will see differences that are not bugs — they
are work that hasn't happened yet. nf_tables defers a lot:

- `nf_tables_trans_destroy_work` on a per-netns workqueue, which does a `synchronize_rcu()`
  before releasing transaction objects.
- A *global* `trans_gc_work` feeding off `nf_tables_gc_list`.
- `call_rcu()` callbacks for hooks, chain rule blobs, and GC transactions.
- Timer-driven set-element GC, paced by `set->gc_int`.

So the plan adds a ~20-line debugfs write handler:

```c
flush_work(&nft_pernet(net)->destroy_work);
flush_work(&trans_gc_work);
rcu_barrier();
synchronize_rcu_expedited();
flush_work(&nft_pernet(net)->destroy_work);   /* again: the first flush can queue more */
```

Sub-millisecond when nothing is pending. Without it, every state diff is a coin flip and you
will spend weeks chasing phantoms.

### Why a debugfs dump and not the obvious alternatives

The instinct is to trace the reference counts with eBPF. **It cannot be done:** `nft_use_inc`
and `nft_use_dec` are `static inline` in a header and inline into ~55 call sites. No symbol,
no kallsyms entry, no BTF `FUNC` record — neither fentry nor kprobes has anything to attach
to. The events are not observable; only the resulting *state* is.

drgn works and should be kept as an independent cross-check — attach to `/proc/kcore`, walk
`net->gen->ptr[nf_tables_net_id]`, read the lists. But it needs full DWARF, and a fresh drgn
process pays a multi-second symbol load, so it must be **one long-lived process driven over a
pipe**. A ~150-line seq_file in the kernel is microseconds instead of milliseconds, needs no
debug info, and is the only in-kernel-state oracle that also works under UML — which is what
makes a second, faster lane possible at all.

> **A free bonus in the dump.** Print the per-netns `commit_list`, `destroy_list`,
> `binding_list` and `set_update_list` too. After a quiesce, every one should be empty. A
> non-empty list at rest is a bug on its own, independent of any model prediction.

---

## Part V — Where the test cases come from

Four generators, ordered by confidence rather than sophistication.

### 1. Bounded exhaustive

Enumerate every batch within the scope bounds. Unglamorous, and it is the one that gives you a
defensible claim at the end: not "we fuzzed it for a while" but "we exhausted batch length six
over these object counts."

### 2. The duplicate-action generator

For every ordered pair of operations over the same object, with 0–2 intervening operations
inserted between them, emit the batch — both committed and aborted. The cross product is
small; the historical hit rate is 45%.

It works for a structural reason, not a lucky one. The kernel's transaction records are keyed
by object, and the code paths handling "this object already has a pending transaction" are a
distinct, less-travelled set of branches from those handling "this object is untouched." Every
one of these is such a case:

```
DELSET m ; NEWSETELEM m                -> CVE-2023-32233
DELCHAIN c ; NEWRULE (chain_id=c)      -> CVE-2023-31248, 2023-4147
NEWCHAIN(binding) ; NEWRULE (fails)    -> CVE-2023-3610, 2023-4015, 2023-3390
DELSETELEM e ; DELSET s ; abort        -> CVE-2024-27011
NEWELEM k ; DELELEM k ; NEWELEM k      -> CVE-2024-26924
hook dev0 ; hook dev0                  -> CVE-2025-38678
```

### 3. Fault injection — the main event

The abort path is where the bugs concentrate, and you cannot reach it reliably by sending
invalid input, because invalid input is usually rejected before anything mutates. What reaches
it is **an allocation failing halfway through a valid batch**.

Linux has the machinery: write *N* to `/proc/thread-self/fail-nth` and the *N*-th qualifying
allocation in that thread fails. Read it back afterwards — `0` means the fault fired, so you
know when you have run past the end.

(Use `/proc/thread-self/fail-nth`, not `/proc/self/fail-nth` — the latter resolves to the
thread-group leader.)

The problem: a single nfnetlink batch might do 300 allocations, most in netlink and rhashtable
internals you don't care about. Enumerating 300 failure points per batch is not viable.

**The composition that makes it tractable:** `fail-nth` still honours the stacktrace filter.
Set `require-start` / `require-end` to nf_tables' text range and *N* counts only allocations
whose stack passes through netfilter.

```sh
cat /sys/module/nf_tables/sections/.text > /sys/kernel/debug/failslab/require-start
cat /sys/module/nf_tables/sections/.data > /sys/kernel/debug/failslab/require-end
echo 16 > /sys/kernel/debug/failslab/stacktrace-depth
echo N  > /sys/kernel/debug/failslab/ignore-gfp-wait
```

A 300-allocation syscall becomes a ~12-step exhaustive enumeration. Build `nf_tables` as a
module purely to get those two addresses for free, and boot with `nokaslr` so they survive
reboots.

**For contrast, what syzkaller does with the same mechanism:** runs fault injection once, for
a single call index, only on a program that *just* produced new coverage, capped at N=100,
never re-run when that program is later mutated — and `FailNth` is dropped entirely during
minimization. Its only oracle is a crash. Systematic enumeration over a curated corpus,
checked against a state model, is not something anyone upstream is doing.

> **One gotcha.** `fail-nth` is gated on `in_task()`, so it never fires in softirq or
> workqueue context. Allocations inside `nft_trans_gc_work` and
> `nf_tables_trans_destroy_work` are unreachable this way — those need probability mode plus
> the same stacktrace filter.

### 4. Concurrency

Cannot be skipped, because it is where the subsystem's bugs have moved. In 2023, 1 of 24
memory-safety bugs needed concurrency; in 2026, 9 of 16 do. The racing partner is always one
of four things: the async set-GC workqueue, a concurrent netlink dumper walking an RCU list,
the destroy workqueue, or the packet path.

The move that makes this tractable is refusing to rely on luck. Add a `gc_manual` debugfs mode
so the GC worker runs only when poked — then you *schedule* a GC step between two specific
batches and hunt the `gc_seq` races deliberately. Same for a dumper thread hammering
`nfnetlink_hook` during commit, which is precisely the 2026 bug family.

---

## Part VI — What this cannot do

### Roughly 30% of the bug corpus is invisible to it

Arithmetic and register-index bugs. Parse-time out-of-bounds inside a single expression.
Uninitialised stack leaks in dump paths. NULL dereferences from missing parameter checks.
Packet-path verdict-encoding confusion.

That last category deserves a warning: **CVE-2024-1086, the highest-impact nf_tables bug of
the last five years, is in it.** A double-free of an `skb` arising from how a verdict was
encoded. No lifetime model would ever have produced it. Don't let the model's framing narrow
what you look at when you audit by hand.

### It proves nothing

Bounded exploration under a small-scope hypothesis gives bounded assurance. "No divergence
within these bounds" is a real and useful statement. "nf_tables is correct" is not one you
will ever be able to make.

### The target is harder than it was

The sequential-transaction bug class that produced the 2022–2024 crop has been substantially
mined out and structurally hardened — the `nft_use_inc/dec` helpers, the `nft_trans_gc` API,
`NFT_ITER_UPDATE`, and the 2025–26 RCU-reader wave all closed specific families. A sequential
model pointed at today's mainline is aimed at a thinning population.

Not a reason not to build it. It is the reason the plan says develop on mainline but replay
the corpus on LTS, and the reason the concurrency phase is mandatory rather than a stretch
goal.

### A risk worth naming early

It is possible that most of the value comes not from the model but from simply having better
netlink descriptions. syzkaller's nf_tables descriptors are missing the entire
`NFT_MSG_DESTROY*` family, cannot construct a deliberate abort, and fake object identity with
a four-name alphabet and a TODO admitting it doesn't work. NLSaber lifted nftables coverage
from 3,147 to 5,418 units through description improvement alone.

The plan handles this by making it a half-day experiment in Phase 0 — fix the descriptors,
measure the coverage delta, and find out honestly how much of any eventual result is "the
model" versus "better inputs." If the descriptors capture most of it, that is the finding;
publish it and re-scope.

---

## Part VII — Which document answers which question

| File | Answers |
|---|---|
| **this primer** | *Why does this idea work?* The machine, the failure mode, the four meanings of "model", and the mechanics of the oracle. Read once, then rarely. |
| **the campaign plan** | *What do I do, in what order, and when do I stop?* Seven phases with exit criteria, ROI estimate, kill criteria, kernel config and boot parameters. |
| `model_spec.md` | *What exactly do I implement?* 1,573 lines extracted from mainline: object inventory with lifetime fields, the genmask automaton per object type, the transaction lifecycle phase by phase, the `nft_expr_ops` and `nft_set_ops` calling contracts, all four set backends, an 85-action alphabet, 50 invariants with file:line assertion sites. **The agent's reference.** |
| `cve_taxonomy.md` | *Is this actually where the bugs are?* 82 curated bugs with mechanism, discovery method and a YES/MAYBE/NO judgement on model catchability, plus aggregate splits and the hardening timeline. Also the regression corpus — every YES bug is a Phase 0 test case. |
| `infrastructure.md` | *How do I build the rig?* Execution substrates compared with real numbers, every relevant `CONFIG_` symbol and what it costs, the full fault-injection interface, oracle options ranked, the RV subsystem, determinism knobs. |
| `prior_art.md` | *Has someone already done this?* Netfilter-specific fuzzing, stateful kernel fuzzing 2018–2026, formal methods on kernel subsystems, and the novelty assessment. Read before writing anything up. |

## If you only remember three things

1. **The reference counts are plain `u32`.** That single fact is why nothing currently sees
   this bug class, why CountDown — the nearest published work — is structurally blind to it,
   and why the model has to be an oracle rather than a generator.
2. **The abort path is the target.** 39% of transaction-path bugs, only reachable through
   mid-batch failure, and fault injection scoped by the stacktrace filter is how you reach it
   systematically.
3. **Throughput is not the bottleneck.** 1.9 million nfnetlink iterations in fifteen hours
   found nothing real. The oracle is the whole game.

---

*Source-level claims verified against torvalds/linux @ `704340f1cd0d` (v7.3-rc4, 2026-09-13).
Bug statistics from a scan of the CVEProject/cvelistV5 record store for kernel-CNA records
touching `net/netfilter/`, with discovery attribution read from `Reported-by:` trailers on
upstream commits. Two caveats: the kernel.org CNA began mass-assigning CVEs in Feb 2024 and
backfilled older bugs, so pre- and post-2024 counts are not directly comparable; and a handful
of corpus entries are marked unverified where a reporter trailer could not be read directly.*
