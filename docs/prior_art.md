I have enough material. Writing up the findings.

## PRIOR-ART SURVEY: state-machine / typestate modelling of nf_tables object lifetimes

Bottom line up front: **the specific idea has essentially no direct prior art.** The adjacent work splits into (i) syntax-level netlink fuzzing that explicitly gives up on object identity, (ii) lifetime-aware fuzzing that is dynamic and heuristic rather than model-derived, and (iii) a kernel-resident automata-monitor framework (RV) that has never been pointed at anything outside the scheduler. The gap between them is exactly where this proposal sits.

---

# A. Netfilter-specific fuzzing and testing

## A1. syzkaller's nf_tables descriptors — fetched and analysed

Two files, both fetched from master today:

| File | Lines | URL |
|---|---|---|
| `sys/linux/socket_netlink_netfilter.txt` | 64 | https://raw.githubusercontent.com/google/syzkaller/master/sys/linux/socket_netlink_netfilter.txt |
| `sys/linux/socket_netlink_netfilter_nftables.txt` | 789 | https://raw.githubusercontent.com/google/syzkaller/master/sys/linux/socket_netlink_netfilter_nftables.txt |
| `…_nftables.txt.const` | 525 | https://raw.githubusercontent.com/google/syzkaller/master/sys/linux/socket_netlink_netfilter_nftables.txt.const |

(There is no `socket_netlink_netfilter_nftables_ext.txt`; the GitHub tree API is blocked from this session, so the file list came from raw probing.)

**What it DOES model — more than commonly assumed:**

- **Batch transactions, yes.** `nft_batch_msg { begin: nft_nlmsghdr[NFNL_MSG_BATCH_BEGIN]; msgs: array[nft_batch_message]; end: nft_nlmsghdr[NFNL_MSG_BATCH_END] } [packed]`, driven by `sendmsg$NFT_BATCH`. 14 message types are in the `nft_batch_message` union (NEW/DEL × TABLE, CHAIN, RULE, SET, SETELEM, OBJ, FLOWTABLE).
- 9 non-batch `sendmsg$NFT_MSG_GET*` calls (GETTABLE/CHAIN/RULE/SET/SETELEM/GEN/OBJ/OBJ_RESET/FLOWTABLE).
- ~40 expression types with full attribute policies (`nft_expr_policy`), plus a separate `nft_expr_policy_dynset` that correctly forbids nested `dynset`.
- `NFT_CHAIN_BINDING` is in `nft_chain_flags`; `NFT_SET_ANONYMOUS` is in `nft_set_flags`; `NFTA_VERDICT_CHAIN_ID` and `NFTA_RULE_CHAIN_ID` exist. So chain bindings and anonymous sets are *syntactically reachable*.
- `NFTA_SET_DESC_CONCAT` / `NFTA_SET_FIELD_LEN` exist, so the pipapo selector is syntactically reachable.
- Packet injection **does** exist globally (`syz_emit_ethernet` in `sys/linux/vnet.txt`, `SYZ_NET_INJECTION` in `executor/common_linux.h`), so packets can traverse an installed ruleset — but nothing correlates the ruleset just installed with the packet injected.

**What it does NOT model — the concrete gaps:**

1. **No object identity.** Two verbatim TODOs in the file are the crux of your proposal:
   - > `# TODO: we should obtain them from somewhere, probably from other netlink messages, but we can't extract output netlink attributes. # for now let's just manually limit it to 4 possible ids to allow lookups` → `type nft_chain_id int32be[1:4]`
   - > `# Handles are assigned sequentially starting from 1… But most likely we won't be able to guess them correctly. Table handles are global, so over time they will diverge from 0 and are totally non-reproducible. All other handles are per table, but since tables are not dropped in between tests, this is not too helpful either (we would need to create a new netns per test to make this reproducible).` → `type nft_handle int64be[1:5]`
   
   Object naming is faked by a tiny alphabet: `nft_table_name = "syz0","syz1"`, chain/set/obj names `"syz0","syz1","syz2"`. Aliasing is the *only* mechanism producing cross-call object reuse.
2. **The entire `NFT_MSG_DESTROY*` family is absent.** `grep -c DESTROY` on both the descriptor and the `.const` returns 0. Missing: `NFT_MSG_DESTROYTABLE/CHAIN/RULE/SET/SETELEM/OBJ/FLOWTABLE`, plus `NFT_MSG_GETRULE_RESET` and `NFT_MSG_GETSETELEM_RESET`. Kernel `enum nf_tables_msg_types` has 34 entries; syzkaller's batch union covers 14 and the GET calls 9. The DESTROY family landed in ~6.3–6.5 (2023).
   - Latest nft feature present in the descriptor is the `inner` expression (~6.2, early 2023) — so the nf_tables model appears to have stopped tracking the UAPI around kernel 6.2. *(Inferred from feature content, not from git log — GitHub's commit view is robots-blocked from this session. Flagging as inference.)*
3. **No abort path can be constructed deliberately.** `end` is a mandatory struct field, so a truncated/missing `BATCH_END` (an abort trigger) is unreachable by construction. Aborts happen only *accidentally*, when a random message in a batch happens to fail validation. Given that nf_tables abort-path bugs are a dominant bug class (see CVE-2026-23111 below), this is a serious gap.
4. **No semantic coupling.** `NFT_SET_CONCAT` ⇄ `NFTA_SET_DESC_CONCAT` ⇄ key length ⇄ pipapo backend selection is uncoordinated, so `nft_set_pipapo` is reached only by luck. Similarly `NFT_CHAIN_BINDING` chains, anonymous sets and their binding/unbinding are never driven as a lifecycle.
5. **No generation/commit/abort awareness at all** — no notion of `genmask`, `nft_trans_phase`, or `->use` counters.

## A2. syzbot's netfilter record

- Dashboard: https://syzkaller.appspot.com/upstream/s/netfilter — **204 fixed, ~15–17 open** as of today. 10 open have C reproducers, 6 syz reproducers.
- syzbot monthly netfilter report (Feb 2026): https://ratatoskr.run/lkml/2026/02/3428958 — 15 open, 1 new, 2 fixed in the month, 194 fixed all-time at that point.
- **The character of the open list is the signal**: RCU stalls (`worker_thread`, `gc_worker`, `addrconf_rs_timer`, `NF_HOOK`, `br_handle_frame`), task hangs (`nfnetlink_rcv_msg`, `do_arpt_get_ctl`), conntrack/bridge warnings. Long-standing: `rcu detected stall in iterate_cleanup_work (2)` reported 2260 days ago; `gc_worker (3)` 1638 days. **There are no open nf_tables object-lifetime UAFs.** syzbot finds nf_tables UAFs occasionally and they get fixed fast, but the residual population it cannot reach is what humans keep mining.

**The 2025–2026 nf_tables CVE stream is overwhelmingly human-found, and overwhelmingly lifetime/transaction bugs:**
- **CVE-2026-23111** — inverted genmask check in `nft_map_catchall_activate()`. The abort path skipped `nft_clear()`/`nft_setelem_data_activate()` on catchall verdict-map elements, so `chain->use` was never restored; repeated aborts drive it to 0 and the chain is freed while verdict elements still point at it. Fix `f41c5d151078c5348271ffaf8e7410d96f2d82f8` — literally deleting one `!`. Found by Oliver Sieber (Exodus Intelligence), early 2025; patched Feb 2026; public exploits Apr/Jun 2026. https://www.penligent.ai/hackinglabs/cve-2026-23111/ , https://securityaffairs.com/193352/hacking/cve-2026-23111-linux-nf_tables-flaw-enables-root-exploits.html , https://fuzzinglabs.com/repro-cve-2026-23111/ . **This is the canonical motivating bug for your proposal**: an abort-path refcount-restoration asymmetry that a `chain->use` typestate model catches trivially and that syzkaller structurally cannot aim at.
- CVE-2024-1086 (`nft_verdict_init`, double-free of skb) — author states explicitly it was found by **manual code auditing** while reading nf_tables: https://pwning.tech/nftables/
- CVE-2022-32250 — NCC Group writeup: https://www.nccgroup.com/research/settlers-of-netlink-exploiting-a-limited-uaf-in-nf-tables-cve-2022-32250/
- Also 2026: CVE-2026-23392 (flowtable UAF / RCU grace), CVE-2026-46324 (`list_del_rcu`), CVE-2026-64006, CVE-2026-80744 (`nf_tables_offload`).

There is also a public methodology writeup that is directly on-point: **"nftables Adventures: An Introduction to Bug Hunting"** (https://kaligulaarmblessed.github.io/post/nftables-adventures-1/). The author reports trying syzkaller with custom configs and external network fuzzing, getting **nothing**, then switching to reading commit logs and manual audit, and finding a dormant-flag/hook-deactivation bug (fix `c9bd26513b3a11b3adb3c2ed8a31a01a87173ff1`). The writeup explicitly enumerates the objects you'd model: transaction queueing, 2-bit **genmask** generation states, the `use` refcount, chain hook registration asymmetry (immediate activation vs deferred deletion), dormant flag toggling.

## A3. nftables userspace test suite

`tests/py` (Python, per-family rule syntax/dump round-trips) and `tests/shell` (shell, per-feature behaviour, run against a live kernel). From the 0.9.7 / 1.0.9 / 1.1.1 release notes (https://lwn.net/Articles/835364/ , https://lwn.net/Articles/948274/ , https://lwn.net/Articles/992760/): parallel execution, feature probing via `features/*.nft`, rootless/netns-isolated runs, `--quick` to skip slow tests, kmemleak integration, `check-tree.sh` layout validation. Categories seen in commit subjects include transactions, maps/vmaps, sets (incl. anonymous set + reset), timeouts, chains, flowtables, cache, owner, netns, packetpath.

> **Caveat / uncertainty:** I could not enumerate `tests/shell/testcases/*` exactly. `git.netfilter.org`, `ftp.netfilter.org`, salsa.debian.org, sources.debian.org, and distro mirrors are all blocked by the egress proxy from this session, and the only reachable GitHub mirror (`Mic92/nftables`) is a decade stale. The category list above is reconstructed from release notes and patch subjects.

**Verdict for your purposes:** `tests/shell` is a genuinely good corpus of *valid, semantically meaningful, multi-command* sequences — it is the closest thing to a hand-written oracle-free behaviour spec of the control plane, and it already contains regression cases for the transaction/abort paths. It is a strong seed source (Lucid used `nft`-generated seeds for exactly this reason) and a good source of "legal transitions" when building the automaton. It is **not** a lifetime model: it asserts on `nft list ruleset` output, not on kernel object state.

Kernel-side, `tools/testing/selftests/net/netfilter/` has 34 `TEST_PROGS` (fetched Makefile). Relevant ones: `nft_concat_range.sh` (pipapo), `nft_flowtable.sh`, `nft_zones_many.sh`, `nft_interface_stress.sh`, `nft_audit.sh`, `nft_queue.sh`. These are data-plane/functional, not lifetime tests.

## A4. Published netfilter-specific fuzzers / harnesses

This is a thin field. Three items, and that's essentially it:

1. **Lucid Dreams I & II** — h0mbre, Oct 2025. https://h0mbre.github.io/Lucid_Dreams_1/ , https://h0mbre.github.io/Lucid_Dreams_2/ , https://github.com/h0mbre/Lucid
   - Bochs-based snapshot fuzzer. Part I fuzzes `NETLINK_ROUTE`, `NETLINK_XFRM`, `NETLINK_NETFILTER`, `NETLINK_CRYPTO`; seeds built by running real `nft` commands including a "stateful" sequence (create table → create set → create object). ~25,866 edges over 1.9M iterations in 15 hours. **Result: one artificial OOB read caused by skipped sanity checks; no real 0-days.**
   - Part II is a dedicated **nftables control-plane harness**: custom `sys_lucid_fuzz` syscall taking `lf_input` → N × `lf_envelope`-wrapped netlink messages (≤24 envelopes × 8192 bytes), pre-allocated skbs, dispatching straight to `nfnetlink_rcv` and bypassing the socket layer. It explicitly aims at "create → modify → use → destroy" sequences and batch-transaction staging/rollback.
   - **This is the closest existing engineering to your (b) option.** Crucially, the mutator is byte-level (insert/delete, bitflip, message duplication/splicing/shuffling) with **no grammar, no model, no object identity**. The negative result in Part I is your strongest argument that raw throughput is not the bottleneck.
2. **NLSaber** (ESORICS 2025, Yajin Zhou's group, CUHK) — https://yajin.org/papers/esorics2025_nlsaber.pdf , https://link.springer.com/chapter/10.1007/978-3-032-07894-0_19
   - Static taint analysis builds "parse graphs" (NLMSG/HDR/ATTRS/NLA/PAYLOAD nodes) of netlink parsing, refined with `nla_policy`, emitted as syzlang. 76 families, 865 operations. 19 new vulns, 12 CVEs. +9.1% coverage over syzkaller on common families, +40.8% including unsupported ones; **NFTABLES specifically 3,147 → 5,418 coverage units.**
   - Notes average netlink nesting depth 15 vs 3 for ioctl — quantifies why hand-writing descriptions doesn't scale.
   - **Explicitly admits the gap you want to fill:** "NLSaber does not account for the relations between attributes within a Netlink message"; cross-message dependencies are handled by heuristic "Handle Attribute" identification and the rest is "difficult to analyze automatically so they are left as future work."
3. **gVisor `pkg/tcpip/nftables`** — Google, from 2024. https://pkg.go.dev/gvisor.dev/gvisor/pkg/tcpip/nftables
   - A partial **reimplementation of nf_tables in Go**: `nftables.go` 1,946 LOC + `nftables_types.go` 1,548 + `nftinterp.go` 1,237 ≈ 4,700 LOC, plus `pkg/sentry/socket/netlink/netfilter/protocol.go` which handles `NFNL_MSG_BATCH_BEGIN/END`, `NFNL_BATCH_GENID`, chain-ID registration (`RegisterChainID`), and **all** the `NFT_MSG_DESTROY*` / `*_RESET` messages syzkaller lacks. It has a `genid`, a per-element `genmask` field, and a `CanCommitChains()` with the comment `// Ref: net/netfilter/nf_tables_api.c:nf_tables_commit()`.
   - **But** it says in source: `// We don't support transactions/generations of tables`. So it is a *validation/data-plane* model, not a lifetime model.
   - **Highly relevant to you as either a differential oracle or a starting skeleton for a reference model**, and as evidence that ~5 kLOC buys you a usable abstract nf_tables.

I found **no** published differential tester for netfilter, and no automata-learning / protocol-state-fuzzing work applied to nfnetlink.

---

# B. Stateful / model-guided kernel fuzzing (weighted to 2022–2026)

Umbrella references: **SoK: Unraveling the Veil of OS Kernel Fuzzing** (arXiv 2501.16165, 2025) https://arxiv.org/html/2501.16165v1 ; **A Survey of Operating System Kernel Fuzzing**, TOSEM 2025, https://dl.acm.org/doi/10.1145/3783992 ; https://wcventure.github.io/FuzzingPaper/

The SoK's own conclusion is worth quoting to you: *"Prior works have explored capturing or modeling explicit and implicit dependencies, yet no consensus has been reached among researchers"*, and *"These dependencies should be incorporated into specifications like Syzlang, which currently does not support specifying dependency."* Also: only 9% of surveyed studies establish ground truth, and there is no kernel-fuzzing benchmark.

## B1. Lifetime/refcount-directed — the nearest neighbours

| System | Venue | What it does | Transfer to nf_tables? |
|---|---|---|---|
| **ACTOR** | USENIX Sec 2023 — https://www.usenix.org/system/files/usenixsecurity23-fleischer.pdf , https://github.com/ucsb-seclab/actor | Extracts "actions" `⟨type, addr, size⟩` (heap alloc/free/ptr-read/ptr-write/index) from KASAN instrumentation + static semantic recovery, then **synthesises programs from bug-pattern templates** in a DSL — UAF is literally `Aa → Ad → [Ar|Aw]`. 9 templates (UAF, double-free, OOB, uninit, null-deref, invalid-free, leak). 41 new bugs across 5.4–6.2; +81% networking coverage. | **Very high conceptual overlap and the single most important paper to read.** ACTOR derives sequences from a *generic heap* bug grammar. Your proposal derives them from a *domain-specific* object-lifetime automaton. ACTOR would not know that `chain->use` is restored on abort or that an anonymous set must be bound before commit — it sees only alloc/free/read/write addresses. The delta you offer is domain semantics; the delta ACTOR offers you is a proven program-synthesis-from-templates pipeline. |
| **CountDown** | CCS 2024 — https://par.nsf.gov/servlets/purl/10559171 , https://dl.acm.org/doi/10.1145/3658644.3690320 , https://github.com/psu-security-universe/countdown | Instruments `refcount_set`, hashes the init call stack into a stable cross-VM "refcount ID", then adds a refcount-relation term to syzkaller's choice table (`log₂(SyzRelation) + k·log₂(RefcntRelation)`). Three mutations: combine syscalls touching the same refcount; repeat decrementing syscalls to drive to zero; inject accessors after. +66.1% UAF bugs vs syzkaller, +32.9% KASAN reports; 9 new bugs. | **Directly analogous idea, dynamically rather than statically derived** — no state machine, "focuses on dynamically tracking refcount operations without formal state abstraction." **Critical caveat for nf_tables**: CountDown hooks `refcount_set`/`refcount_t`. nf_tables does **not** use `refcount_t` for object use-counts — it uses a plain `u32 use` with `nft_use_inc/nft_use_dec/nft_use_inc_restore` under the nfnl mutex (confirmed: `net/netfilter/nf_tables_api.c` has only **3** `refcount_` occurrences; `include/net/netfilter/nf_tables.h` defines `nft_use_inc` as a plain `(*use)++` with a `UINT_MAX` guard). **So CountDown is structurally blind to exactly the counters that CVE-2026-23111 corrupted.** That is a very strong, concrete novelty argument for you. |
| **StateFuzz** | USENIX Sec 2022 — https://www.usenix.org/conference/usenixsecurity22/presentation/zhao-bodong , https://github.com/vul337/StateFuzz | Static analysis identifies "state variables" (long-lived values reachable across syscalls); 3-dimensional feedback prioritises new *value ranges*. 18 new vulns, +19% coverage, +32% state coverage vs syzkaller on Linux/Android drivers. | Partial. This is **value-range feedback, not a typestate automaton** — no states, no transition relation, no oracle. `genmask` and `->use` would be recognised as state variables, which validates the intuition, but the payoff is feedback shaping, not sequence derivation. |
| **MOCK** | NDSS 2024 — https://www.ndss-symposium.org/wp-content/uploads/2024-131-paper.pdf | Context-aware dependency learning to adapt mutation to the current program's context. | Moderate; complementary mutation layer. |

## B2. Specification/dependency inference (the "make syzlang better" line)

| System | Venue / URL | One line | Transfer |
|---|---|---|---|
| **MoonShine** | USENIX Sec 2018 — https://www.cs.columbia.edu/~suman/docs/moonshine.pdf | Distils strace traces of real programs into compact seeds, preserving implicit dependencies. | Good and cheap: distilling `nft` / `tests/shell` traces gives valid nf_tables sequences. Doesn't generalise beyond observed traces. |
| **HEALER** | SOSP 2021 — https://dl.acm.org/doi/10.1145/3477132.3483547 | Learns syscall *influence* relations by dynamic minimisation, uses them to guide generation/mutation. | Would learn "NEWTABLE influences NEWCHAIN" but nothing about commit/abort or object identity. |
| **SyzDescribe** | S&P 2023 | Static, principled syzlang generation for kernel drivers. | Driver-shaped (`file_operations` probing); netlink batch protocol is out of scope. |
| **SyzGen / SyzGen++** | ATC'21 / **S&P 2024** — https://www.cs.ucr.edu/~zhiyunq/pub/oakland24_syzgenplusplus.pdf | Infers explicit dependencies by symbolically matching *insertions* into a global container against *lookups* from user input. +245 dependencies, +71% coverage vs DIFUZE, 10 bugs / 6 CVEs. | **Conceptually the right shape for nf_tables** (handle/name inserted into `chains_ht`/`objname_ht`, looked up by later messages). But it targets `open`/`ioctl`/`read`/`write` and, per the paper, "does not support stateful/transactional APIs requiring complex sequencing beyond simple producer-consumer patterns." |
| **KernelGPT** | ASPLOS 2025 — https://arxiv.org/html/2401.00563v3 , https://github.com/ise-uiuc/KernelGPT | LLM iteratively infers syzlang specs (drivers, and notably some netlink/socket families). | Plausible as a bootstrap for the missing DESTROY family / attribute policies. Does not produce lifetime semantics. |
| **SyzSpec** | **CCS 2025** — https://www.cs.ucr.edu/~zhiyunq/pub/ccs25_syzspec.pdf | Under-constrained symbolic execution with resizable/relocatable "Under-Constrained Memory Objects"; 86 new crashes on 6.10. | **States explicitly it does not infer inter-syscall dependencies** ("needing to call open() before read()"). Argument-shape only. |
| **SyzForge** | 2025 — https://link.springer.com/chapter/10.1007/978-3-031-97620-9_7 | Automated syscall spec generation pipeline. | Same family; same limits. |
| **SyzParam** | CCS 2025 — https://dl.acm.org/doi/10.1145/3719027.3744838 | Incorporates runtime *parameters* (sysfs/module params) into driver fuzzing. | Not transactional; interesting only as "hidden state exists outside syscall args". |
| **KSG** | ATC 2022 — https://www.usenix.org/system/files/atc22-sun.pdf | Symbolic-execution syscall spec generation. | Same family. |
| **syz-declextract** | in-tree, 2024– — `tools/syz-declextract/`, `pkg/declextract/`; issue https://github.com/google/syzkaller/issues/5410 | Clang-AST extraction of syzlang from kernel source, including netlink metadata. | **Read this issue.** Its own limitation list names your gaps: policies as extern vars unhandled; `nla_policy` fields under-used; nested types/arrays unsupported; *"cannot infer if a system call returns a resource"*; and explicit uncertainty about semantic loss when migrating to the kernel's `.yaml` netlink specs. |

## B3. Snapshot / throughput infrastructure

- **kAFL** (USENIX Sec 2017) — Intel-PT, hypervisor-based, OS-agnostic coverage. Substrate, not model.
- **Agamotto** (USENIX Sec 2020) — adaptive VM checkpointing to skip repeated device-init prefixes.
- **Nyx / Nyx-Net** (USENIX Sec 2021 / EuroSys 2022) — https://arxiv.org/abs/2111.03013 , https://github.com/RUB-SysSec/nyx-net . Incremental snapshots + a **structured, grammar-like spec language for message sequences**; Nyx-Net fuzzes stateful network services by snapshotting *between messages*. **Of all the snapshot work this is the most transferable**: incremental per-message snapshots map cleanly onto per-batch-message nf_tables states and would make "explore all abort points in this batch" cheap.
- **Snappy** (ACSAC 2022) — adaptive/mutable snapshots.
- **Lucid** — see A4; the only one actually pointed at nfnetlink.

## B4. Feedback / mutation intelligence

- **Snowplow** (ASPLOS 2025, Google DeepMind + Purdue) — https://www.cs.purdue.edu/homes/pfonseca/papers/asplos25-snowplow.pdf . A GNN "Program Mutation Model" trained on 44.3M successful mutations predicts *which argument to mutate* to reach a target block. 5.2× coverage speedup, +7–8.6% edges at 24h, **86 new crashes in a 7-day campaign vs 0 for syzkaller**. Notably, one of its directed-fuzzing targets was in **`net/netfilter/nf_tables_api.c`** (4.1× speedup, described as relatively easy to reach). No state or lifetime modelling — "argument localization", not semantic dependency.
- **SyzDirect** (CCS 2023) — https://yuanxzhang.github.io/paper/syzdirect-ccs23.pdf — directed greybox fuzzing to a kernel source location (syscall+arg inference for the target). **Useful to you as the delivery vehicle**: if a model says "line X in the abort path is the interesting one", SyzDirect is how you aim at it. **SyzLego** (2024) extends it with dependency inference.
- **SyzRisk** — changepoint/commit-risk-based scheduling of fuzzing effort toward recently-changed code. Relevant given nf_tables' churn rate.
- **FuzzNG** (CCS 2023) and **Hopper** (CCS 2023, https://arxiv.org/abs/2309.03496) — reshape the fuzzing interface / interpretatively fuzz APIs without hand-written specs. Hopper is userspace-library-oriented but its "interpretative" program synthesis over API grammars is conceptually close to generating message sequences from a model.
- **Truman** (NDSS 2025) — https://www.ndss-symposium.org/wp-content/uploads/2025-301-paper.pdf , https://github.com/vul337/Truman . Extracts a **Device Behavior Model** from Linux drivers: inter-message ordering dependencies, intra-message field constraints, **and explicit state dependencies governing which constraints apply in which state** — as directed graphs + expression trees, via LLVM/SVF. 54 bugs, 6 CVEs on QEMU/VirtualBox/VMware/Parallels. **This is the strongest existing precedent for "automatically extract an ordering+state model of a kernel interface and fuzz with it."** Transfer caveat (the paper's own logic): it works because the driver and the virtual device both implement the same *hardware spec*; nf_tables has no such second artefact — though gVisor's nftables is arguably exactly that second artefact.

## B5. "Abstract/reference model as oracle" for a kernel subsystem — this DOES exist, three times

This is the most encouraging finding for option (a).

1. **Hydra** (SOSP 2019) — https://sanidhya.github.io/pubs/2019/hydra.pdf . Filesystem fuzzing with pluggable *checkers* as oracles: SymC3 (crash consistency), **SibylFS as an external POSIX-specification oracle**, built-in logic checks, KASAN. 91 new bugs (9 crash-inconsistency, 4 POSIX violations, 23 logic, 59 memory) — including bugs in the *formally verified* FSCQ.
2. **Metis** (FAST 2024) — https://www.usenix.org/system/files/fast24-liu-yifei.pdf , https://github.com/sbu-fsl/Metis , https://github.com/sbu-fsl/RefFS . Runs the FS-under-test and a **reference implementation (RefFS, 3,993 LOC of C++ FUSE RAM FS)** in lockstep, executes the same op on both, hashes and compares **abstract state** (pathnames, data, dir structure, mode/size/nlink/uid/gid; timestamps excluded as noise), explores with SPIN DFS + Swarm. 12 bugs across 5 filesystems, one latent 16 years. RefFS adds `ioctl_SAVE/RESTORE/PICKLE/LOAD` for cheap state snapshot/restore. **The 4 kLOC reference-model figure is your best cost estimate for an nf_tables abstract model** — and gVisor already wrote ~4.7 kLOC of one.
3. **Veritas / SpecCheck** (SOSP 2025) — https://cs.uwaterloo.ca/~m285xu/assets/publication/ebpf_smt_fuzz-paper.pdf , https://dl.acm.org/doi/10.1145/3731569.3764797 . A **Dafny/SMT reference model** of eBPF instruction semantics + 5 safety properties, used as a specification oracle alongside a fuzzer for the eBPF verifier. 15 bugs (3 unsafe-accepts, 9 safe-rejects), 12 acknowledged.
4. **Themis** (arXiv 2608.01135, Aug 2026) — https://arxiv.org/abs/2608.01135 . Hypervisor-level FS model checker that owns the block device and the clock; uses epsilon-copy fork snapshots and **the FS as its own oracle** (whole-disk diffs with nuisance-field normalisation) rather than a hand-written reference. Found a real Y2038 defect.

**Nobody has done this for a networking/control-plane subsystem.** All four are filesystems or eBPF. That is a clean whitespace claim.

## B6. Fault-injection-guided error-path fuzzing

- **syzkaller's built-in fault injection** is per-call `fail_nth` (confirmed in `executor/executor.cc`: `th->call_props.fail_nth > 0 → inject_fault(...)`, `fault_injected(fail_fd)`, and `rpc::CallFlag::FaultInjected`), riding on the kernel's `CONFIG_FAULT_INJECTION` / `failslab` / `fail_page_alloc` infrastructure via `/proc/self/task/<tid>/fail-nth` (https://docs.kernel.org/fault-injection/fault-injection.html). It injects *one* nth-allocation failure per call. **For nf_tables this is disproportionately valuable**, because an allocation failure mid-batch is precisely what drives the `nf_tables_abort()` path — the path that produced CVE-2026-23111. But syzkaller has no notion of *which* n is interesting; it's uniform-random over allocation index.
- **FIFUZZ** (USENIX Sec 2020, Jiang/Bai/Lu/Hu) — https://www.usenix.org/conference/usenixsecurity20/presentation/jiang — **context-sensitive** software fault injection: the same error site injected under different calling contexts. 50 unique bugs / 317 alerts across 9 C programs (userspace, not kernel). Earlier driver-focused version: ISSRE'19, https://jzuming.github.io/paper/issre19-jiang.pdf ; extended TDSC'23, https://jzuming.github.io/paper/tdsc23-bai.pdf ; **EH-Fuzz** https://sites.google.com/view/eh-fuzz/ .
- **Nothing exists that pairs a lifetime model with fault injection.** "Inject the failure at the allocation *immediately after the object transitions to state S*" is, as far as I can find, unpublished. Given that the nf_tables abort path is the dominant bug locus and is only reachable via mid-batch failure, this is arguably the highest-yield single idea in your proposal.

---

# C. Formal methods on Linux kernel subsystems

## C1. The kernel's RV subsystem — detailed report (directly relevant, and unexploited)

**What it is.** `kernel/trace/rv/` + `include/rv/`, upstreamed by Daniel Bristot de Oliveira (Red Hat) in Linux 6.0 after the RFC series (2021–2022). Docs: https://docs.kernel.org/trace/rv/index.html , https://docs.kernel.org/trace/rv/monitor_synthesis.html , https://docs.kernel.org/trace/rv/da_monitor_synthesis.html . LWN coverage: https://lwn.net/Articles/856539/ , https://lwn.net/Articles/857862/ . Academic basis: *Efficient Formal Verification for the Linux Kernel*, SEFM 2019, https://www.iris.sssup.it/retrieve/dd9e0b32-5496-709e-e053-3705fe0a83fd/SEFM-2019.pdf ; thesis *Automata-based Formal Analysis and Verification of the Real-Time Linux Kernel*, https://bristot.me/files/research/papers/thesis/thesis.pdf .

**How a monitor is written.**
1. Write the spec: a **deterministic automaton as a Graphviz `.dot`**, an **LTL formula** (`.ltl`), or a **hybrid automaton** (DA + clocks/guards/invariants).
2. Run `rvgen` (in `tools/verification/rvgen/`; it replaced the older `dot2c`/`dot2k`):
   - `rvgen monitor -c da -s wip.dot -t per_cpu`
   - `rvgen monitor -c ltl -s pagefault.ltl -t per_task`
   This emits `<name>.h` (the automaton as C tables: `state_names[]`, `event_names[]`, `function[state_max][event_max]`, `initial_state`, `final_states[]`) and `<name>.c` (the monitor skeleton).
3. Include `<rv/da_monitor.h>` / `<rv/ltl_monitor.h>` / `<rv/ha_monitor.h>`, set `#define RV_MON_TYPE …`, and hand-write the **instrumentation**: attach to tracepoints with `rv_attach_trace_probe()` and translate kernel events into automaton events via `da_handle_event()`, `da_handle_start_event()`, `da_handle_start_run_event()`.
4. **Reactors** on violation: tracepoint output by default, plus `CONFIG_RV_REACT_PRINTK` and `CONFIG_RV_REACT_PANIC`. Monitors are enabled/disabled at runtime via `/sys/kernel/tracing/rv/`. There are now KUnit tests for monitors (`CONFIG_RV_MONITORS_KUNIT_TEST`, `rv_monitors_test.o`).

**Monitor instance types** — from `include/linux/rv.h` (fetched):
```c
#define RV_MON_GLOBAL   0
#define RV_MON_PER_CPU  1
#define RV_MON_PER_TASK 2
#define RV_MON_PER_OBJ  3
```
**`RV_MON_PER_OBJ` exists in mainline.** This is the single most important fact in this section for you: the framework can already instantiate one automaton **per kernel object**, with dynamic storage and creation/destruction (`da_create_or_get()`, `da_reset()`, `init_storage()`), and `include/rv/da_monitor.h` has a code path commented *"Trace events for per_task/per_object monitors, report the target id."*

> Note: `Documentation/trace/rv/monitor_synthesis.rst` still documents only global / per-cpu / per-task — the per-object type is ahead of the docs. Flagging that as a real (minor) risk: per-object support may still be in flux.

**Which monitors ship upstream** — from `kernel/trace/rv/Makefile` + `Kconfig` (fetched) and each monitor's `RV_MON_TYPE`:

| Monitor | Type | Domain |
|---|---|---|
| `wip` (wakeup-in-preemptive) | PER_CPU | demo |
| `wwnr` (wakeup-while-not-running) | PER_TASK | demo |
| `sched` (container) → `sco`, `snep`, `scpd`, `sts`, `opid` | PER_CPU | scheduler |
| `sched` (container) → `snroc`, `nrp`, `sssw` | PER_TASK | scheduler |
| `rtapp` (container) → `pagefault`, `sleep`, `wakeup` | LTL, per-task | RT applications |
| `deadline` (container) → `stall` (PER_TASK), `nomiss` (**PER_OBJ**, hybrid automaton), plus `deadline` | — | SCHED_DEADLINE |

Recent additions (2026) are still scheduler/RT: e.g. "rv: Add task latency over budget (tlob) monitor" (https://ratatoskr.run/lkml/2026/08/17435312/t).

**Has anyone written an RV monitor for a non-scheduler subsystem? No.** Every upstream monitor is scheduler, RT-application, or SCHED_DEADLINE. I found no posted RFC for a networking, filesystem, driver, or memory-management monitor. **An nf_tables object-lifetime DA monitor would be the first RV monitor outside the scheduler domain.**

**`nomiss` is your template.** It's the only `RV_MON_PER_OBJ` monitor: `typedef struct sched_dl_entity *monitor_target;`, states `{ready, idle, running, sleeping, throttled}`, events `{dl_replenish, dl_server_idle, dl_server_stop, dl_throttle, sched_switch_in, sched_switch_suspend, sched_wakeup}`, with `da_create_or_get(EXPAND_ID_TASK(p))` on object creation and `da_reset(...)` on teardown. Substitute `struct nft_chain *` / `struct nft_set *` for `sched_dl_entity *` and you have the skeleton.

**Also relevant:** an RFC to write RV monitors **in BPF** (Gabriele Monaco, Sept 2026, http://www.mail-archive.com/linux-trace-kernel@vger.kernel.org/msg27918.html) — motivated precisely by *"Adding a monitor now requires to write in-tree built-in kernel code."* Contested: Alexei Starovoitov pushed back ("I don't think bpf fits here", citing lack of active RV usage); Steven Rostedt defended it. If it lands, an nf_tables lifetime monitor becomes an out-of-tree BPF program — a much cheaper deployment story. **Status: unresolved as of the thread; flagging as uncertain.**

**Non-RV runtime verification of Linux:** *Runtime Verification of Linux Kernel Security Module* (Efremov & Shchepetkov, ISP RAS; FM 2019 Workshops, Springer 2020, https://link.springer.com/chapter/10.1007/978-3-030-54997-8_12) — Event-B model of a security policy + syscall interface, checked by replaying syscall traces. Custom tooling, not the RV subsystem; work-in-progress.

## C2. The kernel's own machine-readable nf_tables spec — worth knowing about

`Documentation/netlink/specs/nftables.yaml` — **2,123 lines, `protocol: netlink-raw`, protonum 12, 34 operations** including `batch-begin`, `batch-end`, `destroytable`, `destroychain`, `getrule-reset`, etc. Rendered: https://www.kernel.org/doc/html/next/netlink/specs/nftables.html ; background: https://docs.kernel.org/userspace-api/netlink/intro-specs.html .

This is a complete, maintained, machine-readable **message/attribute-layout** spec — it feeds `ynl` code generation and the Python CLI. It contains **zero** ordering, state, dependency, or lifetime semantics. Two consequences for you: (1) you get the syntax layer for free, so all your effort goes into the semantic layer; (2) it is direct evidence that the "formal spec of nf_tables" that exists today stops exactly where your proposal starts. It's also worth noting syzkaller's descriptors are *behind* this YAML file (no DESTROY family), so a mechanical YAML→syzlang bridge would already be a contribution.

## C3. Static analysis for lifetime/refcount on kernel C

- **Smatch** (Dan Carpenter) — https://lwn.net/Articles/691882/ ; LWN "Finding locking bugs with Smatch", Daroc Alden, 11 June 2025, https://lwn.net/Articles1023646/ → https://lwn.net/Articles/1023646/ . Flow-sensitive, cross-function, ~20 years in kernel use; recently rewritten locking checks (missed unlock on error path, double lock, double unlock), tracking locks **by type not by name**. Explicit design philosophy of targeting "the actual bugs people are writing" — accepting false negatives to kill false positives. Talk: https://events.linuxfoundation.org/wp-content/uploads/2022/10/Dan-Carpenter-Smatch-Mentorship-Series-Presentation-Template.pdf . **Smatch does have a notion of per-variable state machines internally** (that's its "SM" architecture), which makes it the most plausible existing vehicle for a `->use`/`genmask` typestate check — but I found no published nf_tables-specific Smatch check.
- **Coccinelle/spatch** — pattern-based semantic patches; used for mechanical API migrations, not path-sensitive lifetime reasoning.
- **Sparse** — type/address-space annotations (`__user`, `__rcu`, `__percpu`), lock balance (`__acquires`/`__releases`). Not typestate.
- **Clang Static Analyzer / CSA** — general checkers; a `RefCountChecker` exists for Obj-C/CF retain-release, not kernel refcounts.
- **CID** (USENIX Sec 2021) — *Detecting Kernel Refcount Bugs with Two-Dimensional Consistency Checking*, https://www.usenix.org/system/files/sec21-tan.pdf
- **LinKRID** (USENIX Sec 2022) — *Vetting Imbalance Reference Counting in Linux kernel with Symbolic Execution*, https://www.usenix.org/system/files/sec22-liu-jian.pdf
- **DRVHORN** (arXiv 2605.13246, Hattori/Kobayashi/Sakayori, U. Tokyo) — https://arxiv.org/html/2605.13246v1 . Reduces refcount checking to assertion checking under the invariant "refcount delta is zero when driver init fails"; aggressive slicing + SeaHorn/CHC. 3,387 platform drivers on v6.6: 545 real bugs (29.9% FP), 424 previously unknown, 45 patches merged. **Notably: not typestate — it derives a single universal invariant.** Your abort-path invariant ("`use` after abort == `use` before the batch") is structurally the same trick applied to nf_tables transactions, which is a nice validation of the approach.
- **DCUAF** (ATC 2019) — concurrency UAF in drivers, https://www.usenix.org/conference/atc19/presentation/bai
- *Statically Discover Complex Cross-Entry Use-After-Free Vulnerabilities in the Linux Kernel* (2025) — https://www.researchgate.net/publication/390109539 — the "one entry frees, another uses" pattern, which is precisely the nf_tables shape. I could not get the full text (ResearchGate paywall); **flagging as unverified beyond the abstract.**
- *ML-Guided Typestate Analysis for Static UAF Detection* (ACSAC 2017) — https://dl.acm.org/doi/10.1145/3134600.3134620 — typestate + UAF, but not kernel-specific.

**No tool does typestate/ownership checking on kernel C in the sense you mean** (per-object automaton with domain-defined states, checked across a transactional API).

## C4. `guard()` / `__cleanup__` in netfilter, and Rust

- **Measured on current mainline:** `net/netfilter/nf_tables_api.c` is **12,305 lines** and contains **zero** occurrences of `guard(`, `scoped_guard(`, `__free(`, or `DEFINE_FREE`. (It does contain a `guard(rcu)()` nowhere; the one I saw was in `kernel/trace/rv/monitors/nomiss/nomiss.c`.) For context it has **510** `nft_trans` references and **136** `genmask` references. So the cleanup-attribute wave has not reached nf_tables core at all; lifetime management is still fully manual.
- `nft_use_inc/nft_use_dec/nft_use_inc_restore` on a plain `u32` (with `nft_use_dec_restore` #defined to `nft_use_dec`) — see `include/net/netfilter/nf_tables.h`. `nft_use_dec()` is `WARN_ON_ONCE((*use)-- == 0)`, i.e. it *warns and then underflows*.
- **The kernel already has an informal typestate enum you can build on:**
  ```c
  enum nft_trans_phase {
      NFT_TRANS_PREPARE, NFT_TRANS_PREPARE_ERROR,
      NFT_TRANS_ABORT, NFT_TRANS_COMMIT, NFT_TRANS_RELEASE
  };
  ```
  plus the generation predicates `nft_is_active()`, `nft_is_active_next()`, `nft_activate_next()`, `nft_deactivate_next()`, `nft_clear()`, `nft_active_genmask()`, `nft_set_elem_active()`. **This is already a 5-phase transition relation over a 2-bit generation state, written by hand and enforced by nothing.** That is an extremely strong argument for your proposal: the automaton exists in the maintainers' heads and in `enum` form; it is simply not checked.
- **Rust:** there is **no netfilter code in Rust in the kernel**, and no lifetime-checked netlink layer. `rust/kernel/lib.rs` declares `pub mod net;` but `rust/kernel/net.rs` returns 404 (the module is a directory with minimal contents — sk_buff / phy-adjacent abstractions). Nothing netlink, nothing netfilter. The Rust `nf_tables` crate on docs.rs is an unrelated userspace crate.

---

# D. The negative result: firewall *policy* verification is not what you're doing

Confirmed. This is a large, mature, ~25-year literature, and **every item is about the packet-filtering semantics of a ruleset — which packets are accepted — with no statement whatsoever about the kernel implementation's memory safety, object lifetimes, refcounts, or the netlink control plane.**

Representative citations to use as "not what we're doing":

1. **Diekmann, Michaelis, Haslbeck, Carle — "Verified iptables Firewall Analysis"**, IFIP Networking 2016; extended as **"Verified iptables Firewall Analysis and Verification"**, *J. Automated Reasoning* 2018. https://www.net.in.tum.de/fileadmin/bibtex/publications/papers/verified_iptables_firewall_analysis.pdf , https://link.springer.com/article/10.1007/s10817-017-9445-1 , code https://github.com/diekmann/Iptables_Semantics . The strongest possible example, because it *is* full Isabelle/HOL formalisation of iptables — and it is entirely about packet semantics. Its own scope statement: it computes "minimal service matrices, i.e. graphs which partition the complete IPv4 address space and visualize the allowed accesses between partitions for a fixed service," and explicitly excludes even packet modification: *"packet modification (e.g. NAT, which must not occur in this table) is not considered in this work."* Verified fetch confirms **no discussion of kernel memory safety, object lifetime, refcounting, or the netlink control plane.**
2. **Yuan, Mai, Su, Chen, Chuah, Mohapatra — "FIREMAN: A Toolkit for FIREwall Modeling and ANalysis"**, IEEE S&P 2006. https://www.cs.ucdavis.edu/~su/fireman.pdf . BDD-based static analysis of ACL *configuration files*; detects policy violations, intra-/inter-firewall/cross-path inconsistencies (shadowing, generalization, correlation), and inefficiencies (redundancy, verbosity). Verified fetch: **no discussion of kernel memory safety or implementation-level vulnerabilities**; operates "exclusively at the configuration abstraction level."
3. **Nelson, Barratt, Dougherty, Fisler, Krishnamurthi — "The Margrave Tool for Firewall Analysis"**, LISA 2010. https://www.semanticscholar.org/paper/a8386744fbbcc074c224efadb9290b538b84af23 . First-order model finding / SAT for change-impact analysis of IOS ACLs.
4. **Marmorstein & Kearns — ITVal**, LISA 2005/2006 ("A Tool for Automated iptables Firewall Analysis"; "Inferring Higher Level Policies from Firewall Rules", https://www.seclab.cs.sunysb.edu/seclab/pubs/lisa07.pdf ). MDD-based iptables query engine.
5. **Bartal, Mayer, Nissim, Wool — Firmato**, IEEE S&P 1999 — model-definition language + rule generation from a high-level policy. (Fang/Lumeta are the same group's query-based analysers.)

One nuance worth stating so you're not blindsided: the nf_tables **loop-detection** code (`nft_check_loops`, and `tests/loop-detect.*` in the nftables suite) is the one place where ruleset *graph* semantics and kernel safety touch — a jump/goto cycle is both a policy defect and a kernel stack-exhaustion hazard. Even there, the firewall-verification literature does not address it.

---

# Synthesis: where the idea is novel, and where it isn't

**Not novel (someone has done the adjacent thing):**
- Deriving UAF sequences from an alloc/free/use *pattern grammar* → **ACTOR** (USENIX Sec 2023). Read it first.
- Using refcount relationships to bias syscall pairing toward temporal-memory bugs → **CountDown** (CCS 2024) — but it hooks `refcount_t` and is therefore blind to nf_tables' `u32 use`.
- Extracting an ordering + state model of a kernel interface and fuzzing with it → **Truman** (NDSS 2025).
- Running an abstract reference model in lockstep as a differential oracle for a kernel subsystem → **Metis/RefFS** (FAST 2024, ~4 kLOC reference model), **Hydra/SibylFS** (SOSP 2019), **Veritas/SpecCheck** (SOSP 2025). All filesystems or eBPF.
- A snapshot fuzzer with an nfnetlink batch harness → **Lucid Dreams II** (Oct 2025). It found nothing in Part I's 15-hour campaign.
- Generating better nf_tables syzlang → **NLSaber** (ESORICS 2025), which lifted nftables coverage 3,147→5,418 units and explicitly punts on inter-message dependencies.

**Novel, as far as this survey can determine:**
1. **A typestate automaton over nf_tables objects (table/chain/set/set-element/obj/flowtable) with the generation/commit/abort phases as first-class states.** No paper, tool, or patch series models this. The kernel itself has `enum nft_trans_phase` and the `genmask` predicates as an *unchecked* informal automaton.
2. **Any RV monitor outside the scheduler/RT domain.** `RV_MON_PER_OBJ` exists in `include/linux/rv.h` and `nomiss` proves the machinery works per-object — but 100% of upstream monitors are scheduler/RT. An nf_tables `->use`/`genmask` DA monitor would be the first, and RV gives you the oracle problem for free (a violated transition is a KASAN-free, deterministic, reportable defect *before* the UAF actually fires).
3. **Model-directed fault injection**: deterministically placing the `failslab` injection point at the allocation immediately following a specific object state transition, to force a *specific* abort path. syzkaller's `fail_nth` is uniform-random; FIFUZZ is context-sensitive but userspace. Nobody couples fault injection to a lifetime model. Given that the abort path is where CVE-2026-23111, the dormant-flag bug, and much of the 2023–2026 CVE stream live, this looks like the single highest-expected-value component.
4. **Model-derived object identity.** Every existing netlink fuzzer either guesses handles (syzkaller: `int64be[1:5]`, with a TODO admitting it doesn't work) or ignores them. A model that *tracks* the handles/chain-IDs it created gives you the resource dependency syzlang cannot express — which the SoK names as an open problem and syz-declextract lists as a known limitation.

**Concrete assets you can build on rather than rebuild:**
- `Documentation/netlink/specs/nftables.yaml` (2,123 lines, all 34 ops) — the syntax layer, free and maintained.
- gVisor `pkg/tcpip/nftables` (~4.7 kLOC Go) + `pkg/sentry/socket/netlink/netfilter/protocol.go` — a partial second implementation with batch/genid/chain-ID/DESTROY handling, usable as a differential oracle skeleton; note its own disclaimer that it doesn't do transactions/generations.
- nftables `tests/shell` + `tests/py` — a valid-sequence corpus, MoonShine-style.
- `kernel/trace/rv/monitors/nomiss/` — the only per-object DA/HA monitor, as a copy-paste template.
- `include/net/netfilter/nf_tables.h`'s `enum nft_trans_phase` + `nft_is_active*/nft_activate_next/nft_deactivate_next/nft_clear/nft_set_elem_active` — the automaton the maintainers already wrote down.

**Main risks I'd flag:**
- The cheap win (extend syzkaller's descriptors with the DESTROY family, real chain-ID/handle resources, and abort-able batches) may capture a large fraction of the value at a tiny fraction of the cost — and NLSaber already showed sizable nftables coverage gains from pure description improvement. Be honest with yourself about how much of the delta is "better descriptions" vs "the model".
- `RV_MON_PER_OBJ` is ahead of its own documentation and used by exactly one monitor; treat it as somewhat unstable.
- The BPF-RV RFC that would make out-of-tree monitors practical is contested and unresolved.

**Sources:**
- [syzkaller socket_netlink_netfilter.txt](https://raw.githubusercontent.com/google/syzkaller/master/sys/linux/socket_netlink_netfilter.txt)
- [syzkaller socket_netlink_netfilter_nftables.txt](https://github.com/google/syzkaller/blob/master/sys/linux/socket_netlink_netfilter_nftables.txt)
- [syzkaller ...nftables.txt.const](https://github.com/google/syzkaller/blob/master/sys/linux/socket_netlink_netfilter_nftables.txt.const)
- [syzkaller issue #5410: syz-declextract areas of improvement](https://github.com/google/syzkaller/issues/5410)
- [syzbot netfilter dashboard](https://syzkaller.appspot.com/upstream/s/netfilter)
- [syzbot monthly netfilter report (Feb 2026)](https://ratatoskr.run/lkml/2026/02/3428958)
- [NLSaber (ESORICS 2025)](https://yajin.org/papers/esorics2025_nlsaber.pdf) / [Springer](https://link.springer.com/chapter/10.1007/978-3-032-07894-0_19)
- [Lucid Dreams I](https://h0mbre.github.io/Lucid_Dreams_1/) · [Lucid Dreams II](https://h0mbre.github.io/Lucid_Dreams_2/) · [Lucid](https://github.com/h0mbre/Lucid)
- [nftables Adventures: bug hunting](https://kaligulaarmblessed.github.io/post/nftables-adventures-1/)
- [Flipping Pages (CVE-2024-1086)](https://pwning.tech/nftables/) · [NCC Group CVE-2022-32250](https://www.nccgroup.com/research/settlers-of-netlink-exploiting-a-limited-uaf-in-nf-tables-cve-2022-32250/)
- [CVE-2026-23111 technical](https://www.penligent.ai/hackinglabs/cve-2026-23111/) · [Security Affairs](https://securityaffairs.com/193352/hacking/cve-2026-23111-linux-nf_tables-flaw-enables-root-exploits.html) · [FuzzingLabs repro](https://fuzzinglabs.com/repro-cve-2026-23111/)
- [nftables 0.9.7](https://lwn.net/Articles/835364/) · [1.0.9](https://lwn.net/Articles/948274/) · [1.1.1](https://lwn.net/Articles/992760/) release notes
- [ACTOR (USENIX Sec 2023)](https://www.usenix.org/system/files/usenixsecurity23-fleischer.pdf) · [code](https://github.com/ucsb-seclab/actor)
- [CountDown (CCS 2024)](https://par.nsf.gov/servlets/purl/10559171) · [ACM](https://dl.acm.org/doi/10.1145/3658644.3690320) · [code](https://github.com/psu-security-universe/countdown)
- [StateFuzz (USENIX Sec 2022)](https://www.usenix.org/conference/usenixsecurity22/presentation/zhao-bodong) · [code](https://github.com/vul337/StateFuzz)
- [SyzGen++ (S&P 2024)](https://www.cs.ucr.edu/~zhiyunq/pub/oakland24_syzgenplusplus.pdf) · [SyzSpec (CCS 2025)](https://www.cs.ucr.edu/~zhiyunq/pub/ccs25_syzspec.pdf) · [KernelGPT (ASPLOS 2025)](https://arxiv.org/html/2401.00563v3) · [SyzDirect (CCS 2023)](https://yuanxzhang.github.io/paper/syzdirect-ccs23.pdf) · [MOCK (NDSS 2024)](https://www.ndss-symposium.org/wp-content/uploads/2024-131-paper.pdf) · [MoonShine (USENIX Sec 2018)](https://www.cs.columbia.edu/~suman/docs/moonshine.pdf) · [HEALER (SOSP 2021)](https://dl.acm.org/doi/10.1145/3477132.3483547) · [KSG (ATC 2022)](https://www.usenix.org/system/files/atc22-sun.pdf) · [SyzForge](https://link.springer.com/chapter/10.1007/978-3-031-97620-9_7) · [Hopper (CCS 2023)](https://arxiv.org/abs/2309.03496)
- [Snowplow (ASPLOS 2025)](https://www.cs.purdue.edu/homes/pfonseca/papers/asplos25-snowplow.pdf)
- [Truman (NDSS 2025)](https://www.ndss-symposium.org/wp-content/uploads/2025-301-paper.pdf) · [code](https://github.com/vul337/Truman)
- [Nyx-Net (EuroSys 2022)](https://arxiv.org/abs/2111.03013) · [code](https://github.com/RUB-SysSec/nyx-net)
- [SoK: Unraveling the Veil of OS Kernel Fuzzing](https://arxiv.org/html/2501.16165v1) · [TOSEM kernel fuzzing survey](https://dl.acm.org/doi/10.1145/3783992) · [FuzzingPaper index](https://wcventure.github.io/FuzzingPaper/)
- [Hydra (SOSP 2019)](https://sanidhya.github.io/pubs/2019/hydra.pdf) · [Metis (FAST 2024)](https://www.usenix.org/system/files/fast24-liu-yifei.pdf) · [Metis code](https://github.com/sbu-fsl/Metis) · [RefFS](https://github.com/sbu-fsl/RefFS) · [Themis (arXiv 2026)](https://arxiv.org/abs/2608.01135)
- [Veritas/SpecCheck (SOSP 2025)](https://cs.uwaterloo.ca/~m285xu/assets/publication/ebpf_smt_fuzz-paper.pdf) · [ACM](https://dl.acm.org/doi/10.1145/3731569.3764797)
- [FIFUZZ (USENIX Sec 2020)](https://www.usenix.org/conference/usenixsecurity20/presentation/jiang) · [ISSRE'19](https://jzuming.github.io/paper/issre19-jiang.pdf) · [TDSC'23](https://jzuming.github.io/paper/tdsc23-bai.pdf) · [EH-Fuzz](https://sites.google.com/view/eh-fuzz/)
- [Kernel fault injection docs](https://docs.kernel.org/fault-injection/fault-injection.html)
- [RV index](https://docs.kernel.org/trace/rv/index.html) · [monitor synthesis](https://docs.kernel.org/trace/rv/monitor_synthesis.html) · [DA monitor synthesis](https://docs.kernel.org/trace/rv/da_monitor_synthesis.html) · [LWN: RV interface](https://lwn.net/Articles/856539/) · [LWN: the RV subsystem](https://lwn.net/Articles/857862/) · [RFC V2 series](https://lore.kernel.org/all/cover.1644830251.git.bristot@kernel.org/) · [SEFM 2019](https://www.iris.sssup.it/retrieve/dd9e0b32-5496-709e-e053-3705fe0a83fd/SEFM-2019.pdf) · [Bristot thesis](https://bristot.me/files/research/papers/thesis/thesis.pdf) · [BPF RV monitors RFC](http://www.mail-archive.com/linux-trace-kernel@vger.kernel.org/msg27918.html)
- [Netlink YAML specs intro](https://docs.kernel.org/userspace-api/netlink/intro-specs.html) · [nftables family spec](https://www.kernel.org/doc/html/next/netlink/specs/nftables.html)
- [Smatch: pluggable static analysis](https://lwn.net/Articles/691882/) · [Finding locking bugs with Smatch](https://lwn.net/Articles/1023646/) · [Carpenter talk](https://events.linuxfoundation.org/wp-content/uploads/2022/10/Dan-Carpenter-Smatch-Mentorship-Series-Presentation-Template.pdf)
- [CID (USENIX Sec 2021)](https://www.usenix.org/system/files/sec21-tan.pdf) · [LinKRID (USENIX Sec 2022)](https://www.usenix.org/system/files/sec22-liu-jian.pdf) · [DRVHORN (arXiv 2605.13246)](https://arxiv.org/html/2605.13246v1) · [DCUAF (ATC 2019)](https://www.usenix.org/conference/atc19/presentation/bai) · [ML-guided typestate UAF (ACSAC 2017)](https://dl.acm.org/doi/10.1145/3134600.3134620)
- [gVisor nftables package](https://pkg.go.dev/gvisor.dev/gvisor/pkg/tcpip/nftables)
- [RV of Linux Kernel Security Module (Event-B)](https://link.springer.com/chapter/10.1007/978-3-030-54997-8_12)
- [Verified iptables Firewall Analysis](https://www.net.in.tum.de/fileadmin/bibtex/publications/papers/verified_iptables_firewall_analysis.pdf) · [JAR version](https://link.springer.com/article/10.1007/s10817-017-9445-1) · [Iptables_Semantics code](https://github.com/diekmann/Iptables_Semantics) · [FIREMAN (S&P 2006)](https://www.cs.ucdavis.edu/~su/fireman.pdf) · [Margrave](https://www.semanticscholar.org/paper/a8386744fbbcc074c224efadb9290b538b84af23) · [ITVal / higher-level policies](https://www.seclab.cs.sunysb.edu/seclab/pubs/lisa07.pdf)agentId: ac01194673a9a73f9 (use SendMessage with to: 'ac01194673a9a73f9', summary: '<5-10 word recap>' to continue this agent)
<usage>subagent_tokens: 216507
tool_uses: 138
duration_ms: 1155307</usage>