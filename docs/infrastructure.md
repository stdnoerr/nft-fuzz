I verified everything against mainline source rather than memory. Baseline: **torvalds/linux @ `704340f1cd0d`, 2026-09-13, v7.3-rc4**. Sparse-checked-out `net/netfilter`, `kernel/trace/rv`, `include/rv`, `arch/um`, `lib`, `mm`, `tools/verification`; also cloned lkl/linux, syzkaller, drgn, kAFL, Nyx, snapchange to check liveness.

---

# Infrastructure feasibility: model-guided differential tester for nf_tables

## 0. The finding that determines the whole project

`include/net/netfilter/nf_tables.h:1263-1284`:

```c
static inline bool nft_use_inc(u32 *use)
{ if (*use == UINT_MAX) return false; (*use)++; return true; }
static inline void nft_use_dec(u32 *use)
{ WARN_ON_ONCE((*use)-- == 0); }
static inline void nft_use_inc_restore(u32 *use)
{ WARN_ON_ONCE(!nft_use_inc(use)); }
#define nft_use_dec_restore nft_use_dec
```

`nft_table.use`, `nft_chain.use`, `nft_set.use`, `nft_object.use`, `nft_flowtable.use` are **plain `u32`**, not `refcount_t`. Consequences:

- **No sanitizer will ever catch a leaked `use` count.** Not KASAN, not refcount_t's built-in saturation checks, not kmemleak (a leaked count keeps the object *reachable*). The only built-in signal is `WARN_ON_ONCE` on *underflow*.
- A positive leak (`use` stuck at 1 when it should be 0) manifests only as a silent `EBUSY` on delete. That is invisible to syzbot.
- The only exceptions that *do* get refcount_t checking: `nft_set.refs` is `refcount_t` (`nf_tables.h:584`) and `nft_set.nelems` is `atomic_t` (`:597`).

This is exactly why a model is needed, and it means **your oracle must read kernel state, not wait for a crash.** Everything below is organized around that.

Also: `nf_tables` creates **zero named kmem_caches**. `grep -rn "kmem_cache_create\|KMEM_CACHE(" net/netfilter/` returns only `nf_conntrack`, `nf_conntrack_expect`, `flow_offload`, `nf_conncount_*`, `ip_vs_conn`, `xt_hashlimit`. Every nft object comes from `kmalloc-N`/`kvmalloc`.

---

## 1. Execution substrate

### (a) QEMU/KVM + KASAN — the baseline, keep it as the reference lane

| | |
|---|---|
| Setup | hours (you probably have it) |
| Throughput | ~200–2000 nfnetlink batches/s warm, KASAN on, single CPU; 1–50/s once you add a per-iteration state oracle |
| Fidelity | 100% |
| Sanitizers | all of them, including the ones nothing else supports (KMSAN, KCSAN, kprobes/BPF) |

**Reboot cost:** 3–15 s for minimal kernel + initramfs. Never per-iteration.

**Do not reset with a netns per iteration.** Verified in `net/core/net_namespace.c`:
- `netns_wq = create_singlethread_workqueue("netns")` (`:1274`) — one global thread.
- `__put_net()` (`:749`) pushes onto an llist and queues a single global `DECLARE_WORK(net_cleanup_work, cleanup_net)` (`:747`).
- `cleanup_net()` (`:666-728`) runs every pernet `->exit`, then `rcu_barrier()` (`:713`); `ops_undo_list()` does `synchronize_rcu_expedited()` / `synchronize_rcu()` (`:244-246`).

So netns teardown is serialized, batched, and costs two full grace periods. Realistically ~50–200 ms amortized each. That caps you in the tens/s before you've done any work.

**Do this instead:** one long-lived netns; reset between iterations by issuing `NFT_MSG_DELTABLE` for every table (an nfnetlink batch, same path you're already driving). Caveats: this does *not* reset `nft_net->gc_seq`, module refcounts, or drain the destroy/GC workqueues — see §6 for the barrier.

**The `replay` trap** (`net/netfilter/nfnetlink.c:384-386, 568-572`): `nfnetlink_rcv_batch()` has `replay:`/`replay_abort:` labels and re-executes the whole batch after `nft_request_module()` autoloads an expression module. The *same input* runs once or twice depending on module state. **Preload or build in every `nft_*` module before fuzzing**, or your runs are irreproducible for reasons unrelated to your bug.

### (b) LKL — alive, netlink-ready, but stuck on 6.12

`github.com/lkl/linux`, single `master` branch, HEAD `2a4f7d0c` dated **2026-08-19** (26 days ago). **`tools/lkl` does not exist in mainline** — LKL is out-of-tree only.

**Base kernel: `VERSION=6`, `PATCHLEVEL=12`, `SUBLEVEL=0`.** ~22 months behind mainline. This is the decisive strike.

What works (verified in the repo):

- **nfnetlink: yes, trivially.** `tools/lkl/lib/net.c:207` already does `lkl_sys_socket(LKL_AF_NETLINK, LKL_SOCK_DGRAM, LKL_NETLINK_ROUTE)` and drives rtnetlink through `lkl_sys_sendmsg`/`recvmsg`. Swapping `NETLINK_ROUTE` → `NETLINK_NETFILTER` and sending nfnetlink batches is a ~50-line harness.
- **KASAN: yes.** `arch/lkl/Kconfig`: `config LKL ... select HAVE_ARCH_KASAN`, `select ARCH_WANT_FRAME_POINTERS`, `select TRACING`, `select NO_PREEMPT`, `select UACCESS_MEMCPY`. `arch/lkl/configs/fuzzing_defconfig` ships `CONFIG_KASAN=y`. `tools/lkl/Makefile.autoconf:2`: `KASAN_HOSTS=elf64-x86-64` — KASAN is enabled only when the host link format is x86-64 ELF.
- **libFuzzer integration exists**: `CONFIG_LKL_FUZZING` (libFuzzer instrumentation), `CONFIG_LKL_LINE_COV` (SanitizerCoverage, clang only). `tools/lkl/Makefile:119`: fuzzers build with `-fsanitize=fuzzer --coverage`. Two worked examples to copy: `tools/lkl/fuzzers/hid/` and `tools/lkl/fuzzers/binder/` (the latter with libprotobuf-mutator + a CVE-2023-20938 seed).

**Can you build net/netfilter into it?** Neither defconfig has `CONFIG_NETFILTER`. But `net/netfilter` is arch-independent C. You'd add `NETFILTER=y NETFILTER_ADVANCED=y NF_TABLES=y` + the `NFT_*` expressions — all **`=y`, since LKL has no module support**. One arch quirk is already handled for you: `net/netfilter/Makefile:96-100` guards `nft_set_pipapo_avx2.o` with `ifdef CONFIG_X86_64 / ifndef CONFIG_UML`; LKL is `ARCH=lkl` so `CONFIG_X86_64` is unset and the AVX2 variant is excluded automatically.

**ASAN/UBSAN as a userspace library — clarify the question.** You cannot meaningfully compile the kernel objects with host `-fsanitize=address`: ASAN and the kernel's own allocator both want to own redzones and shadow. The working combination — and what LKL's own fuzzers do — is **host ASAN/libFuzzer on the harness + KASAN inside the kernel library**. `CONFIG_UBSAN` is kernel-side; `arch/lkl` does **not** select `ARCH_HAS_UBSAN` in the 6.12 base, so UBSAN needs a one-line patch (verify on your checkout).

**Honest caveats — this is not a drop-in 100x:**

1. **6.12 base.** You'd be testing 6.12-era nf_tables. Rebasing `arch/lkl` onto 7.x is a real port, not a merge.
2. **`depends on !SMP`** (`arch/lkl/Kconfig`). You will never see the SMP-only races — and the gc_seq/commit races in `nft_trans_gc_work_done()` are exactly that class.
3. **No modules, no kprobes, no ftrace, no BPF, no `/proc/kcore`.** Every runtime-hook oracle in §4 is unavailable, and drgn cannot attach. Your entire oracle set under LKL is KASAN + kmemleak + whatever you patch in yourself.
4. `NO_HZ_IDLE` + cooperative scheduler → RCU grace periods behave unlike a real kernel.
5. A kernel `BUG()`/panic kills the host process. Fine under libFuzzer, annoying otherwise.

**Verdict:** worth ~1–2 days of prototyping, *conditional on you first writing the debugfs state-dump patch from §4* (without it LKL has no model oracle at all). Treat it as an error-path/logic bug accelerator on an old tree, not the primary rig.

### (c) UML — the actual sweet spot

**Alive and mainline-current.** `MAINTAINERS:28477`: `USER-MODE LINUX (UML)`, `S: Maintained`, Richard Weinberger / Anton Ivanov / Johannes Berg, `F: arch/um/`, `F: arch/x86/um/`. More importantly it is the **default KUnit runner** — `tools/testing/kunit/kunit_kernel.py:145`: `super().__init__(linux_arch='um', ...)` — so it is continuously exercised against every mainline commit.

From `arch/um/Kconfig` (v7.3-rc4), what you get:

| Feature | Status |
|---|---|
| `HAVE_ARCH_KASAN` | ✅ `select HAVE_ARCH_KASAN if X86_64` |
| `HAVE_ARCH_KASAN_VMALLOC` | ✅ |
| `ARCH_HAS_UBSAN` | ✅ |
| `HAVE_DEBUG_KMEMLEAK` | ✅ |
| `ARCH_HAS_KCOV` | ✅ |
| `LOCKDEP_SUPPORT` | ✅ `default y` (`:72`) → PROVE_LOCKING, PROVE_RCU work |
| `STACKTRACE_SUPPORT` | ✅ `default y`, `select STACKTRACE` (`:76`) |
| `FRAME_POINTER` | ✅ `depends on DEBUG_KERNEL && (M68K \|\| UML \|\| SUPERH)`, `default y if (DEBUG_INFO && UML)` → satisfies `FAULT_INJECTION_STACKTRACE_FILTER` |
| `HAVE_SYSCALL_TRACEPOINTS` | ✅ |
| KMSAN | ❌ no `HAVE_ARCH_KMSAN` |
| KCSAN | ❌ no `HAVE_ARCH_KCSAN` |
| kprobes / ftrace / fentry / BPF-attach | ❌ none of `HAVE_KPROBES`, `HAVE_DYNAMIC_FTRACE`, `HAVE_REGS_AND_STACK_ACCESS_API` |
| SMP | ⚠️ `config SMP depends on UML_SUBARCH_SUPPORTS_SMP`; `arch/x86/um/Kconfig` has `select UML_SUBARCH_SUPPORTS_SMP if X86_CX8` — so SMP is *possible* on x86 in 7.3, historically fragile. Test before trusting. |

**KASAN gotcha:** `select ARCH_DISABLE_KASAN_INLINE if STATIC_LINK` and `select ARCH_NEEDS_DEFER_KASAN if STATIC_LINK`. If you set `CONFIG_STATIC_LINK=y` you are forced onto `KASAN_OUTLINE` (~2x slower KASAN). **Don't static-link.** Set `CONFIG_KASAN_SHADOW_OFFSET=0x100000000000` (the `arch/um/Kconfig` default) or `0x7fff8000` on a low-memory box.

**Boot:** UML is a host process `exec()`. Minimal kernel + initramfs boots in roughly 0.2–1 s vs 3–15 s for QEMU. "Reboot every N iterations" becomes affordable, which is a big deal for state hygiene.

**Snapshot:** no native mechanism. UML's threading model (SIGALRM-driven, stub processes per address space) makes naive `fork()` snapshotting unreliable; CRIU is theoretically possible but not a maintained path. Don't plan on it — restarting is cheap enough.

**The killer UML feature: `CONFIG_UML_TIME_TRAVEL_SUPPORT`** (`arch/um/Kconfig:251`, `depends on !RAID6_PQ_BENCHMARK`, `depends on !SMP`). Boot with `time-travel=inf-cpu`: the guest clock advances only when the kernel is idle, so timers and RCU fire at reproducible points in the *instruction* stream rather than wall-clock. Tune `CONFIG_UML_MAX_USERSPACE_ITERATIONS` (default 10000). **Nothing else on this list offers this**, and for a bug class driven by "when did the GC timer fire relative to my commit" it is worth more than raw throughput.

**Verdict: build this lane.** In-tree, current with mainline, fast boot, KASAN+UBSAN+kmemleak+lockdep+KCOV, and time-travel determinism. Its gaps (no kprobes/BPF, no KMSAN/KCSAN, weak SMP) are precisely what the QEMU lane is for.

### (d) Snapshot fuzzing — dead end for this target in 2026

Liveness checked by cloning each repo:

| Project | Last commit | Verdict |
|---|---|---|
| `awslabs/snapchange` | **2023-07-31** ("Default to using Linux kernel v5.19 instead of v5.4") | **Abandoned.** |
| `nyx-fuzz/QEMU-Nyx` | **2024-10-03**, pinned to **QEMU 4.2.0** | Stale; ancient QEMU. |
| `nyx-fuzz/libnyx` | 2025-03-26 | Marginal. |
| `nyx-fuzz/nyx-net` | repo does not resolve | Gone. Also targeted userspace servers, not kernel netlink. |
| `IntelLabs/kAFL` | 2026-01-06 (docs/dependabot only) | Nominally alive. |
| **`IntelLabs/kafl.linux`** | **2026-04-06 "Archiving Notice"** | **ARCHIVED.** |
| `AFLplusplus/LibAFL` | **2026-09-03** | The only actively developed option. |
| `AFLplusplus/AFL-Snapshot-LKM` | 2020-12-23 ("we cannot currently maintain this") | Dead. |

`kafl.linux/README.md` now reads verbatim: *"THIS PROJECT IS ARCHIVED — Intel will not provide or guarantee development of or support for this project... Patches to this project are no longer accepted by Intel."* Guest branches top out at `kafl/fuzz-6.3-*`, `kafl/fuzz-next`, `agent_tutorial_v6.14`.

Blocking requirements even if you ignore staleness:
- **Intel PT mandatory** — Skylake (gen-6) or newer, **Intel only, no AMD**. kAFL's own check: `grep -q intel_pt /proc/cpuinfo`.
- **Patched host kernel + reboot**; Ansible install; **"VM-based setup is unsupported"** (so no nested setup).
- kAFL's harness lives *inside the guest kernel* (`arch/x86/kernel/` agent + hypercalls) — you'd be writing and maintaining a kernel patch against an archived 6.3/6.14 tree.

**The KASAN incompatibility is the real killer.** Snapshot restore cost scales with the dirty-page set; KASAN's shadow (1/8 of memory) plus redzone-inflated allocations balloon it. Snapshot fuzzers are typically run *without* KASAN — which throws away your best crash oracle *and* gains you nothing on the refcount-leak oracle, which was never crash-based to begin with. The advertised 10k+ execs/s is a userspace-target number, not a KASAN-Linux-guest-doing-RCU-commits number.

**Verdict: skip.** If you insist, `libafl_qemu` systemmode is the only maintained substrate, and budget weeks.

### (e) syzkaller as a runner — yes, and it's underrated

`syz-execprog` (`tools/syz-execprog/execprog.go`) takes a file of serialized syz programs and runs them. Relevant flags: `-repeat N` (0 = infinite), `-procs`, `-threaded`, `-cover`, `-sandbox=none|setuid|namespace`, `-executor=./syz-executor`, `-enable`/`-disable` feature lists, `-slowdown`, `-output`, `-debug`, `-gdb`.

You get for free: a debugged VM lifecycle, console parsing, crash detection/dedup, reproducer minimization, KCOV plumbing, **and the fault-injection machinery already wired exactly as you want it**:

- `executor/common_linux.h:5167` `inject_fault(nth)` → `open("/proc/thread-self/fail-nth", O_RDWR)`, write `nth`.
- `executor/common_linux.h:5184` `fault_injected(fd)` → read it back; `0\n` means the fault fired.
- `executor/common_linux.h:5349` `setup_fault()` → writes `/proc/self/make-it-fail`, then `failslab/ignore-gfp-wait=N`, `fail_page_alloc/{ignore-gfp-highmem,ignore-gfp-wait}=N`, `fail_page_alloc/min-order=0`, `fail_futex/ignore-private=N`.
- Program syntax carries per-call properties: `prog/prog.go:74` `FailNth int \`key:"fail_nth"\`` — you write `sendmsg$nl_netfilter(...) (fail_nth: 7)`.

**Use it as the runner; generate the programs yourself.** Its only oracle is "did the kernel complain," so your model check runs alongside, not inside.

---

## 2. Sanitizers and debug configs

All verified against v7.3-rc4 Kconfig.

### KASAN — `lib/Kconfig.kasan`

`CONFIG_KASAN`, `depends on SYSFS && !SLUB_TINY`. Mode is a `choice`:
- `KASAN_GENERIC` (default) — **the only option on x86_64.** ~2–3x slowdown, 1/8 memory for shadow.
- `KASAN_SW_TAGS` — arm64 only. `KASAN_HW_TAGS` — arm64 MTE only. Irrelevant to you.

Instrumentation `choice`: `KASAN_INLINE` (default unless `ARCH_DISABLE_KASAN_INLINE`) vs `KASAN_OUTLINE`. Inline is ~1.5–2x faster, larger image — **use inline**.

Also: `KASAN_STACK` (default y on GCC), **`KASAN_VMALLOC` — turn on** (nf_tables `kvmalloc`s rule blobs and pipapo sets), `KASAN_EXTRA_INFO` (adds CPU + timestamp to alloc/free tracks — nearly free, turn on), `KASAN_KUNIT_TEST`.

### KMSAN — `lib/Kconfig.kmsan`

`depends on HAVE_ARCH_KMSAN && HAVE_KMSAN_COMPILER` (clang), `depends on DEBUG_KERNEL && !KASAN && !KCSAN`, `depends on !PREEMPT_RT`. x86_64/s390 only — **not under UML or LKL**. `KMSAN_CHECK_PARAM_RETVAL` default y.

3–5x slower than KASAN, huge memory. **But it is the only thing that catches uninitialized-memory infoleaks in the nft dump paths** (`nf_tables_fill_*` → netlink attr padding), which is a real historical nf_tables bug class. Worth a separate periodic build.

### KCSAN — `lib/Kconfig.kcsan`

`depends on HAVE_ARCH_KCSAN && HAVE_KCSAN_COMPILER`, `depends on DEBUG_KERNEL && !KASAN`. Knobs: `KCSAN_NUM_WATCHPOINTS=64`, `KCSAN_UDELAY_TASK=80`, `KCSAN_UDELAY_INTERRUPT=20`, `KCSAN_SKIP_WATCH=4000`, `KCSAN_STRICT`, `KCSAN_WEAK_MEMORY`, `KCSAN_INTERRUPT_WATCHER`, `KCSAN_VERBOSE` (`depends on PROVE_LOCKING`).

**Deprioritize** for a single-threaded harness — it will find nothing. **Promote** it the moment you build a concurrent harness (thread A committing while thread B triggers GC / netns exit); that's where the `gc_seq` races live.

### UBSAN — `lib/Kconfig.ubsan` — **turn on, it's cheap**

`UBSAN_BOUNDS` (+`UBSAN_BOUNDS_STRICT`, `UBSAN_ARRAY_BOUNDS` clang, `UBSAN_LOCAL_BOUNDS`), `UBSAN_SHIFT`, `UBSAN_DIV_ZERO`, `UBSAN_BOOL`, `UBSAN_ENUM`, `UBSAN_UNREACHABLE`, `UBSAN_ALIGNMENT`, `UBSAN_INTEGER_WRAP`, **`UBSAN_TRAP`** (abort instead of report — makes detection unambiguous for a fuzzer). Few % cost, fully compatible with KASAN. `UBSAN_BOUNDS` is directly on point for nft register index math (`nft_parse_register_load/store`, `NFT_REG32_00..15`).

### kmemleak — `mm/Kconfig.debug:240`

`CONFIG_DEBUG_KMEMLEAK`, `depends on DEBUG_KERNEL && HAVE_DEBUG_KMEMLEAK`, selects DEBUG_FS/STACKTRACE/KALLSYMS/CRC32/STACKDEPOT.
- `DEBUG_KMEMLEAK_MEM_POOL_SIZE` default **16000** → **raise toward 1000000**; it's the emergency metadata pool and a fuzzer exhausts it.
- **`DEBUG_KMEMLEAK_AUTO_SCAN=n`** — you want to drive scans yourself, and the background kthread otherwise consumes your reports.
- `DEBUG_KMEMLEAK_DEFAULT_OFF` + `kmemleak=on` cmdline if you want it toggleable.

### DEBUG_OBJECTS — `lib/Kconfig.debug:746` — **high value here**

`DEBUG_OBJECTS` + `DEBUG_OBJECTS_FREE` (`:761`), `DEBUG_OBJECTS_TIMERS` (`:770`), **`DEBUG_OBJECTS_WORK`** (`:778`), **`DEBUG_OBJECTS_RCU_HEAD`** (`:786`), `DEBUG_OBJECTS_PERCPU_COUNTER` (`:792`), `DEBUG_OBJECTS_ENABLE_DEFAULT` (`:800`).

`_RCU_HEAD` and `_WORK` are directly on target: nf_tables does `call_rcu(&hook->rcu, __nft_netdev_hook_free_rcu)` (`:372`), `call_rcu(&last->h, __nf_tables_commit_chain_free_rules)` (`:10406`), `call_rcu(&trans->rcu, nft_trans_gc_trans_free)` (`:10555`), and queues `destroy_work` / `trans_gc_work`. `_RCU_HEAD` catches double-`call_rcu` and `call_rcu`-on-freed — a classic abort-path bug shape.

### SLUB — `mm/Kconfig.debug:48`, `mm/Kconfig:234`

- `CONFIG_SLUB_DEBUG` (`default y`, `depends on SYSFS && !SLUB_TINY`) — **keep**. `/proc/slabinfo` itself is inside `#ifdef CONFIG_SLUB_DEBUG` (`mm/slab_common.c:1113-1247`).
- Prefer the **boot param** over `SLUB_DEBUG_ON`: `slub_debug=FZPU,kmalloc-*` (F sanity, Z redzone, P poison, **U user tracking** = alloc/free stacks). U is what unlocks `alloc_traces` in §4; it costs ~2–5x on slab paths, so scope the cache list.
- **`slab_nomerge` is mandatory** (`mm/slab_common.c:77 __setup("slab_nomerge", ...)`). Without it your kmalloc-N counts are polluted by merged caches.
- **New in 2026:** `CONFIG_RANDOM_KMALLOC_CACHES` is now marked `transitional`, superseded by **`CONFIG_KMALLOC_PARTITION_CACHES`** (`mm/Kconfig:247`) — 16 isolated copies per kmalloc cache, modes `KMALLOC_PARTITION_TYPED` (default if `CC_HAS_ALLOC_TOKEN`) / `KMALLOC_PARTITION_RANDOM`. **Turn this OFF** for a leak oracle; it splits every count 16 ways. (Turn it on only when studying exploitability.)
- `CONFIG_SLUB_STATS` (`mm/Kconfig:234`, `depends on SYSFS && !SLUB_TINY`) — per-cache event counters in `/sys/kernel/slab/<c>/`. Few % cost, useful for deltas, useless for absolute leak accounting.

### init_on_alloc / init_on_free / page_poison

`CONFIG_INIT_ON_ALLOC_DEFAULT_ON`, `CONFIG_INIT_ON_FREE_DEFAULT_ON` — `security/Kconfig.hardening:159,172`, both `depends on !KMSAN`. Runtime: `init_on_alloc=1`, `init_on_free=1`.

**Leave both OFF.** They are hardening, not detection: they mask uninitialized-use and turn UAF reads into zeros instead of recognizable poison. Same for `CONFIG_PAGE_POISONING` — redundant under KASAN. Skip.

### DEBUG_LIST — **high value, cheap**

`lib/Kconfig.debug:1766`, `select LIST_HARDENED`. Pair with **`CONFIG_BUG_ON_DATA_CORRUPTION`** (`security/Kconfig.hardening:264`, `select LIST_HARDENED`) so corruption is a `BUG()` your runner detects rather than a `WARN` you miss.

nf_tables is list-saturated: `nftables_pernet{tables, commit_list, destroy_list, commit_set_list, binding_list, module_list, notify_list, set_update_list}` (`nf_tables.h:1942-1957`) plus `nft_table{chains,sets,objects,flowtables}`. A double-`list_add` or `list_del` on a poisoned entry from a botched abort path is caught instantly.

### DEBUG_KOBJECT / DEBUG_KOBJECT_RELEASE

**Skip.** nf_tables has no kobjects; `DEBUG_KOBJECT` is just very verbose logging.

### REFCOUNT_FULL — **gone**

Removed in v5.5. `grep -rn REFCOUNT_FULL` across v7.3-rc4's `lib/Kconfig*` returns nothing; the saturating semantics are now unconditional in `refcount_t`. Don't look for it. And per §0, it wouldn't help you anyway — nft `use` counters aren't `refcount_t`.

### Networking debug — `net/Kconfig.debug` — **all cheap, all on**

- **`CONFIG_DEBUG_NET`** — help text literally: *"This is mostly used by fuzzers, but is safe to select."* Free.
- **`CONFIG_NET_NS_REFCNT_TRACKER`** and **`CONFIG_NET_DEV_REFCNT_TRACKER`** — both `depends on DEBUG_KERNEL && STACKTRACE_SUPPORT && NET`, `select REF_TRACKER`. **These are the closest thing to a built-in refcount-leak oracle.** On netns teardown, `__put_net()` calls `ref_tracker_dir_exit(&net->refcnt_tracker)` (`net_namespace.c:750`), which dumps the acquiring stack of every un-dropped reference. If an nft object leaks a `get_net()`, you get the stack. Cost: one stackdepot entry per get/put.
- `CONFIG_DEBUG_NET_SMALL_RTNL` — adds a per-netns mutex inside RTNL, `select PROVE_LOCKING`. Only relevant if you exercise flowtables/netdev chains (which do take RTNL). Slow; optional.

### Lockdep / RCU

- `CONFIG_PROVE_LOCKING` → `CONFIG_PROVE_RCU` is `def_bool PROVE_LOCKING` (`kernel/rcu/Kconfig.debug:8`), you get it free.
- **`CONFIG_PROVE_RCU_LIST`** (`:11`, `depends on PROVE_RCU && RCU_EXPERT`, default n) — **turn on.** nf_tables walks lists under RCU constantly (`hash_for_each_possible_rcu`, chain/set list walks); this catches walking one without `rcu_read_lock` or the right mutex. Known FPs in other subsystems — scope your triage.
- `CONFIG_DEBUG_ATOMIC_SLEEP`, `CONFIG_DEBUG_LOCK_ALLOC` — on. `CONFIG_LOCK_STAT` — skip (perf tool).
- **Watch for `BUG: MAX_LOCKDEP_KEYS too low!`** — thousands of netns/tables can exhaust the lock-class budget, after which lockdep silently disables itself for the rest of the boot. Grep your console for it.
- `CONFIG_RCU_STRICT_GRACE_PERIOD` (`kernel/rcu/Kconfig.debug:201`) — `depends on DEBUG_KERNEL && RCU_EXPERT && NR_CPUS <= 4 && !TINY_RCU`. The `NR_CPUS<=4` constraint fits your box exactly. Help text: *"in conjunction with tools like KASAN, it can be helpful when looking for certain types of RCU usage bugs."* See §6.

### Mutual exclusions and catastrophic combinations

**Hard exclusions:**
- `KASAN ⊥ KMSAN ⊥ KCSAN` (each pair excludes) → **three separate builds**.
- `KMSAN ⊥ INIT_ON_ALLOC_DEFAULT_ON`, `⊥ INIT_ON_FREE_DEFAULT_ON`, `⊥ PREEMPT_RT`.
- `RCU_STRICT_GRACE_PERIOD` needs `RCU_EXPERT` and `NR_CPUS ≤ 4`.
- `DEBUG_INFO_BTF ⊥ DEBUG_INFO_SPLIT`, `⊥ DEBUG_INFO_REDUCED`; needs `PAHOLE_VERSION ≥ 122` and `BPF_SYSCALL`.
- UML: no KMSAN, no KCSAN, no kprobes → no `FAIL_FUNCTION`.

**Catastrophically slow:** `KASAN_OUTLINE + PROVE_LOCKING + all DEBUG_OBJECTS + kmemleak AUTO_SCAN + slub_debug=full-on-everything + FAULT_INJECTION_STACKTRACE_FILTER` ≈ 20–50x. The worst *pair* is **kmemleak auto-scan + stacktrace filter** (two stack walks per allocation).

**Recommended default rig (~5–8x vs. plain):**
```
KASAN_GENERIC + KASAN_INLINE + KASAN_VMALLOC + KASAN_EXTRA_INFO
UBSAN (+ UBSAN_TRAP) 
DEBUG_LIST + LIST_HARDENED + BUG_ON_DATA_CORRUPTION
DEBUG_OBJECTS{,_FREE,_RCU_HEAD,_WORK}
PROVE_LOCKING + PROVE_RCU_LIST + DEBUG_ATOMIC_SLEEP
DEBUG_NET + NET_NS_REFCNT_TRACKER + NET_DEV_REFCNT_TRACKER
SLUB_DEBUG=y   (boot: slab_nomerge slub_debug=U,kmalloc-32,...,kmalloc-512)
KMALLOC_PARTITION_CACHES=n  SLAB_FREELIST_RANDOM=n
FAULT_INJECTION + FAILSLAB + FAIL_PAGE_ALLOC + FAULT_INJECTION_DEBUG_FS
  + FAULT_INJECTION_USERCOPY + FAULT_INJECTION_STACKTRACE_FILTER + FRAME_POINTER
RCU_EXPERT + RCU_STRICT_GRACE_PERIOD
DEBUG_KMEMLEAK (AUTO_SCAN=n, MEM_POOL_SIZE=1000000)
PROC_KCORE + DEBUG_INFO (DWARF)        # for drgn
NF_TABLES=m                            # see §3 — for /sys/module/nf_tables/sections
```

---

## 3. Fault injection — the priority

### Configs (`lib/Kconfig.debug:2050-2160`)

```
CONFIG_FAULT_INJECTION=y                     # depends on DEBUG_KERNEL
CONFIG_FAILSLAB=y                            # kmalloc / kmem_cache_alloc
CONFIG_FAIL_PAGE_ALLOC=y                     # alloc_pages
CONFIG_FAULT_INJECTION_USERCOPY=y            # copy_from_user / get_user
CONFIG_FAULT_INJECTION_DEBUG_FS=y            # depends on FAULT_INJECTION && SYSFS && DEBUG_FS
CONFIG_FAULT_INJECTION_STACKTRACE_FILTER=y   # depends on (DEBUG_FS||CONFIGFS) && STACKTRACE_SUPPORT
                                             #   && (FRAME_POINTER || MIPS || PPC || S390 || ... || X86)
CONFIG_FUNCTION_ERROR_INJECTION=y            # depends on HAVE_FUNCTION_ERROR_INJECTION && KPROBES
CONFIG_FAIL_FUNCTION=y                       # depends on FAULT_INJECTION_DEBUG_FS && FUNCTION_ERROR_INJECTION
CONFIG_FAIL_SKB_REALLOC=y                    # optional, data-plane only
```

**`CONFIG_FAULT_INJECTION_CONFIGFS` — skip it, it does nothing for you.** It is infrastructure for *drivers* to expose their own `struct fault_attr` as a configfs group; `lib/fault-inject.c` even comments *"These configfs attribute utilities are copied from drivers/block/null_blk/main.c."* There is **no configfs interface to failslab or fail_page_alloc**, and `Documentation/fault-injection/fault-injection.rst` never mentions configfs. The only consumer today is null_blk (`/sys/kernel/config/nullb/<disk>/timeout_inject`).

### debugfs knobs — the exact set

`fault_create_debugfs_attr()` in `lib/fault-inject.c` creates, identically under every `/sys/kernel/debug/fail*/`:
```
probability  interval  times  space  verbose
verbose_ratelimit_interval_ms   verbose_ratelimit_burst
task-filter
stacktrace-depth  require-start  require-end  reject-start  reject-end   # STACKTRACE_FILTER only
```
Plus per-capability extras: `failslab/{ignore-gfp-wait, cache-filter}`; `fail_page_alloc/{ignore-gfp-wait, ignore-gfp-highmem, min-order}`; `fail_function/{inject, injectable, <fn>/retval}`.

`FAULT_ATTR_INITIALIZER` defaults: `interval=1`, `times=1`, `require_end=ULONG_MAX`, `stacktrace_depth=32`, `verbose=2`.

**`failslab/cache-filter`** (`mm/failslab.c:12,34,68`): set `Y`, then `echo 1 > /sys/kernel/slab/<cache>/failslab` to fail only that cache (`mm/slub.c:9406-9419`, sets `SLAB_FAILSLAB`). Since nf_tables has no named caches, this only lets you scope to specific `kmalloc-N` buckets — mildly useful.

### fail-nth — the exact interface, and the subtlety that matters

`task_struct.fail_nth` is **per-thread**. Two procfs entry points, `fs/proc/base.c`:
- `:3359-3360` in `tgid_base_stuff` → `/proc/<pid>/fail-nth`, `/proc/self/fail-nth` — resolves to the **thread-group leader**.
- `:3714-3715` in `tid_base_stuff` → `/proc/<pid>/task/<tid>/fail-nth`, **`/proc/thread-self/fail-nth`** — the **calling thread**. ← **use this one.** (Exactly why syzkaller's `inject_fault()` opens `/proc/thread-self/fail-nth`.)

`should_fail_ex()`, `lib/fault-inject.c:124-145`:
```c
if (in_task()) {
        unsigned int fail_nth = READ_ONCE(current->fail_nth);
        if (fail_nth) {
                if (!fail_stacktrace(attr))      /* <-- stacktrace filter STILL applies */
                        return false;
                stack_checked = true;
                fail_nth--;
                WRITE_ONCE(current->fail_nth, fail_nth);
                if (!fail_nth)
                        goto fail;               /* inject */
                return false;
        }
}
/* probability / task_filter / times / space / interval reached ONLY when fail_nth == 0 */
```

Four design consequences:

1. Write `N` → the **N-th qualifying** call fails; `fail_nth` is then 0. Read it back: `0\n` iff the fault fired, `N-remaining\n` otherwise. That read-back is your "I ran past the end of the allocation sequence" signal.
2. `fail_nth` **overrides** `probability`/`interval`/`times`/`space`/`task-filter` entirely. You do **not** need `make-it-fail` or `task-filter` when using fail-nth.
3. **The stacktrace filter is still honored under fail-nth.** This is the key composition: set `require-start`/`require-end` to net/netfilter's text range and `N` then counts *only allocations whose stack passes through netfilter*. A 300-allocation syscall becomes a 12-step enumeration. This is the single most important thing in this section.
4. **`in_task()` gate**: fail-nth never fires in softirq or workqueue context. Allocations from `nft_trans_gc_work` or `nf_tables_trans_destroy_work` are **unreachable** by fail-nth — fault those with probability mode + stacktrace filter instead.

### The systematic-enumeration recipe

```c
/* one-time setup */
write_file("/sys/kernel/debug/failslab/ignore-gfp-wait",        "N");  /* fault GFP_KERNEL too */
write_file("/sys/kernel/debug/fail_page_alloc/ignore-gfp-wait",  "N");
write_file("/sys/kernel/debug/fail_page_alloc/ignore-gfp-highmem","N");
write_file("/sys/kernel/debug/fail_page_alloc/min-order",         "0");
scope_to_netfilter();                 /* see below */

int fd = open("/proc/thread-self/fail-nth", O_RDWR);
for (int n = 1; n <= LIMIT; n++) {
        char buf[16];
        reset_ruleset();                       /* DELTABLE every table */
        quiesce();                             /* §6 barrier */
        model_reset();

        dprintf(fd, "%d", n);
        int rc = send_nft_batch(sock, prog, proglen);
        int e  = errno;

        lseek(fd, 0, SEEK_SET);
        int r = read(fd, buf, sizeof buf - 1); buf[r > 0 ? r : 0] = 0;
        int fired = (atoi(buf) == 0);
        write(fd, "0", 1);                     /* clear for next round */

        quiesce();
        check_model_vs_kernel(n, rc, e, fired); /* drgn / debugfs dump */
        if (!fired) break;                      /* n exceeded the allocation count */
}
```

The `if (!fired) break` is exactly syzkaller's termination condition (`pkg/fuzzer/job.go:521-527`, breaking when `CallFlagFaultInjected` is clear).

### Scoping failures to net/netfilter

**If `CONFIG_NF_TABLES=m`** — one-liner, straight from the docs:
```sh
cat /sys/module/nf_tables/sections/.text > /sys/kernel/debug/failslab/require-start
cat /sys/module/nf_tables/sections/.data > /sys/kernel/debug/failslab/require-end
echo 16 > /sys/kernel/debug/failslab/stacktrace-depth
echo N  > /sys/kernel/debug/failslab/task-filter
```
(Needs `kptr_restrict=0` or CAP_SYSLOG to read those addresses.)

**If built-in** — no `/sys/module/.../sections`. Derive the range from `/proc/kallsyms` or `System.map`: the linker keeps a translation unit's text contiguous, so `nf_tables_api.o`'s functions form one run — take the lowest and highest symbol. More robustly, add `-ffunction-sections` plus a linker-script section for `net/netfilter` and use its bounds.

**→ Build `nf_tables` as a module in the fuzzing kernel purely to get this for free.** Also set `nokaslr` so the range is stable across boots.

`reject-start`/`reject-end` are the inverse — use them to exclude e.g. rhashtable internals so you fault only direct nft allocations. Note `stacktrace-depth` defaults to 32 and the walk happens on *every* qualifying allocation: this is the most expensive knob in the whole framework.

### What syzkaller does, and does NOT do — verified in source

**Does:** `pkg/fuzzer/job.go:504-528`, `faultInjectionJob.run()`:
```go
for nth := 1; nth <= 100; nth++ {
        newProg.Calls[job.call].Props.FailNth = nth
        ...
        if info.Calls[job.call].Flags&flatrpc.CallFlagFaultInjected == 0 { break }
}
```

**Does NOT — and this is your opening:**
- Started only from `triageJob` (`pkg/fuzzer/job.go:209-210`): `if job.fuzzer.Config.FaultInjection && call >= 0 { startJob(&faultInjectionJob{...}) }`. So it runs **only for a program that just produced new coverage, only for the single call index that produced it, exactly once, ever.**
- It never re-enumerates when that program is later mutated, or when the corpus grows around it.
- Caps at N=100, one call per program.
- `prog/validation.go:82` forbids `Rerun` + `FailNth` together; `prog/minimization.go:259-261` **drops** `FailNth` during minimization.
- **Its only oracle is a crash.** A leaked `chain->use` from an error path produces no crash, so syzbot cannot see it even when it hits the exact failure point.

Systematic N-enumeration over a curated set of nf_tables batch programs, checked against a *state* model, is genuinely not being done upstream.

### Function-level error injection — `ALLOW_ERROR_INJECTION` / `fail_function` / BPF `override_return`

**Does net/netfilter annotate anything? No.** `grep -rn "ALLOW_ERROR_INJECTION" net/netfilter/ include/net/netfilter/` returns **zero hits** in v7.3-rc4.

What *is* annotated and usable today: `ALLOW_ERROR_INJECTION(should_failslab, ERRNO)` (`mm/failslab.c:47`) and `should_fail_alloc_page` (`mm/fail_page_alloc.c`). That's more powerful than it sounds — attach a BPF kprobe with `bpf_override_return()` to `should_failslab` and you decide per-allocation, in BPF, with `bpf_get_stackid()` and `current` in hand, whether to fail it. "Fail the 3rd kmalloc whose caller is `nft_trans_alloc`, but only if my shadow model says the chain use-count is already 2" is expressible. Needs `CONFIG_BPF_KPROBE_OVERRIDE` + `CONFIG_FUNCTION_ERROR_INJECTION`.

`/sys/kernel/debug/fail_function/` usage:
```sh
echo open_ctree             > /sys/kernel/debug/fail_function/inject
printf %#x -12              > /sys/kernel/debug/fail_function/open_ctree/retval
echo 100                    > /sys/kernel/debug/fail_function/probability
echo -1                     > /sys/kernel/debug/fail_function/times
cat /sys/kernel/debug/fail_function/injectable   # lists what's available + NULL/ERRNO/ERR_NULL
echo '!open_ctree'          > /sys/kernel/debug/fail_function/inject   # remove
echo ''                     > /sys/kernel/debug/fail_function/inject   # clear all
```
Note `retval` takes unsigned — use `printf %#x -12`, not `echo -12`.

**Could you add annotations? Yes, and it's the highest-leverage out-of-tree patch you can carry.** Good candidates in `net/netfilter/nf_tables_api.c`, all with clean error paths:

| Function | Line | Type |
|---|---|---|
| `nft_trans_alloc` | `:176` | `NULL` (returns pointer) |
| `nf_tables_commit_chain_prepare` | `:10300` | `ERRNO` |
| `nf_tables_commit_audit_alloc` | `:10787` | `ERRNO` |
| `nft_chain_validate` | exported | `ERRNO` |
| `nft_setelem_validate` | exported | `ERRNO` |
| `nft_parse_register_load` / `_store` | `:11694` / `:11757` | `ERRNO` |
| `nft_data_init` | `:11955` | `ERRNO` |

The documented requirement is that the function must not have mutated global state before the injected return, and every caller must handle the error — which is precisely the property you're testing. Start by annotating functions whose error handling you *believe* is correct, then use the injector to prove otherwise.

**Caveat: `FUNCTION_ERROR_INJECTION depends on KPROBES` → QEMU only. Not UML, not LKL.**

---

## 4. Oracles beyond "it crashed"

### Per-slab-cache object counts

Because nf_tables uses no named caches, `/proc/slabinfo` and `/sys/kernel/slab/*/objects` give you `kmalloc-N` totals polluted by the whole system. To make them usable:

- `slab_nomerge` at boot — **mandatory**, else caches merge and counts are noise.
- `CONFIG_KMALLOC_PARTITION_CACHES=n` (and `RANDOM_KMALLOC_CACHES=n`) — else each bucket splits 16 ways.
- `/proc/slabinfo` — `<active_objs> <num_objs> <objsize> ...`. Cheapest read; noisy. Requires `CONFIG_SLUB_DEBUG`.
- `/sys/kernel/slab/<c>/{objects,total_objects,objects_partial,slabs,partial}` (`mm/slub.c:9281-9338`). Note `total_objects` is allocated slab *capacity*, not live objects.
- `CONFIG_SLUB_STATS` → `/sys/kernel/slab/<c>/{alloc_fastpath,free_slowpath,...}`. Good for deltas, useless for absolute accounting.

**The one that actually works:** with `CONFIG_SLUB_DEBUG` + `CONFIG_DEBUG_FS` + boot `slub_debug=U`, you get **`/sys/kernel/debug/slab/<cache>/alloc_traces`** and **`/free_traces`** (`mm/slub.c:10086-10095`, `debugfs_create_file_aux_num(..., TRACK_ALLOC, ...)`). Each line is `<count> <symbol+offset> ...` — **per-callsite live-object counts.** Diff `alloc_traces` for `kmalloc-*` across an iteration and grep for `nft_`/`nf_tables_` symbols: a genuine per-callsite leak oracle, no kernel patch required.

Cost: `slub_debug=U` captures a stack per alloc/free on those caches and disables the fastpath (~2–5x on slab paths). Scope it:
```
slub_debug=U,kmalloc-32,kmalloc-64,kmalloc-96,kmalloc-128,kmalloc-192,kmalloc-256,kmalloc-512
```

### kmemleak as a per-test oracle

Commands accepted by `/sys/kernel/debug/kmemleak` (`mm/kmemleak.c:2384-2426`): `clear`, `off`, `stack=on`, `stack=off`, `scan=on`, `scan=off`, `scan=<secs>`, `scan`, `dump=<addr>`. Read = the current unreferenced-object report.

```sh
echo clear > /sys/kernel/debug/kmemleak   # discard current report
#   ... run test batch, then quiesce ...
echo scan  > /sys/kernel/debug/kmemleak   # synchronous, blocks
echo scan  > /sys/kernel/debug/kmemleak   # SECOND scan is required: kmemleak only reports an
                                          # object after it survives two consecutive scans
cat /sys/kernel/debug/kmemleak
```

**Latency: ~1–10 s per scan** on a small VM, growing with tracked-object count — it walks every tracked object plus kernel data/bss/stacks. **Not viable per-iteration.** Use it as a second-stage oracle: run 10k iterations with cheap oracles, then scan; or scan only on iterations the cheap oracle already flagged; or run a separate low-rate kmemleak lane.

Set `CONFIG_DEBUG_KMEMLEAK_AUTO_SCAN=n` (so the kthread doesn't consume your reports) and `MEM_POOL_SIZE` → ~1000000.

False positives: manageable here. nf_tables stores objects in rhashtables and lists, both of which kmemleak scans, so FP rate should be low. Budget a small suppression list keyed on alloc stack.

**Blind spot, restated:** kmemleak finds *unreachable* allocations. A leaked `chain->use` keeps the chain fully reachable. kmemleak will never see your primary bug class.

### drgn — yes, this is the killer oracle, and it works

**Requirements** (`drgn/docs/support_matrix.rst`, `docs/getting_debugging_symbols.rst`):
- `CONFIG_PROC_KCORE=y` — drgn's documented requirement for live-kernel debugging.
- `CONFIG_DEBUG_INFO=y` with **DWARF**. BTF is *not* sufficient — drgn needs full DWARF for variable locations and complete struct layouts. Consider `CONFIG_DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT=y`.
- Root.
- Officially supports **mainline 6.0–7.2 plus current mainline**. Repo is very active (HEAD 2026-09-09).

**Invocation:** bare `drgn` (or `drgn -k`) attaches to the live kernel via `/proc/kcore`.

**The walk.** `nftables_pernet` is netns-generic data. `include/net/netns/generic.h` in v7.3:
```c
static inline void *net_generic(const struct net *net, unsigned int id)
{ ... ng = rcu_dereference(net->gen); ptr = ng->ptr[id]; ... }   /* ptr[id], NOT ptr[id-1] */
```
and `unsigned int nf_tables_net_id __read_mostly;` is a global (`nf_tables_api.c:33`). So:

```python
from drgn import cast
from drgn.helpers.linux.net  import for_each_net
from drgn.helpers.linux.list import list_for_each_entry

nft_id = prog["nf_tables_net_id"].value_()
for net in for_each_net(prog):
    nft = cast("struct nftables_pernet *", net.gen.ptr[nft_id])
    for t in list_for_each_entry("struct nft_table", nft.tables.address_of_(), "list"):
        print("table", t.name.string_().decode(), "use", t.use.value_(), "h", t.handle.value_())
        for c in list_for_each_entry("struct nft_chain", t.chains.address_of_(), "list"):
            print("  chain", c.name.string_().decode(), "use", c.use.value_(),
                  "bound", int(c.bound), "h", c.handle.value_())
        for s in list_for_each_entry("struct nft_set", t.sets.address_of_(), "list"):
            print("  set", s.name.string_().decode(), "use", s.use.value_(),
                  "refs", s.refs.refs.counter.value_(), "nelems", s.nelems.counter.value_())
        for o in list_for_each_entry("struct nft_object", t.objects.address_of_(), "list"):
            print("  obj use", o.use.value_())
        for f in list_for_each_entry("struct nft_flowtable", t.flowtables.address_of_(), "list"):
            print("  ft  use", f.use.value_())
    # ALSO dump these — a non-empty commit_list/destroy_list at quiescence is itself a bug:
    # nft.commit_list, nft.destroy_list, nft.binding_list, nft.set_update_list,
    # nft.gc_seq, nft.validate_state
```

Field names verified against `include/net/netfilter/nf_tables.h` @ v7.3-rc4: `nft_table{list,chains,sets,objects,flowtables,objname_ht,handle,use,flags,name}` (`:1309-1323`); `nft_chain{blob_gen_0,blob_gen_1,rules,list,rhlhead,table,handle,use,flags,bound,genmask,name,udlen,udata,blob_next,vstate}` (`:1135-1154`); `nftables_pernet{...}` (`:1942-1957`).

**Performance — the part people get wrong.** A fresh `drgn` process pays a multi-second DWARF load. **Do not spawn drgn per iteration.** Run **one long-lived drgn process**, keep `prog` resident, and drive it from your harness over a pipe/socket. Each snapshot is then a few hundred `/proc/kcore` `pread()`s — **single-digit milliseconds** for a small ruleset. That's a real per-iteration model check at ~100–1000 Hz.

**Consistency caveat:** `/proc/kcore` reads are not atomic w.r.t. the running kernel. Snapshot only at a quiescent point (§6), or you'll chase phantom mismatches.

**Bonus:** `drgn.helpers.linux.slab` gives `find_slab_cache`, `slab_cache_for_each_allocated_object`, `slab_cache_usage`, `slab_total_usage`, `slab_object_info`, `find_containing_slab_cache`. Walking `kmalloc-*` and reinterpreting objects as `struct nft_chain` finds orphans no longer on any list — a leak class kmemleak can't see. Slow (walks every slab page); use as a confirmer.

**Alternatives assessed:**
- `crash` on `/proc/kcore` — works, but it's a worse drgn for scripting. No.
- **eBPF for structure walking** — painful and fragile (bounded loops, `bpf_probe_read_kernel` chains). Use BPF for *events*, not traversal.
- **A debugfs patch — strongly recommended.** ~150 lines exposing `/sys/kernel/debug/nf_tables/<netns>/dump` as a seq_file over the same lists, printing handle + use for every object. It is the fastest possible oracle (one read, microseconds), removes the DWARF/kcore dependency, and is **the only in-kernel-state oracle that also works under UML and LKL**. This one patch is what makes the alternative substrates viable at all. A day of work.
- **KUnit** — there are no nf_tables KUnit tests in-tree (only `tools/testing/selftests/net/netfilter/*.sh`). KUnit could exercise `nft_use_inc/dec` directly but not the netlink transaction machinery, which is where the bugs are. Low value.

### BTF + eBPF shadow model — assess honestly: mostly won't work

`CONFIG_DEBUG_INFO_BTF` (`lib/Kconfig.debug:398`): `depends on !DEBUG_INFO_SPLIT && !DEBUG_INFO_REDUCED`, `depends on BPF_SYSCALL`, `depends on PAHOLE_VERSION >= 122`.

**What is hookable, precisely:**

- **`nft_use_inc` / `nft_use_dec` / `nft_use_inc_restore` are `static inline` in a header.** They inline into ~55 call sites (46 in `nf_tables_api.c`, 4 in `nft_immediate.c`, 3 in `nft_objref.c`, 2 in `nft_flow_offload.c`). **No symbol, no kallsyms entry, no BTF FUNC record.** You can hook them with **neither fentry nor kprobes.** This kills the "just trace the refcount ops in BPF" plan outright.
- **fentry/fexit** need a BTF `FUNC` record. In practice this is reliable only for **global (non-static) functions**; statics are frequently inlined away or renamed `.constprop`/`.isra`, and BTF concreteness for statics was still an active pahole work item through 2026. **Treat fentry-on-static as unsupported.**
- **kprobes DO work on non-inlined statics** via their kallsyms name — *if* the compiler emitted an out-of-line copy. Verify per symbol: `grep ' t nft_\| t nf_tables_' /proc/kallsyms`, and use the exact string including any `.isra`/`.constprop`/`.cold` suffix.

**Realistically hookable in nf_tables:**

| Kind | Symbols |
|---|---|
| **Exported/global** (fentry + kprobe) | The 20 `EXPORT_SYMBOL_GPL(nft_*)` in `nf_tables_api.c`: `nft_request_module` `:1110`, `nft_register_chain_type` `:1847`, `nft_register_expr` `:3404`, `nft_register_obj` `:8079`, `nft_obj_notify` `:8775`, `nft_flowtable_lookup` `:8833`, `nft_hook_find_ops` `:9762`, `nft_chain_validate_dependency` `:11564`, `nft_chain_validate_hooks` `:11582`, `nft_parse_register_load` `:11694`, `nft_parse_register_store` `:11757`, `nft_data_init` `:11955`, … plus `nft_trans_gc_alloc` `:10559` |
| **Static, usually out-of-line** (kprobe only — verify each) | `nf_tables_commit` `:10917`, `nf_tables_abort` `:11492`, `nf_tables_valid_genid` `:11525`, `nft_trans_alloc` `:176`, `nf_tables_commit_chain_prepare` `:10300`, `nf_tables_trans_destroy_work` `:10271`, `nft_trans_gc_work` `:10540` |
| **Tracepoints** | **None** in the control plane. `net/netfilter/nf_tables_trace.c` is the *packet* trace (NFT_MSG_TRACE netlink events), not a kernel tracepoint. |

**Practical conclusion:** an eBPF shadow model of `use` counts **cannot be built from the inc/dec sites.** What *is* buildable: kprobe/kretprobe pairs on `nf_tables_commit`, `nf_tables_abort`, `nft_trans_alloc`, and `should_failslab` — i.e. an **event log of the transaction** — fed to a userspace model whose predicted `use` values you then verify against drgn or your debugfs dump. That's the realistic architecture.

And none of it works under UML or LKL. **QEMU only.**

---

## 5. Runtime verification (RV) subsystem

State in v7.3-rc4. This subsystem has grown substantially and is actively maintained (`MAINTAINERS:23926`: Steven Rostedt + Gabriele Monaco, linux-trace-kernel).

### Three monitor classes now

- **DA** (deterministic automata) — `include/rv/da_monitor.h` (934 lines), from `.dot`.
- **LTL** (linear temporal logic) — `include/rv/ltl_monitor.h`, from `.ltl`. Landed 2025 via the "RV: Linear temporal logic monitors for RT application" series (v1→v10). `include/linux/rv.h`: `struct ltl_monitor` with `RV_MAX_LTL_ATOM 32`, `RV_MAX_BA_STATES 32`; a Büchi automaton with a bitmask of simultaneously-possible states — **empty state set == violation**.
- **HA** (hybrid automata: DA + real-time clocks and invariants) — `include/rv/ha_monitor.h` (550 lines), `struct ha_monitor { struct da_monitor da_mon; u64 env_store[1]; union { struct hrtimer; struct timer_list; }; }`, `HA_TIMER_{NONE,WHEEL,HRTIMER}`. Newest addition.

### Per-object monitors exist now — this is the answer to your question

`include/linux/rv.h`:
```c
#define RV_MON_GLOBAL   0
#define RV_MON_PER_CPU  1
#define RV_MON_PER_TASK 2
#define RV_MON_PER_OBJ  3
```

Implemented in `include/rv/da_monitor.h:402-620`:
```c
struct da_monitor_storage {
        da_id_type id;  monitor_target target;
        union rv_task_monitor rv;  struct hlist_node node;  struct rcu_head rcu;
};
#ifndef DA_MONITOR_HT_BITS
#define DA_MONITOR_HT_BITS 10
#endif
static DEFINE_HASHTABLE(da_monitor_ht, DA_MONITOR_HT_BITS);
```
with `da_create_storage()` (uses `kmalloc_nolock()`), `da_create_or_get()`, `__da_get_mon_storage()` (RCU hashtable lookup by id), `da_get_monitor(id, target)`, `da_get_target()`, `da_get_id()`, `da_destroy_storage(id)` (`hash_del_rcu` + `kfree_rcu`), `da_monitor_reset_all()`, `da_monitor_destroy()`, and a `DA_SKIP_AUTO_ALLOC` mode (`da_fill_empty_storage`) for start events in allocation-unsafe contexts.

The in-tree per-object example, `kernel/trace/rv/monitors/nomiss/nomiss.c:18-23`:
```c
#define RV_MON_TYPE RV_MON_PER_OBJ
#define HA_TIMER_TYPE HA_TIMER_WHEEL
#define DA_SKIP_AUTO_ALLOC
typedef struct sched_dl_entity *monitor_target;
```

**So `typedef struct nft_chain *monitor_target;` keyed by chain handle or pointer is a directly supported shape in 7.3.** Historically RV was per-task/global only; that limitation is gone. This is the most encouraging finding in this section.

### Existing monitors

`kernel/trace/rv/monitors/`: `wip`, `wwnr` (samples); container **`sched`** → `sco`, `scpd`, `snep`, `snroc`, `sts`, `nrp`, `sssw`, `opid`; container **`rtapp`** → `sleep`, `pagefault`, `wakeup` (LTL); `stall`; container **`deadline`** → `nomiss` (HA, per-object). Nested/container monitors are supported (`rv_register_monitor(mon, parent)`).

### Writing a new monitor

The tool is now **`rvgen`** (`tools/verification/rvgen`), not `dot2k` — `dot2k`/`dot2c` survive as modules inside it (`rvgen/dot2k.py`, `rvgen/dot2c.py`). From `Documentation/trace/rv/monitor_synthesis.rst`:
```sh
$ rvgen monitor -c da  -s wip.dot       -t per_cpu
$ rvgen monitor -c ltl -s pagefault.ltl -t per_task
$ rvgen monitor -c da  -s nftuse.dot    -t per_obj -n nft_chain_use [-p parent_mon]
```
`-t` accepts `global | per_cpu | per_task | per_obj` (`tools/verification/rvgen/rvgen/generator.py:224`). Output: `<name>/<name>.h` (model as C tables), `<name>/<name>.c` (monitor skeleton + instrumentation hooks), `Kconfig`. You then fill in the tracepoint→event glue (`Documentation/trace/rv/da_monitor_instrumentation.rst`), add a `source` line to `kernel/trace/rv/Kconfig` and an `obj-$(CONFIG_RV_MON_X)` line to `kernel/trace/rv/Makefile`.

Userspace interface `/sys/kernel/tracing/rv/`: `available_monitors`, `available_reactors`, `enabled_monitors` (`echo mymon > enabled_monitors`, `echo '!mymon' >> enabled_monitors`, `echo > enabled_monitors` to clear), `monitoring_on`, `reacting_on`, plus per-monitor `enable`/`desc`/`reactors`. Reactors: `CONFIG_RV_REACT_PRINTK`, **`CONFIG_RV_REACT_PANIC`** — panic-on-violation is exactly what a fuzzer wants; it converts a model violation into a crash your runner already detects.

### Can monitors be modules? No — and this is the real limit

Every monitor Kconfig is `bool` (e.g. `monitors/wip/Kconfig`: `bool "wip monitor"`); the Makefile uses `obj-$(CONFIG_RV_MON_X) += monitors/x/x.o`; and critically **`rv_register_monitor()` is NOT exported.** `kernel/trace/rv/rv.c` exports only `rv_get_task_monitor_slot`, `rv_put_task_monitor_slot`, `rv_get_mock_current` (plus `EXPORT_SYMBOL_IF_KUNIT` test hooks); `rv_reactors.c` exports only `rv_react`.

**→ An out-of-tree monitor module cannot register itself. Every monitor iteration costs a kernel rebuild + reboot.** ~2–5 min under UML, similar under QEMU. Tolerable, but it means RV is not a rapid-iteration oracle.

### Other practical limits

- `CONFIG_RV_PER_TASK_MONITORS` is `range 1 8, default 2` — irrelevant for per-obj.
- `DA_MONITOR_HT_BITS` = 10 (1024 buckets). Fine for thousands of nft objects, but the hashtable is **global, not per-netns** — key on `(net, handle)` if you fuzz multiple netns.
- Per-obj storage is `kmalloc_nolock()`'d and `kfree_rcu`'d; a missed destroy event leaks a storage entry until `da_monitor_destroy()`. Your model must hook the free path reliably.
- **Instrumentation is tracepoint-based, and nf_tables has no control-plane tracepoints.** To express nft typestates you must *add* tracepoints — which means patching the `static inline` helpers in `include/net/netfilter/nf_tables.h`. Small patch, but note the tension: once you've patched those helpers, you could just assert there and skip RV.

**What RV buys you anyway:** a formal `.dot`/`.ltl` spec as the source of truth; generated (not hand-written) state machine code; per-object state management with RCU-safe lookup and teardown already solved; the panic reactor; and tracefs enable/disable plumbing.

**Verdict:** RV is now a genuinely well-suited mechanism for this problem (per-obj + panic reactor is a good fit), but the instrumentation gap plus no-modules puts the up-front cost at ~1–2 weeks. **Do the drgn/debugfs snapshot oracle first.** Reach for RV when you want a *continuously-checked* invariant rather than a per-iteration diff — e.g. "a chain's `use` never goes 0→nonzero without a corresponding binding event."

---

## 6. Determinism

### What actually makes nf_tables repro non-deterministic

1. **RCU grace periods.** `nf_tables_trans_destroy_work()` (`nf_tables_api.c:10271`) does `synchronize_rcu()` (`:10284`) before releasing transaction objects; `nft_trans_gc_trans_free` is a `call_rcu()` callback (`:10555`); `__nft_netdev_hook_free_rcu` is `call_rcu` (`:372`); bare `synchronize_rcu()` at `:2885` and `:9321`. When the free actually happens relative to your next batch is a coin flip.
2. **Two workqueues.** Per-netns `nft_net->destroy_work` (`nf_tables_trans_destroy_work`, drained by `flush_work(&nft_net->destroy_work)` at `:10296`) and the **global** `DECLARE_WORK(trans_gc_work, nft_trans_gc_work)` (`:151`) feeding off `nf_tables_gc_list` (`:38`) under `nf_tables_gc_list_lock` (`:40`). Plus the single-threaded `netns_wq`.
3. **Timer-driven set GC.** `set->gc_int` (NFTA_SET_GC_INTERVAL) drives async element GC; `nft_net->gc_seq` is the interlock — `nft_trans_gc_work_done()` (`:10512`) bails if `READ_ONCE(nft_net->gc_seq) != trans->seq || trans->set->dead`. A well-known nf_tables bug family, inherently timing-dependent.
4. **nfnetlink batch replay** (`nfnetlink.c:384-386, 568-572`) — same input, one or two executions, depending on module state. See §1(a).
5. SLUB freelist randomization / per-CPU caches changing which object gets reused.

### Knobs, by value

**Single CPU first.** `nr_cpus=1` (or `-smp 1`). Removes all cross-CPU interleaving, makes grace periods short and predictable, and satisfies `RCU_STRICT_GRACE_PERIOD`'s `NR_CPUS<=4`. Run a *separate* SMP lane to find the races; **for reproduction, always UP first.**

**`CONFIG_RCU_STRICT_GRACE_PERIOD=y`** (needs `RCU_EXPERT`, `NR_CPUS<=4`, `!TINY_RCU`, `DEBUG_KERNEL`). Help text: *"in conjunction with tools like KASAN, it can be helpful when looking for certain types of RCU usage bugs."* Biggest single win — collapses the `call_rcu()`→callback window.

**`rcupdate.rcu_expedited=1`** (boot, or `echo 1 > /sys/kernel/rcu_expedited`). Makes every `synchronize_rcu()` take the expedited path. Complementary to, not a substitute for, `RCU_STRICT_GRACE_PERIOD`. Also `rcupdate.rcu_normal_after_boot=0`.

**`rcutree.*`:** `rcutree.jiffies_till_first_fqs=0`, `rcutree.jiffies_till_next_fqs=0` (immediate force-quiescent-state scans), `rcutree.blimit=<large>` (drain more callbacks per softirq), `rcutree.rcu_kick_kthreads=1`, `rcutree.use_softirq=1` (default; keeps callbacks local rather than on rcuc kthreads).

**Tick:** `nohz=off`, no `nohz_full=`, `CONFIG_NO_HZ_FULL=n`, `CONFIG_HZ_PERIODIC=y`, `CONFIG_HZ=1000`. A periodic tick makes timer-driven GC fire on a predictable schedule rather than "whenever something wakes the CPU."

**Preemption:** `CONFIG_PREEMPT_NONE=y` for the deterministic lane; `CONFIG_PREEMPT=y` in a separate lane to *find* races. **`CONFIG_PREEMPT_RT` is the wrong tool here** — it converts spinlocks to sleeping locks and changes softirq handling, altering nf_tables' locking behaviour rather than making it deterministic, and it's `!KMSAN`. Use it only to test RT semantics specifically.

**Heap layout:** `CONFIG_SLAB_FREELIST_RANDOM=n`, `CONFIG_SLAB_FREELIST_HARDENED=n`, `CONFIG_SHUFFLE_PAGE_ALLOCATOR=n`, `CONFIG_KMALLOC_PARTITION_CACHES=n`, boot `slab_nomerge`. Deterministic layout → deterministic UAF outcomes.

**Addresses:** `nokaslr` (`CONFIG_RANDOMIZE_BASE=n`, `CONFIG_RANDOMIZE_MEMORY=n`) so report addresses are comparable across runs **and** so your `require-start`/`require-end` stacktrace-filter bounds stay stable across boots.

### "Make the async GC and destroy workqueues run at a chosen point" — the recipe

**There is no sysfs knob for this.** Workqueue sysfs is `subsys_virtual_register(&wq_subsys, ...)` with `.name = "workqueue"` (`kernel/workqueue.c:7579-7581`) → `/sys/devices/virtual/workqueue/<wq>/` exposing `max_active`, `per_cpu`, `nice`, `cpumask`, `affinity_scope`, `affinity_strict`, plus `/sys/bus/workqueue/`. Those are *scheduling attributes*. **No "flush now" attribute exists.**

**No-patch approach (gets ~95% there):**
1. Never set `NFTA_SET_GC_INTERVAL` in your programs and avoid timeout'd set elements — unless GC is what you're testing. This eliminates timer-driven GC entirely.
2. `echo 1 > /sys/kernel/rcu_expedited` (or `rcupdate.rcu_expedited=1` at boot).
3. As a **coarse barrier**, create and immediately destroy a throwaway netns from a side thread (`unshare(CLONE_NEWNET)` in a child that exits). `cleanup_net()` performs `synchronize_rcu[_expedited]()` **and** `rcu_barrier()` **and** runs every pernet `->exit`; because `netns_wq` is single-threaded, once your throwaway netns is gone every earlier netns work item has completed. Cost ~50–200 ms — a barrier, not a per-iteration primitive.

**Small-patch approach — what I'd actually do, ~20 lines:**

Add `/sys/kernel/debug/nf_tables/quiesce`, write handler:
```c
flush_work(&nft_pernet(net)->destroy_work);
flush_work(&trans_gc_work);
rcu_barrier();
synchronize_rcu_expedited();
flush_work(&nft_pernet(net)->destroy_work);   /* again: the first flush can queue more */
```
Sub-millisecond when nothing is pending. **This is the single change that makes a model-diff oracle trustworthy.** Pair it with the `/sys/kernel/debug/nf_tables/<netns>/dump` seq_file from §4 and you have a complete, fast, deterministic oracle that *also works under UML and LKL* (where drgn cannot reach).

Going further: add a `gc_manual` mode so `nft_trans_gc_work` runs only when poked. Then you can schedule GC *between* two specific batches and hunt the `gc_seq` races deliberately instead of hoping.

**UML bonus:** `CONFIG_UML_TIME_TRAVEL_SUPPORT=y` + `time-travel=inf-cpu`. Guest clock advances only when the kernel is idle → timers fire at reproducible points in the instruction stream rather than wall-clock. Closest thing to determinism short of a snapshot fuzzer. `depends on !SMP`; tune `CONFIG_UML_MAX_USERSPACE_ITERATIONS` (default 10000).

---

## Recommended plan

**Week 1 — QEMU/KVM reference lane.** Config block from §2, `nr_cpus=1`, boot `nokaslr nohz=off slab_nomerge slub_debug=U,kmalloc-* rcupdate.rcu_expedited=1`, `CONFIG_NF_TABLES=m` (for `/sys/module/nf_tables/sections`), `PROC_KCORE` + DWARF for drgn. One long-lived netns, reset by `NFT_MSG_DELTABLE`; **one long-lived drgn process** driven over a pipe. Preload every `nft_*` module to kill the batch-replay nondeterminism.

**Week 1–2 — the two small patches.** `/sys/kernel/debug/nf_tables/dump` (seq_file over tables/chains/sets/objects/flowtables + the pernet lists, printing handle + use) and `/sys/kernel/debug/nf_tables/quiesce`. Everything downstream depends on these, and they are what make the UML and LKL lanes possible.

**Week 2 — the fail-nth enumeration harness** (§3 recipe) with the netfilter stacktrace filter, checked against the model. **This is where the bugs are, and it is demonstrably not what syzbot does.**

**Week 3 (optional) — UML lane** for throughput and time-travel determinism: same configs minus everything kprobes-dependent, plus `CONFIG_UML_TIME_TRAVEL_SUPPORT` + `time-travel=inf-cpu`.

**Explicit don'ts:** skip snapshot fuzzing (Nyx/kAFL/snapchange all stale or archived, Intel PT required, KASAN-hostile); skip `CONFIG_FAULT_INJECTION_CONFIGFS` (no consumer for failslab); don't try to trace `nft_use_inc` with BPF (it's `static inline`, no symbol exists); don't enable `init_on_alloc`/`init_on_free` (they mask the bugs); don't create a netns per iteration.

A useful sanity check that this direction is live: **CVE-2026-23111** is a recent nf_tables UAF in `nft_map_catchall_activate()`, and there's a 2025 upstream fix for a memory leak in `nf_tables_newrule()` — both exactly the error-path/typestate class this rig targets.

Sources:
- [lkl/linux (Linux Kernel Library)](https://github.com/lkl/linux)
- [Linux Kernel Library — LWN](https://lwn.net/Articles/662953/)
- [Linear temporal logic — kernel docs](https://docs.kernel.org/trace/rv/linear_temporal_logic.html)
- [RV: LTL monitors patch series v10](https://www.mail-archive.com/linux-trace-kernel@vger.kernel.org/msg08719.html)
- [rv: LTL per-cpu monitor type](https://ratatoskr.run/lkml/2025/08/3163985/t)
- [Fault injection capabilities infrastructure — kernel docs](https://docs.kernel.org/fault-injection/fault-injection.html)
- [fault-inject: support systematic fault injection (syzkaller list)](https://groups.google.com/g/syzkaller/c/DbB4rjYd82s)
- [IntelLabs/kAFL installation requirements](https://intellabs.github.io/kAFL/tutorials/installation.html)
- [kAFL Linux Kernel target tutorial](https://intellabs.github.io/kAFL/tutorials/linux/fuzzing_linux_kernel.html)
- [IntelLabs/kafl.linux (ARCHIVED)](https://github.com/IntelLabs/kafl.linux)
- [State of Linux Snapshot Fuzzing — FuzzingLabs](https://fuzzinglabs.com/state-of-linux-snapshot-fuzzing/)
- [Nyx: Greybox Hypervisor Fuzzing using Fast Snapshots (USENIX Sec '21)](https://www.usenix.org/system/files/sec21-schumilo.pdf)
- [Nyx-Net: Network Fuzzing with Incremental Snapshots](https://arxiv.org/pdf/2111.03013)
- [AFLplusplus/LibAFL](https://github.com/AFLplusplus/LibAFL)
- [syzkaller/tools/syz-execprog](https://github.com/google/syzkaller/tree/master/tools/syz-execprog)
- [Executing syzkaller programs](https://android.googlesource.com/platform/external/syzkaller/+/HEAD/docs/executing_syzkaller_programs.md)
- [A kernel debugger in Python: drgn — LWN](https://lwn.net/Articles/789641/)
- [We Debug Live Kernels Using drgn — Oracle](https://blogs.oracle.com/linux/drgn-live-kernel-debug)
- [osandov/drgn](https://github.com/osandov/drgn)
- [Faster drgn via /proc/kcore optimizations — Phoronix](https://www.phoronix.com/news/Linux-Faster-Dragn-proc-kcore)
- [nftables internals — nftables wiki](https://wiki.nftables.org/wiki-nftables/index.php/Portal:DeveloperDocs/nftables_internals)
- [Why a kprobe on an inlined function never fires](https://eunomia.dev/ebpf-qa/2026-09-13-kprobe-inlined-function-never-fires/)
- [BTF, pahole and static functions (LKML)](https://lkml.rescloud.iu.edu/2301.2/07982.html)
- [CVE-2026-23111: nf_tables UAF in nft_map_catchall_activate()](https://www.mallory.ai/vulnerabilities/CVE-2026-23111)
- [netfilter: nf_tables: Fix memory leak in nf_tables_newrule()](https://lkml.iu.edu/2512.3/00413.html)
- [Settlers of Netlink: exploiting a limited UAF in nf_tables — NCC Group](https://www.nccgroup.com/research/settlers-of-netlink-exploiting-a-limited-uaf-in-nf-tables-cve-2022-32250/)
- [KUnit run_wrapper — kernel docs](https://www.kernel.org/doc/html/v5.9/virt/uml/user_mode_linux.html)agentId: a2020c4ff4ab73c7d (use SendMessage with to: 'a2020c4ff4ab73c7d', summary: '<5-10 word recap>' to continue this agent)
<usage>subagent_tokens: 250285
tool_uses: 105
duration_ms: 1394129</usage>