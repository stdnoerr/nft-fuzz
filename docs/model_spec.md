# nf_tables lifetime / typestate model specification

**Baseline analysed.** `torvalds/linux` commit **`704340f1cd0dcef829eb62f5b48ae95a2ce17bdf`**
(committer date 2026-09-13 17:50:28 -0700, merge of `x86_urgent_for_7.3-rc4`).
`Makefile` reads `VERSION=7 PATCHLEVEL=3 SUBLEVEL=0 EXTRAVERSION=-rc3`, i.e. the tree
sits in the **v7.3-rc3 → v7.3-rc4** window. Checkout: `/home/claude/linux`
(symlinked as `/home/claude/linux-src`), sparse cone
`net/netfilter include/net/netfilter include/uapi/linux/netfilter net/ipv4/netfilter
net/ipv6/netfilter net/bridge/netfilter`.
`net/netfilter/nf_tables_api.c` = 12305 lines, `include/net/netfilter/nf_tables.h` = 1971 lines.

All `file:line` references below are against that exact tree.

> **Three deltas versus older mainline that a model author must not miss** (all verified by
> grep on this tree, see §10):
> 1. `nft_expr_ops.reduce` / `nft_reg_track` / `NFT_REDUCE_READONLY` **no longer exist**.
> 2. `nft_commit_wait()` **no longer exists**; the commit path performs **no inline
>    `synchronize_rcu()`** at all — reclaim is entirely on the `destroy_work` workqueue.
> 3. `nft_set_rbtree` has been rewritten around a **binary-search interval array** with
>    `->commit`/`->abort` callbacks and a synchronous GC driven from `->commit`.
>    `nft_set_ops` gained `commit`, `abort`, `abort_skip_removal`, `ksize`, `usize`,
>    `adjust_maxsize`; `nft_set` gained `pending_update`, `in_update_walk`.

---

## 1. Object inventory

Ownership rule of thumb: the **table** owns chains, sets, objects and flowtables
(each holds `table->use`); a **chain** owns its rules (`chain->use`); a **set** owns its
elements. Every `use` counter is a **plain `u32`**, not `refcount_t`
(`include/net/netfilter/nf_tables.h:1263-1284`), so overcounting is silent and
undercounting only trips a `WARN_ON_ONCE`. The single exception is `nft_set.refs`
(`refcount_t`, `nf_tables.h:584`) and `nft_set.nelems` (`atomic_t`, `:597`).

### 1.1 `struct nft_table` — `include/net/netfilter/nf_tables.h:1308-1327`

| field | role |
|---|---|
| `struct list_head list` | node in `nftables_pernet.tables`; removed with `list_del_rcu` on commit of DEL/DESTROYTABLE (`nf_tables_api.c:11052`) |
| `struct rhltable chains_ht` | chain-by-name lookup |
| `struct list_head chains, sets, objects, flowtables` | owned children |
| `struct rhltable objname_ht` | object-by-name lookup |
| `u64 hgenerator` | per-table handle allocator (`nf_tables_alloc_handle`, `:1034`) |
| `u32 use` | **number of chains+sets+objects+flowtables** referencing this table |
| `u16 flags:8` | `NFT_TABLE_F_DORMANT/OWNER/PERSIST` + internal `__NFT_TABLE_F_WAS_DORMANT/WAS_AWAKEN/WAS_ORPHAN` (`nf_tables_api.c:1404-1410`) |
| `u16 genmask:2` | generation bitmask (§2) |
| `u32 nlpid` | owning netlink portid when `NFT_TABLE_F_OWNER` |
| `u8 validate_state` | `NFT_VALIDATE_SKIP/NEED/DO` |

No RCU head: freed directly in `nf_tables_table_destroy()` (`:1825`) from the
destroy-workqueue (after that workqueue's `synchronize_rcu()`).

**Referenced by:** every chain/set/object/flowtable (via `->table` back-pointer and a
`table->use` increment). `use` is inc'd at `nf_tables_addchain:2857`,
`nf_tables_newset:5657`, `nf_tables_newobj:8357`, `nf_tables_newflowtable`; dec'd at
`nft_delchain:688`, `nft_delset:907`, `nft_delobj:939`, `nft_delflowtable:975`, and
(special case) `nf_tables_commit:11122` for a bound anonymous set.

### 1.2 `struct nft_chain` — `nf_tables.h:1135-1154`

| field | role |
|---|---|
| `struct nft_rule_blob __rcu *blob_gen_0, *blob_gen_1` | the two data-plane rule blobs; selected by `net->nft.gencursor` (`nf_tables_core.c:259-270`) |
| `struct nft_rule_blob *blob_next` | control-plane only; staging blob built in `nf_tables_commit_chain_prepare` (`:10300`) |
| `struct list_head rules` | control-plane rule list |
| `struct list_head list` | node in `table->chains` |
| `struct rhlist_head rhlhead` | node in `table->chains_ht` |
| `u32 use` | number of rules **plus** jump/goto references (immediate verdicts, map-element verdicts) |
| `u8 flags:5` | `NFT_CHAIN_BASE`, `NFT_CHAIN_HW_OFFLOAD`, `NFT_CHAIN_BINDING` (uapi `nf_tables.h:220-227`) |
| `u8 bound:1` | binding chain has been consumed by exactly one immediate verdict |
| `u8 genmask:2` | generation bitmask |
| `struct nft_chain_validate_state vstate` | per-validation-run memoisation (`nf_tables.h:1110-1113`) |

No RCU head — freed in `nf_tables_chain_destroy()` (`:2363`) from the destroy workqueue.
Blob reclaim is `call_rcu` via `nft_rule_dp_last` (`:10391-10407`).

**Three chain kinds, distinguished as follows:**
* **base chain**: `flags & NFT_CHAIN_BASE`; allocated as `struct nft_base_chain`
  (`nf_tables.h:1240-1249`) with `ops`, `hook_list`, `type`, `policy`, `stats`, `flow_block`.
  Created only when `NFTA_CHAIN_HOOK` is present (`:2763`). Cannot be a jump target
  (`nft_verdict_init:11811` → `-EOPNOTSUPP`).
* **regular chain**: no `NFT_CHAIN_BASE`, no `NFT_CHAIN_BINDING`. Jump target; deletable.
* **binding chain**: `flags & NFT_CHAIN_BINDING`. May be anonymous (auto-named
  `__chain<N>`, `:2830`). Cannot have a hook (`:2770` → `-EOPNOTSUPP`).
  Cannot be created/updated by NEWCHAIN once it exists (`:3195` → `-EINVAL`), cannot be
  DELCHAIN'd (`:3334` → `-EOPNOTSUPP`), cannot take NEWRULE once `bound`
  (`nft_chain_is_bound`, `:4365` → `-EOPNOTSUPP`), cannot be a set-element verdict
  target (`nft_verdict_init:11815-11817` → `-EINVAL`).

### 1.3 `struct nft_rule` — `nf_tables.h:995-1003`
`list` (node in `chain->rules`), `handle:42`, `genmask:2`, `dlen:12`, `udata:1`, then a
flexible array of `struct nft_expr`. No RCU head; `list_del_rcu`'d at commit
(`:11096`) and freed from the destroy workqueue via `nf_tables_rule_destroy` (`:4122`).

### 1.4 `struct nft_expr` / `nft_expr_ops` — `nf_tables.h:409-413`, `948-983`
`ops` + inline private data. Lifetime state lives in the private data; the *contract* is §5.

### 1.5 `struct nft_set` — `nf_tables.h:581-617`

| field | role |
|---|---|
| `list` | node in `table->sets` |
| `bindings` | list of `struct nft_set_binding` — one per binding expression instance |
| `refcount_t refs` | **only true refcount in the subsystem**; +1 per in-flight `nft_trans_gc` batch (`nft_trans_gc_alloc:10575`) |
| `u32 use` | number of bindings (rules referencing the set) |
| `atomic_t nelems` | element count (catch-all excluded) |
| `u32 ndeact` | elements deactivated-but-not-yet-removed, inflates `nft_set_maxsize()` (`:7224`) |
| `struct list_head pending_update` | node in `nftables_pernet.set_update_list`, for backends with `->commit` |
| `bool in_update_walk` | re-entrancy guard during `NFT_ITER_UPDATE` walks (rhash only) |
| `u16 flags:13` | `NFT_SET_ANONYMOUS/CONSTANT/INTERVAL/MAP/TIMEOUT/EVAL/OBJECT/CONCAT/EXPR` |
| `u16 dead:1` | **set-and-never-cleared** tombstone |
| `u16 genmask:2` | generation bitmask |
| `struct list_head catchall_list` | the catch-all elements (see §1.7) |
| `struct nft_expr *exprs[2]`, `num_exprs` | per-set stateful expression templates |
| `data[]` | backend private area (`nft_set_priv`) |

Freed by `nft_set_put()` (`:5753`) — `refcount_dec_and_test` then `kvfree`.
`nft_set_destroy()` (`:5761`) destroys exprs, calls `ops->destroy`, destroys the
catch-all list, then `nft_set_put`.

### 1.6 `struct nft_set_elem` / `nft_elem_priv` / `nft_set_ext`
* `struct nft_elem_priv` (`nf_tables.h:281`) is an empty marker struct placed at
  offset 0 of every backend element (`BUILD_BUG_ON(offsetof(..., priv) != 0)` in all four
  backends). `nft_set_elem_ext(set, priv) = (void*)priv + set->ops->elemsize`
  (`nf_tables.h:853`).
* `struct nft_set_ext` (`nf_tables.h:746-750`): **`u8 genmask` at offset 0** (asserted by
  `BUILD_BUG_ON` in `nft_set_elem_dead`, `:1639`), then a per-extension offset table.
  Bit 2 of that byte, accessed as bit `NFT_SET_ELEM_DEAD_BIT` of the containing
  `unsigned long`, is the **DEAD** flag (`:1625-1649`). So the element `genmask` byte is a
  *union* of the 2-bit generation mask and a 1-bit atomic dead flag.
* Extensions (`enum nft_set_extensions`, `:698-708`): KEY, KEY_END, DATA, FLAGS, TIMEOUT,
  USERDATA, EXPRESSIONS, OBJREF. `struct nft_timeout {timeout, expiration}` (`:818`).
* `struct nft_set_elem` (`:291-305`) is the **transient** control-plane carrier
  (key/key_end/data buffers + `priv`), not a persisted object.

### 1.7 Catch-all element — `nf_tables_api.c:853-857`
```c
struct nft_set_elem_catchall {
        struct list_head        list;
        struct rcu_head         rcu;
        struct nft_elem_priv    *elem;
};
```
A catch-all element is **not** stored in the backend at all. It lives only on
`set->catchall_list`, is inserted by `nft_setelem_catchall_insert` (`:6987`), removed by
`nft_setelem_catchall_remove`/`_destroy` (`:7144`,`:7138`, `kfree_rcu`), and is the only
element kind whose `activate` is a bare `nft_clear(net, ext)` rather than
`ops->activate` (`nft_setelem_activate:7042-7052`). It is excluded from `set->nelems`
(`:7184`, `:7799`, `:10503`) and from `set->ndeact` (`:7820`).

### 1.8 `struct nft_set_binding` — `nf_tables.h:670-674`
`list` (node in `set->bindings`), `const struct nft_chain *chain`, `u32 flags`
(`NFT_SET_MAP` or `NFT_SET_OBJECT`, copied from the set). One binding is **embedded in the
expression private data** of `nft_lookup`, `nft_dynset`, `nft_objref_map`. Its lifetime is
therefore the expression's.

### 1.9 `struct nft_object` — `nf_tables.h:1380-1393`
`list` (in `table->objects`), `rhlhead` (in `table->objname_ht`), `key {name, table}`,
`genmask:2`, `use`, `handle`, `udata`, `ops`, `data[]`. No RCU head; `nft_obj_del`
(`:10457`) does `rhltable_remove` + `list_del_rcu`; freed by `nft_obj_destroy` (`:8658`)
from the destroy workqueue.
Referenced by `nft_objref` expressions (`nft_objref.c:73`, `:106`, `:114`) and by set
elements carrying `NFT_SET_EXT_OBJREF` (`nf_tables_api.c:7461`, `:6868`, `:7760`, `:7772`).

### 1.10 `struct nft_flowtable` — `nf_tables.h:1483-1495`
`list`, `table`, `name`, `hooknum`, `ops_len`, `genmask:2`, `use`, `handle`,
`hook_list`, `struct nf_flowtable data`. Referenced by `nft_flow_offload` expressions
(`nft_flow_offload.c:172`, `:194`). Freed by `nf_tables_flowtable_destroy` (`:9717`).

### 1.11 `struct nft_hook` (netdev hook) — `nf_tables.h:1214-1221`
```c
struct nft_hook { struct list_head list; struct list_head ops_list;
                  struct rcu_head rcu; char ifname[IFNAMSIZ];
                  u8 ifnamelen; u8 flags; };
```
`flags` carries only `NFT_HOOK_REMOVE` (`:1212`), set by `nft_trans_delhook` (`:3224`)
and cleared by `nft_trans_delhook_abort` (`:3234`). One `nft_hook` fans out to several
`struct nf_hook_ops` on `ops_list` (one per matching netdev, for wildcard/prefix hooks).
Freed by `nft_netdev_hook_unlink_free_rcu` (`:375`) = `list_del_rcu` + `call_rcu`.
Belongs either to `nft_base_chain.hook_list` or `nft_flowtable.hook_list`.
Hook *deletions inside a transaction* are carried by `struct nft_trans_hook`
(`nf_tables.h:1682-1685`) on `nft_trans_chain_hooks(trans)` /
`nft_trans_flowtable_hooks(trans)`.

### 1.12 `struct nft_trans` and variants — `nf_tables.h:1666-1870`
Base: `list`, `net`, `table`, `msg_type`, `seq`, `flags`, `report:1`, `put_net:1`.
`struct nft_trans_binding` (`:1694`) adds `binding_list` and is the base of the two
types that can be "bound" (`NEWCHAIN`, `NEWSET`; see `nft_trans_get_binding:197`).

| variant | extra fields | notes |
|---|---|---|
| `nft_trans_table` `:1784` | `update` | |
| `nft_trans_chain` `:1750` | `chain, name, stats, policy, update, bound, chain_id, basechain, hook_list` | `update==true` ⇒ this is an update/hook-del record, `chain` may be unused and `basechain`+`hook_list` used instead |
| `nft_trans_rule` `:1699` | `rule, chain, flow, rule_id, bound` | |
| `nft_trans_set` `:1721` | `list_trans_newset, set, set_id, gc_int, timeout, update, bound, size` | `list_trans_newset` links into `nftables_pernet.commit_set_list`, used by `nft_set_lookup_byid` (`:4812`) |
| `nft_trans_elem` `:1810` | `set, bound, nelems, elems[] __counted_by(nelems)` | variable-length, **collapsible** (§3.2) |
| `nft_trans_obj` `:1825` | `obj, newobj, update` | |
| `nft_trans_flowtable` `:1841` | `flowtable, hook_list, flags, update` | |
| `nft_trans_gc` `:1862` | `list, net, set, seq, count, priv[256], rcu` | **not** on `commit_list`; separate GC pipeline (§6) |

`struct nft_trans_one_elem` (`:1805`) = `{priv, update}`; `update` non-NULL means the
transaction only changes timeout/expiration of an existing element
(`struct nft_elem_update`, `:1799`, flags `NFT_TRANS_UPD_TIMEOUT|NFT_TRANS_UPD_EXPIRATION`).

### 1.13 Per-netns state — `nf_tables.h:1942-1957`
```c
struct nftables_pernet {
    struct list_head tables, commit_list, destroy_list, commit_set_list,
                     binding_list, module_list, notify_list, set_update_list;
    struct mutex     commit_mutex;
    u64 table_handle; u64 tstamp; unsigned int gc_seq;
    u8 validate_state; struct work_struct destroy_work;
};
```
plus `net->nft.gencursor` and `net->nft.base_seq` (outside this struct).

### 1.14 Reference-edge summary (the model's graph)

```
table --owns--> chain | set | object | flowtable          (table->use)
chain --owns--> rule                                      (chain->use)
rule  --contains--> expr[]                                (inline)

rule --(nft_immediate, dreg==NFT_REG_VERDICT, code JUMP|GOTO)--> chain
        chain->use++   nft_verdict_init:11818
        if target is NFT_CHAIN_BINDING: also chain->use++ and chain->bound=true
        nf_tables_bind_chain:291-309   (so a bound chain has use>=2 from one rule)

rule --(nft_lookup)--> set        nf_tables_bind_set:5912 (set->use++, binding on set->bindings)
rule --(nft_dynset)--> set        nft_dynset.c:333        (same)
rule --(nft_objref_map)--> set    nft_objref.c:181        (same, binding->flags=NFT_SET_OBJECT)
rule --(nft_objref imm)--> object nft_objref.c:73         (obj->use++)
rule --(nft_flow_offload)--> flowtable  nft_flow_offload.c:172 (flowtable->use++)

set element --(NFT_SET_EXT_DATA, dtype==NFT_DATA_VERDICT, JUMP|GOTO)--> chain
        chain->use++ via nft_data_init→nft_verdict_init; released by
        nft_setelem_data_deactivate:7763 / re-held by nft_setelem_data_activate:7751
set element --(NFT_SET_EXT_OBJREF)--> object   obj->use++  (nf_tables_api.c:7461)
set --> bindings list of nft_set_binding --> chain (the chain containing the binding rule)

base chain --(nft_base_chain.hook_list)--> nft_hook --(ops_list)--> nf_hook_ops --> netdev
flowtable  --(hook_list)--------------------> nft_hook --> nf_hook_ops --> netdev
```

---

## 2. The generation / genmask protocol

### 2.1 Primitives (`include/net/netfilter/nf_tables.h:1548-1621`)

The authoritative comment, verbatim (`:1550-1561`):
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

| symbol | line | definition | meaning |
|---|---|---|---|
| `nft_gencursor_next(net)` | 1562 | `net->nft.gencursor + 1 == 1 ? 1 : 0` | the *other* cursor value (0↔1) |
| `nft_genmask_next(net)` | 1567 | `1 << nft_gencursor_next(net)` | bit of the **next** generation |
| `nft_genmask_cur(net)` | 1572 | `1 << READ_ONCE(net->nft.gencursor)` | bit of the **current** generation |
| `NFT_GENMASK_ANY` | 1578 | `(1<<0)|(1<<1)` | matches nothing active; used as "ignore genmask" |
| `nft_is_active(net,o)` | 1585 | `((o)->genmask & nft_genmask_cur(net)) == 0` | visible to the data plane **now** |
| `nft_is_active_next(net,o)` | 1589 | `((o)->genmask & nft_genmask_next(net)) == 0` | will be visible after commit |
| `nft_activate_next(net,o)` | 1593 | `(o)->genmask = nft_genmask_cur(net)` | **assignment**: inactive-cur, active-next |
| `nft_deactivate_next(net,o)` | 1597 | `(o)->genmask = nft_genmask_next(net)` | **assignment**: active-cur, inactive-next |
| `nft_clear(net,o)` | 1601 | `(o)->genmask &= ~nft_genmask_next(net)` | clear the stale bit ⇒ active in both |
| `nft_active_genmask(o,g)` | 1603 | `!((o)->genmask & g)` | generic test against an explicit mask |

**Bit semantics: a SET bit at position G means "INACTIVE in generation G".**
`genmask == 0` therefore means "active in both generations" — the steady state.

Set elements use a parallel, *non-macro* API because the byte is shared with the DEAD bit:

| symbol | line | definition |
|---|---|---|
| `nft_set_elem_active(ext, g)` | 1610 | `!(ext->genmask & g)` |
| `nft_set_elem_change_active(net, set, ext)` | 1616 | `ext->genmask ^= nft_genmask_next(net)` — **XOR, not assignment** |
| `nft_set_elem_dead(ext)` | 1635 | `set_bit(NFT_SET_ELEM_DEAD_BIT, (unsigned long*)ext)` |
| `nft_set_elem_is_dead(ext)` | 1643 | `test_bit(...)` |

Note the asymmetry that the model must encode: elements *toggle* the next-gen bit, so
calling `nft_set_elem_change_active` twice on the same element in one transaction
restores the original state. `nft_setelem_activate` for **catch-all** elements uses
`nft_clear(net, ext)` (assignment-with-mask) instead (`nf_tables_api.c:7048`), which is
idempotent. The two are not interchangeable.

### 2.2 The gencursor flip

`net->nft.gencursor = nft_gencursor_next(net);` — **`nf_tables_api.c:11025`**, inside
`nf_tables_commit()`, step 3, immediately after `gc_seq = nft_gc_seq_begin(nft_net)`
(`:11022`) and after `smp_store_release(&net->nft.base_seq, base_seq)` (`:11020`).
Everything before it "cannot fail after this point" (`:11013`). The flip is a plain
store; the data plane reads it with `READ_ONCE` (`nf_tables_core.c:259`).

The *rule blob* swap happens **before** the flip, at `:11008`
(`nf_tables_commit_chain` for every chain of every table) — the new blob is installed
into the slot indexed by `nft_gencursor_next()`, which is not yet being read
(`:10441-10444`). The flip is what publishes it.

### 2.3 The per-object automaton

Alphabet of internal operations (each annotated with its performing function):

```
States (value of obj->genmask, with C = current gen bit, N = next gen bit):

  ABSENT           object not allocated / not on any list
  NEW      gm = C  inactive in cur, active in next   ("added, uncommitted")
  LIVE     gm = 0  active in both                    ("committed, steady")
  DYING    gm = N  active in cur, inactive in next   ("deleted, uncommitted")
  FREED    memory released

Transitions:

  ABSENT --alloc + nft_activate_next--------------------------> NEW
      table:      nft_trans_table_add        nf_tables_api.c:624
      chain:      nft_trans_chain_add        nf_tables_api.c:668
      rule:       nf_tables_newrule          nf_tables_api.c:4447
      set:        __nft_trans_set_add        nf_tables_api.c:817   (only when NFTA_SET_ID && !desc)
      object:     nft_trans_obj_add          nf_tables_api.c:922
      flowtable:  nft_trans_flowtable_add    nf_tables_api.c:956

  NEW  --commit: nft_clear----------------------------------> LIVE
      table   :11045   chain :11065   rule :11086
      set     :11116   object:11155   flowtable:11180
      (the gencursor has already flipped, so nft_genmask_next() is the OLD cur bit;
       clearing it turns gm = C_old into gm = 0)

  NEW  --abort: unlink + destroy-----------------------------> FREED
      __nf_tables_abort  :11334 (table) :11356 (chain) :11377 (rule)
                         :11406 (set)   :11442 (obj)   :11458 (flowtable)
      followed by synchronize_rcu() :11481 then nf_tables_abort_release :11242

  LIVE --DEL/DESTROY: nft_deactivate_next-------------------> DYING
      table:      nft_deltable          :638
      chain:      nft_delchain          :689
      rule:       nf_tables_delrule_deactivate :726
      set:        nft_delset            :906
      object:     nft_delobj            :938
      flowtable:  nft_delflowtable      :974
      (each also does nft_use_dec on its parent, except rules which dec chain->use)

  DYING --commit: unlink from list, queue for destroy--------> FREED
      table  :11052 list_del_rcu  → nft_commit_release :10231 nf_tables_table_destroy
      chain  :11078 nft_chain_del → nft_commit_release :10240 nf_tables_chain_destroy
      rule   :11096 list_del_rcu  → nft_commit_release :10244 nf_tables_rule_destroy
      set    :11130 dead=1 + list_del_rcu → :10248 nft_set_destroy
      object :11164 nft_obj_del  → :10256 nft_obj_destroy
      flowtbl:11201 list_del_rcu → :10261 nf_tables_flowtable_destroy

  DYING --abort: nft_clear + nft_use_inc_restore------------> LIVE
      table  :11339   chain :11367   rule :11387
      set    :11411   object:11448   flowtable:11470
```

**Key consequences the model must enforce.**

* `nft_activate_next` and `nft_deactivate_next` are *assignments*, so they are idempotent
  and they **erase** any previous state. A DEL followed by a NEW of the same object in one
  batch is not expressible; the kernel instead relies on `nf_tables_delrule_deactivate`
  (`:721`) refusing a second delete:
  ```c
  /* You cannot delete the same rule twice */
  if (nft_is_active_next(ctx->net, rule)) { ... return 0; }
  return -ENOENT;
  ```
* After the gencursor flip inside `nf_tables_commit`, `nft_genmask_next()` returns what
  was `nft_genmask_cur()` before the flip. Every `nft_clear()` in the commit loop
  (`:11045` onwards) therefore reads as "clear the OLD current bit". This is the single
  most error-prone identity in the whole protocol and must be modelled explicitly:
  **the commit loop runs in the post-flip frame.** The abort loop (`__nf_tables_abort`)
  runs in the **pre-flip** frame — there is no flip on the abort path at all.
* `nft_clear` on an object in state `NEW` after the flip gives `LIVE`.
  `nft_clear` on an object in state `DYING` *before* the flip (abort path) also gives
  `LIVE`. Same macro, two different frames.

### 2.4 Set-element automaton

Elements do **not** use the object macros (except catch-alls, partly). Their states:

```
  ABSENT
  NEW        ext->genmask = nft_genmask_cur   (set at nf_tables_api.c:7566
                                               `ext->genmask = nft_genmask_cur(ctx->net);`)
             then inserted by nft_setelem_insert :7014
  LIVE       ext->genmask = 0
  DYING      ext->genmask has next-gen bit set (via XOR)
  DEAD       bit 2 set in the same byte (nft_set_elem_dead), orthogonal to the above
  FREED

  ABSENT -> NEW    : nft_add_set_elem :7566 + ops->insert
  NEW    -> LIVE   : commit, nft_trans_elems_add :7067 -> nft_setelem_activate :7042
                     -> ops->activate (which is nft_clear(net,&elem->ext) in every backend)
                        or nft_clear(net, ext) directly for catch-all
  NEW    -> FREED  : abort, nft_trans_elems_new_abort :7780 (ops->remove unless
                     abort_skip_removal) then nf_tables_abort_release :11265
                     -> nft_trans_set_elem_destroy :6887
  LIVE   -> DYING  : DELSETELEM  -> ops->deactivate  (each backend calls
                     nft_set_elem_change_active) via nft_setelem_deactivate :7124
                     FLUSH       -> ops->flush (same XOR) via nft_setelem_flush :7935
                     map teardown-> nft_mapelem_deactivate :847 (explicit XOR)
  DYING  -> FREED  : commit -> nft_trans_elems_remove :7168 (ops->remove,
                     atomic_dec(nelems), ndeact--) then nft_commit_release :10252
                     -> nft_trans_elems_destroy :6915 -> nf_tables_set_elem_destroy :6903
  DYING  -> LIVE   : abort -> nft_trans_elems_destroy_abort :7809
                     (nft_setelem_data_activate + nft_setelem_activate, ndeact--)
  LIVE   -> DEAD   : async GC marks (nft_set_elem_dead), or nft_rhash_delete :262
  DEAD   -> FREED  : nft_trans_gc pipeline (§6)
```

`set->ndeact` is incremented in `__nft_setelem_deactivate` (`:7119`) and
`nft_setelem_flush` (`:7936`), decremented in `nft_trans_elems_remove` (`:7186`) and
`nft_trans_elems_destroy_abort` (`:7821`) — **never** for catch-all elements.

---

## 3. The transaction lifecycle

### 3.1 Entry, locking and the batch

`nfnetlink_rcv_batch()` (`net/netfilter/nfnetlink.c:369`) drives everything:
* `ss->valid_genid(net, genid)` = `nf_tables_valid_genid` (`nf_tables_api.c:11525`)
  takes `commit_mutex` **and sets `nft_net->tstamp = get_jiffies_64()`** (`:11531`) —
  this is the transaction timestamp used by all sync GC.
  On genid mismatch it unlocks and returns `-ERESTART`; otherwise the mutex is held until
  commit or abort releases it.
* Only callbacks with `.type == NFNL_CB_BATCH` are accepted inside a batch
  (`nfnetlink.c:491-494`, else `-EINVAL`).
* Errors do **not** stop the batch (`nfnetlink.c:553-558`); processing continues and
  `NFNL_BATCH_FAILURE` is latched.
* `-EAGAIN` from any callback ⇒ `NFNL_BATCH_REPLAY` ⇒ `ss->abort(..., NFNL_ABORT_AUTOLOAD)`
  and the whole batch is replayed from the original skb (`nfnetlink.c:530-533`, `:567-572`).
* `NFNL_MSG_BATCH_END` ⇒ `ss->commit()`; any other termination ⇒ `ss->abort()` with
  `NFNL_ABORT_NONE` (a failure occurred) or `NFNL_ABORT_VALIDATE` (no failure, so the
  ruleset must still validate) (`nfnetlink.c:585-600`).

### 3.2 `nft_trans` allocation and queueing

* `nft_trans_alloc(ctx, msg_type, size)` — `:176`. `kzalloc`, `INIT_LIST_HEAD(&trans->list)`,
  copies `net/table/seq/flags/report` from ctx.
* Typed helpers: `nft_trans_alloc_chain` `:642` (also INITs `binding_list`, sets `chain`),
  `nft_trans_elem_alloc` `:6719` (`struct_size(te, elems, 1)`, `nelems=1`).
* `nft_trans_commit_list_add_tail(net, trans)` — `:565`. Appends to `commit_list`; **and**:
  - `NFT_MSG_NEWSET`: if `!update && anonymous` also append `binding_list`; always append
    `list_trans_newset` to `commit_set_list` (`:585`).
  - `NFT_MSG_NEWCHAIN`: if `!update && nft_chain_binding` also append `binding_list` (`:590`).
* `nft_trans_commit_list_add_elem(net, trans)` — `:595`. For element transactions only
  (`WARN_ON_ONCE` otherwise, `:600`). It:
  1. registers `set->pending_update` on `nft_net->set_update_list` if the backend has
     `->commit` (`:604`),
  2. tries `nft_trans_try_collapse` (`:541`) — merges into the **tail** transaction if
     same msg_type, same set, same `bound`, `nelems < NFT_MAX_SET_NELEMS`
     (`= (2048 - sizeof(struct nft_trans_elem)) / sizeof(struct nft_trans_one_elem)`,
     `:31`), via `krealloc` (`:522`); on success frees the new trans,
  3. otherwise falls through to `nft_trans_commit_list_add_tail`.
* `nft_trans_list_del` (`:208`) removes from `commit_list` **and** from `binding_list`
  if it is a binding trans; `nft_trans_destroy` (`:219`) = that + `kfree`.

### 3.3 `nf_tables_commit()` — `nf_tables_api.c:10917-11224`, phase by phase

**Phase −1 — early exit.** Empty `commit_list` ⇒ unlock and return 0 (`:10931-10934`).

**Phase 0a — unbound-binding check** (`:10938-10961`). Walks `binding_list`:
an anonymous `NEWSET` with `!nft_trans_set_bound` ⇒ `pr_warn_once("nftables ruleset with
unbound set")` and `-EINVAL`; a binding `NEWCHAIN` with `!nft_trans_chain_bound` ⇒
`"unbound chain"` and `-EINVAL`. **Note: this returns without unlocking `commit_mutex`
and without releasing anything — the caller (`nfnetlink_rcv_batch:578-580`) then calls
`ss->abort(..., NFNL_ABORT_NONE)` which does unlock.**

**Phase 0b — validation** (`:10963-10967`). `nf_tables_validate(net)` (`:10128`) walks
tables whose `validate_state != SKIP` and runs `nft_table_validate` (`:4225`) →
`nft_chain_validate` (`:4180`) per base chain. On failure: `validate_state = NFT_VALIDATE_DO`
and return `-EAGAIN` ⇒ the batch is replayed.

**Phase 1 — prepare** (`:10969-11001`). For each trans:
* `nf_tables_commit_audit_alloc` (may fail ⇒ cancel + return).
* For `NEWRULE`/`DELRULE`: `nf_tables_commit_chain_prepare(net, chain)` (`:10300`), which
  allocates `chain->blob_next` and serialises every `nft_is_active_next` rule into it.
  It early-returns if `chain->blob_next` already set or chain not active-next (`:10309`).
* Then `nft_flow_rule_offload_commit(net)` (`:10996`) — "must be last".
* Any failure ⇒ `nf_tables_commit_chain_prepare_cancel` (`:10375`, kvfree all `blob_next`)
  + `nf_tables_commit_audit_free`, return the error. **This is the last point at which
  commit can fail.**

**Phase 2 — publish blobs** (`:11003-11009`).
* `nft_set_commit_update(&ctx, nft_net)` (`:10863`): first marks `DELSET`/`DESTROYSET`
  sets `dead = 1` and, for `DELSETELEM` on backends with `->commit`, performs the actual
  `nft_trans_elems_remove(ctx, te, false)` (no notify) **here, before the flip**; then
  calls `set->ops->commit(set)` for every set on `set_update_list` that is not `dead`.
* `nf_tables_commit_chain(net, chain)` for **every chain of every table** (`:11006-11009`),
  installing `blob_next` into `blob_gen_{next_genbit}` and `call_rcu`-freeing the
  now-orphaned old blob (`:10398-10407`).

**Phase 2.5 — sequence bumps** (`:11015-11022`).
```c
base_seq = nft_base_seq(net); while (++base_seq == 0) ;
smp_store_release(&net->nft.base_seq, base_seq);   /* pairs with nft_lookup_eval */
gc_seq = nft_gc_seq_begin(nft_net);                /* gc_seq becomes ODD = "busy" */
```

**Phase 3 — the flip and the per-trans commit loop** (`:11024-11213`).
`net->nft.gencursor = nft_gencursor_next(net);` then one `switch (trans->msg_type)`:

| msg_type | action (line) |
|---|---|
| `NEWTABLE` (update) | apply/clear `__NFT_TABLE_F_UPDATE`; disable hooks if now dormant (`:11035-11043`); `nft_trans_destroy` |
| `NEWTABLE` (add) | `nft_clear` (`:11045`); notify; `nft_trans_destroy` |
| `DEL/DESTROYTABLE` | `list_del_rcu(&table->list)` (`:11052`); notify; **trans kept** |
| `NEWCHAIN` (update) | `nft_chain_commit_update` (`:11057`, swaps name in `chains_ht`, replaces stats, sets policy); `list_splice_rcu` new hooks into `basechain->hook_list`; **trans kept** ("destroyed after rcu grace period") |
| `NEWCHAIN` (add) | `nft_chain_commit_drop_policy` (`:11064`, deferred NF_DROP); `nft_clear`; notify; `nft_trans_destroy` |
| `DEL/DESTROYCHAIN` (update = hook del) | notify; `nft_netdev_unregister_trans_hook` (`:11075`) |
| `DEL/DESTROYCHAIN` (whole chain) | `nft_chain_del` (`:11078`); notify; `nf_tables_unregister_hook`; **trans kept** |
| `NEWRULE` | `nft_clear` (`:11086`); notify; destroy flow rule if HW offload; `nft_trans_destroy` |
| `DEL/DESTROYRULE` | `list_del_rcu` (`:11096`); notify; **`nft_rule_expr_deactivate(..., NFT_TRANS_COMMIT)`** (`:11099`); **trans kept** |
| `NEWSET` (update) | `WRITE_ONCE` timeout/gc_int/size (`:11110-11114`); `nft_trans_destroy` |
| `NEWSET` (add) | `nft_clear`; **if anonymous && bindings non-empty: `nft_use_dec(&table->use)`** (`:11120-11122`, "avoids hitting -EBUSY when deleting the table"); notify; `nft_trans_destroy` |
| `DEL/DESTROYSET` | `set->dead = 1`; `list_del_rcu`; notify; **trans kept** |
| `NEWSETELEM` | `nft_trans_elems_add` (`:11137`) → per elem either `nft_trans_elem_update` or `nft_setelem_activate`, then notify, then `kfree(elem->update)`; `nft_trans_destroy` |
| `DEL/DESTROYSETELEM` | if backend has `->commit`: only `nft_trans_elems_remove_notify` (the removal already happened in `nft_set_commit_update`); else `nft_trans_elems_remove(ctx, te, true)`; **trans kept** |
| `NEWOBJ` (update) | `nft_obj_commit_update` (`:10204`: `obj->ops->update(obj,newobj)` then `nft_obj_destroy(newobj)`); notify; **trans kept** |
| `NEWOBJ` (add) | `nft_clear`; notify; `nft_trans_destroy` |
| `DEL/DESTROYOBJ` | `nft_obj_del` (`:11164`); notify; **trans kept** |
| `NEWFLOWTABLE` | update: set `data.flags`, splice hooks; add: `nft_clear`; notify; `nft_trans_destroy` |
| `DEL/DESTROYFLOWTABLE` | update: notify + `nft_flowtable_unregister_trans_hook`; else `list_del_rcu` + notify + `nft_unregister_flowtable_net_hooks`; **trans kept** |

**Phase 4 — tail** (`:11215-11223`):
```
nft_commit_notify(net, portid);          /* :10751 flushes notify_list        */
nf_tables_gen_notify(net, skb, NFT_MSG_NEWGEN);
nf_tables_commit_audit_log(&adl, nft_base_seq(net));
nft_gc_seq_end(nft_net, gc_seq);         /* :10912  gc_seq becomes EVEN again */
nft_net->validate_state = NFT_VALIDATE_SKIP;
nf_tables_commit_release(net);
return 0;
```

**`nf_tables_commit_release()` — `:10717-10749`.** Whatever transactions survived the
switch are moved wholesale to the destroy list:
```c
trans = list_last_entry(&nft_net->commit_list, struct nft_trans, list);
get_net(trans->net);  WARN_ON_ONCE(trans->put_net);  trans->put_net = true;
spin_lock(&nf_tables_destroy_list_lock);
list_splice_tail_init(&nft_net->commit_list, &nft_net->destroy_list);
spin_unlock(&nf_tables_destroy_list_lock);
nf_tables_module_autoload_cleanup(net);
schedule_work(&nft_net->destroy_work);
mutex_unlock(&nft_net->commit_mutex);
```
(If `commit_list` is empty it just cleans up autoload and unlocks.)
The single `get_net`/`put_net` on the *last* trans pins the netns for the whole batch.

**`nf_tables_trans_destroy_work()` — `:10271-10290`.** This is the **only
`synchronize_rcu()` on the commit path**:
```c
spin_lock(...); list_splice_init(&nft_net->destroy_list, &head); spin_unlock(...);
if (list_empty(&head)) return;
synchronize_rcu();
list_for_each_entry_safe(trans, next, &head, list) {
        nft_trans_list_del(trans);
        nft_commit_release(trans);          /* :10220 */
}
```
`nft_commit_release` dispatches the real destructors (table/chain/rule/set/elem/obj/
flowtable), does `put_net` if `trans->put_net`, and `kfree(trans)`.
`nf_tables_trans_destroy_flush_work()` (`:10292`, EXPORTed) is the synchronous drain used
by other modules.

> **There is no `nft_commit_wait()` in this tree and no inline `synchronize_rcu()` in
> `nf_tables_commit()`.** A model that assumes commit blocks for a grace period is wrong
> for v7.3. Confirmed: `grep -n synchronize_rcu net/netfilter/nf_tables_api.c` →
> lines 2885 (addchain error path), 9321 (flowtable error path), 10284 (destroy work),
> 11481 (abort), 12134 (netlink-close event); none inside `nf_tables_commit`.

### 3.4 `__nf_tables_abort()` / `nf_tables_abort()`

`nf_tables_abort()` (`:11492-11523`):
```c
gc_seq = nft_gc_seq_begin(nft_net);
ret = __nf_tables_abort(net, action);
nft_gc_seq_end(nft_net, gc_seq);
if (action == NFNL_ABORT_NONE) { for each table: table->validate_state = NFT_VALIDATE_SKIP; }
WARN_ON_ONCE(!list_empty(&nft_net->commit_list));
if (action == NFNL_ABORT_AUTOLOAD) nf_tables_module_autoload(net);
else nf_tables_module_autoload_cleanup(net);
mutex_unlock(&nft_net->commit_mutex);
```

`__nf_tables_abort()` (`:11294-11490`) walks `commit_list` **in reverse**
(`list_for_each_entry_safe_reverse`, `:11308`). Per type:

| msg_type | undo (line) |
|---|---|
| `NEWTABLE` update | restore `WAS_DORMANT`/`WAS_AWAKEN`/`WAS_ORPHAN`, clear `__NFT_TABLE_F_UPDATE`, `nft_trans_destroy` (`:11316-11332`) |
| `NEWTABLE` add | `list_del_rcu(&table->list)`; trans **kept** for release (`:11334`) |
| `DEL/DESTROYTABLE` | `nft_clear`; `nft_trans_destroy` (`:11339`) |
| `NEWCHAIN` update | `nft_netdev_unregister_hooks(..., release_netdev=true)`, `free_percpu(stats)`, `kfree(name)`, destroy (`:11344-11349`) |
| `NEWCHAIN` add | **if `nft_trans_chain_bound(trans)`: just `nft_trans_destroy` and stop** (`:11351-11354`) — the bound chain is owned by the `nft_immediate` that bound it. Otherwise `nft_use_dec_restore(&table->use)`, `nft_chain_del`, `nf_tables_unregister_hook`; trans kept (`:11355-11358`) |
| `DEL/DESTROYCHAIN` update | `nft_trans_delhook_abort` (`:11364`, clears `NFT_HOOK_REMOVE`, frees the `nft_trans_hook`s) |
| `DEL/DESTROYCHAIN` whole | `nft_use_inc_restore(&table->use)`, `nft_clear`; destroy trans (`:11366-11369`) |
| `NEWRULE` | **if `nft_trans_rule_bound(trans)`: destroy trans only** (`:11372-11375`). Else `nft_use_dec_restore(&chain->use)`, `list_del_rcu`, **`nft_rule_expr_deactivate(..., NFT_TRANS_ABORT)`** (`:11378`), destroy flow rule; trans kept |
| `DEL/DESTROYRULE` | `nft_use_inc_restore(&chain->use)`, `nft_clear`, **`nft_rule_expr_activate`** (`:11388`); destroy trans |
| `NEWSET` | `list_del(&...->list_trans_newset)`; if update: destroy. Else `nft_use_dec_restore(&table->use)`; **if `nft_trans_set_bound`: destroy trans** (`:11401-11404`); else `set->dead = 1`, `list_del_rcu`; trans kept |
| `DEL/DESTROYSET` | `nft_use_inc_restore(&table->use)`, `nft_clear`, **`nft_map_activate` if MAP|OBJECT** (`:11412-11413`); destroy |
| `NEWSETELEM` | if `nft_trans_elem_set_bound`: `list_del_init(&te->set->pending_update)` and destroy trans (`:11419-11423`). Else `nft_trans_elems_new_abort` (`:7780`): per element, an *update* record is neutralised (`kfree(update); update=NULL; priv=NULL`) so `nft_trans_set_elem_destroy` skips it; a real element is `nft_setelem_remove`d **unless `ops->abort_skip_removal` and not catch-all**, and `nelems` is decremented. If nothing was removed, the trans is destroyed immediately (`:11424-11427`); otherwise kept for release. |
| `DEL/DESTROYSETELEM` | `nft_trans_elems_destroy_abort` (`:7809`): for each element not active-next, `nft_setelem_data_activate` + `nft_setelem_activate`; `ndeact--` for non-catch-all. Then `nft_trans_destroy` (`:11434`) |
| `NEWOBJ` update | `nft_obj_destroy(newobj)`; destroy trans (`:11438`) |
| `NEWOBJ` add | `nft_use_dec_restore(&table->use)`, `nft_obj_del`; trans kept (`:11441`) |
| `DEL/DESTROYOBJ` | `nft_use_inc_restore`, `nft_clear`; destroy (`:11447`) |
| `NEWFLOWTABLE` update | `nft_unregister_flowtable_net_hooks(trans hooks)`; trans kept (`:11453`) |
| `NEWFLOWTABLE` add | `nft_use_dec_restore`, `list_del_rcu`, unregister hooks; trans kept (`:11457`) |
| `DEL/DESTROYFLOWTABLE` update | `nft_trans_delhook_abort`; destroy (`:11467`) |
| `DEL/DESTROYFLOWTABLE` | `nft_use_inc_restore`, `nft_clear`; destroy (`:11469`) |

Then, at `:11477-11487`:
```c
WARN_ON_ONCE(!list_empty(&nft_net->commit_set_list));
nft_set_abort_update(nft_net);        /* :11280  set->ops->abort(set) for each pending_update */
synchronize_rcu();                    /* the abort path DOES sync inline */
list_for_each_entry_safe_reverse(trans, next, &nft_net->commit_list, list) {
        nft_trans_list_del(trans);
        nf_tables_abort_release(trans);   /* :11242 */
}
```
`nf_tables_abort_release` frees only `NEW*` objects (table/chain/rule/set/elem/obj/
flowtable) and always `kfree(trans)`.

**Asymmetry to model:** the abort path calls `synchronize_rcu()` **inline and
unconditionally** (`:11481`); the commit path defers it to a workqueue. The abort path
also has **no gencursor flip**, so `nft_clear()` there means "clear the next-gen bit",
i.e. resurrect.

### 3.5 `enum nft_trans_phase` — `nf_tables.h:916-922`

```c
enum nft_trans_phase {
        NFT_TRANS_PREPARE,
        NFT_TRANS_PREPARE_ERROR,
        NFT_TRANS_ABORT,
        NFT_TRANS_COMMIT,
        NFT_TRANS_RELEASE
};
```

Exhaustive list of the five call sites that supply a phase (verified by grep):

| phase | caller | line | meaning |
|---|---|---|---|
| `NFT_TRANS_PREPARE` | `nft_delrule()` | `:778` | a DELRULE has been *queued*; the rule is still reachable from the current generation |
| `NFT_TRANS_PREPARE_ERROR` | `nf_tables_newrule()` error path | `:4538` | the rule was never queued; unwind everything the `init`s did |
| `NFT_TRANS_ABORT` | `__nf_tables_abort`, `NEWRULE` | `:11380` | undo a queued NEWRULE |
| `NFT_TRANS_COMMIT` | `nf_tables_commit`, `DEL/DESTROYRULE` | `:11099` | the DELRULE is now final |
| `NFT_TRANS_RELEASE` | `nf_tables_rule_release()` | `:4144` | teardown path (netns exit, `__nft_release_table`) |

Plus one indirect site: `nft_immediate_deactivate` re-dispatches the *same* phase to the
rules of a bound chain (`nft_immediate.c:139`).

### 3.6 Destructors: RCU-deferred vs immediate

| destructor | line | deferral |
|---|---|---|
| `nf_tables_table_destroy` | `:1825` | via destroy workqueue (after its `synchronize_rcu`) or directly from `__nft_release_table` |
| `nf_tables_chain_destroy` | `:2363` | same; frees `blob_gen_0/1` **directly** (`nf_tables_chain_free_chain_rules:2349`) because "no concurrent access possible anymore" |
| `nf_tables_rule_destroy` | `:4122` | same; iterates exprs calling `nf_tables_expr_destroy` |
| `nf_tables_rule_release` | `:4140` | **immediate**: `nft_rule_expr_deactivate(NFT_TRANS_RELEASE)` + destroy. Asserts `lockdep_commit_lock_is_held` |
| `nft_set_destroy` | `:5761` | via workqueue or directly; `WARN_ON(set->use > 0)` then `nft_set_put` |
| `nft_set_put` | `:5753` | refcount; actual `kvfree` may be delayed by outstanding GC batches |
| `nft_set_elem_destroy(set, priv, destroy_expr)` | `:6874` | **immediate**, no RCU. Wrapper over `__nft_set_elem_destroy` (`:6855`) which **releases references**: `nft_data_release(key)`, `nft_data_release(data)`, optionally `nft_set_elem_expr_destroy`, and `nft_use_dec(obj->use)`. Called from GC and dynset. |
| `nf_tables_set_elem_destroy(ctx, set, priv)` | `:6903` | **immediate**, and **does NOT drop references** — "References have been already dropped in the preparation path via `nft_setelem_data_deactivate()`". Only destroys element expressions and `kfree`s. |
| `nft_trans_set_elem_destroy` | `:6887` | abort path; uses the *reference-dropping* `__nft_set_elem_destroy(..., true)`; **skips entries with `priv == NULL`** (update records) |
| `nft_trans_elems_destroy` | `:6915` | commit path; uses `nf_tables_set_elem_destroy` |
| `nft_obj_destroy` | `:8658` | immediate at call site; call site is on the workqueue for DELOBJ |
| `nf_tables_flowtable_destroy` | `:9717` | same |
| `nft_setelem_catchall_destroy` | `:7138` | `list_del_rcu` + **`kfree_rcu`** |
| `nft_netdev_hook_unlink_free_rcu` | `:375` | `list_del_rcu` + **`call_rcu`** |
| chain rule blobs | `:10398` | **`call_rcu`** via `nft_rule_dp_last.h` |
| `nft_trans_gc_trans_free` | `:10491` | **`call_rcu`** — see §6 |

**The one to get exactly right:** there are two element destructors with near-identical
names and opposite reference semantics. `nft_set_elem_destroy` drops refs;
`nf_tables_set_elem_destroy` does not. Using the wrong one is a refcount bug class by
construction.

---

## 4. The expression ops contract (`struct nft_expr_ops`, `nf_tables.h:948-983`)

```c
struct nft_expr_ops {
        void (*eval)(const struct nft_expr *, struct nft_regs *, const struct nft_pktinfo *);
        int  (*clone)(struct nft_expr *dst, const struct nft_expr *src, gfp_t gfp);
        unsigned int size;
        int  (*init)(const struct nft_ctx *, const struct nft_expr *, const struct nlattr *const tb[]);
        void (*activate)(const struct nft_ctx *, const struct nft_expr *);
        void (*deactivate)(const struct nft_ctx *, const struct nft_expr *, enum nft_trans_phase);
        void (*destroy)(const struct nft_ctx *, const struct nft_expr *);
        void (*destroy_clone)(const struct nft_ctx *, const struct nft_expr *);
        int  (*dump)(struct sk_buff *, const struct nft_expr *, bool reset);
        int  (*validate)(const struct nft_ctx *, const struct nft_expr *);
        bool (*gc)(struct net *, const struct nft_expr *);
        int  (*offload)(struct nft_offload_ctx *, struct nft_flow_rule *, const struct nft_expr *);
        bool (*offload_action)(const struct nft_expr *);
        void (*offload_stats)(struct nft_expr *, const struct flow_stats *);
        const struct nft_expr_type *type;
        void *data;
};
```

**`select_ops` / `release_ops` are NOT here** — they are on `struct nft_expr_type`
(`nf_tables.h:899-901`). **`reduce` does not exist in this tree** (see §10).

### 4.1 Calling discipline

| callback | who calls it | when | multiplicity |
|---|---|---|---|
| `init` | `nf_tables_newexpr` (`:3634`) from `nf_tables_newrule` (`:4461`), `nft_expr_init` (`:3664`) for set-element expr templates | exactly once per expression instance, under `commit_mutex`, before the expression is reachable | 1 |
| `activate` | `nft_rule_expr_activate` (`:694`) | **only** from `__nf_tables_abort` on `DEL/DESTROYRULE` (`:11388`), and from `nft_immediate_activate` recursing into a bound chain's rules (`nft_immediate.c:116`) | 0..n (once per undone delete) |
| `deactivate` | `nft_rule_expr_deactivate` (`:707`) | the five sites in §3.5 | 0..n |
| `destroy` | `nf_tables_expr_destroy` (`:3654`) from `nf_tables_rule_destroy` (`:4133`) and `nft_expr_destroy` (`:3721`) | exactly once, last | 1 |
| `destroy_clone` | `__nft_set_elem_expr_destroy` (`:6833`) | only for expressions living inside a set element, and only when `destroy_expr` was requested | 1 per clone |
| `clone` | `nft_expr_clone` (`:3702`) | `nft_set_elem_expr_setup` (`:6946`), i.e. copying a template into element storage. **Required** if the expression can be a set-element expression: `if (unlikely(!src->ops->clone)) { DEBUG_NET_WARN_ON_ONCE(1); return -EINVAL; }` (`:3706-3709`). Takes a module ref: `__module_get(src->ops->type->owner)` (`:3716`) | |
| `dump(skb, expr, reset)` | `nft_expr_dump` (`:3508`) | `reset=true` only from `GETRULE_RESET` / `GETSETELEM_RESET` / `GETOBJ_RESET`, which run under **`NFNL_CB_RCU`, not the commit mutex** (`nf_tables_cb:9996`, `:10050`, `:10096`) | |
| `validate` | `nft_chain_validate` (`:4213`) | during loop detection; may recurse into `nft_chain_validate` and **must** bump `ctx->level` first (`nft_immediate_validate`, `nft_immediate.c:262-266`). Presence of `validate` in any expr of a new rule sets `NFT_VALIDATE_NEED` on the table (`:4467-4468`) | |
| `gc` | `nft_rhash_expr_needs_gc_run` (`nft_set_hash.c`) | only for `NFT_EXPR_GC` types (today: `nft_connlimit` only) | |
| `offload`, `offload_action`, `offload_stats` | `nf_tables_offload.c` | HW offload chains only | |

### 4.2 Pairing rules (the typestate contract)

1. **`init` happens-before everything else.** An expression that fails `init` never sees
   `activate`/`deactivate`/`destroy` for itself — but the *already-initialised* expressions
   of the same rule do see `deactivate(NFT_TRANS_PREPARE_ERROR)` then `destroy`
   (`nf_tables_newrule:4538-4539`, and `nf_tables_rule_destroy` is careful:
   "some expressions might not be initialized", `:4126-4128`, relying on `nft_expr_more`
   checking `expr->ops` non-NULL, `:1023`).

2. **`destroy` is last and unconditional** (if present). It is always preceded by exactly
   one `deactivate` with phase ∈ {PREPARE_ERROR, ABORT, COMMIT, RELEASE} — never PREPARE
   alone, because PREPARE means "queued, may still be aborted".

3. **`deactivate(NFT_TRANS_PREPARE)` must be reversible.** A queued DELRULE can be undone
   by `__nf_tables_abort` `DEL/DESTROYRULE` → `activate`. So PREPARE must *not* free
   anything and must *not* drop a reference that `activate` cannot restore. Compare:
   - `nf_tables_deactivate_set` (`:6000-6037`) at PREPARE: for anonymous sets,
     `nft_map_deactivate` + `nft_deactivate_next`; then `nft_use_dec(&set->use)` and
     **`return`** — it deliberately does **not** call `nf_tables_unbind_set`.
   - at PREPARE_ERROR: `nft_set_trans_unbind`, `nft_deactivate_next` (anon) *or*
     `list_del_rcu(&binding->list)` (named), `nft_use_dec`.
   - at ABORT/RELEASE: `nft_map_deactivate` for anon maps, `nft_use_dec`, **fallthrough**
     to `nf_tables_unbind_set(ctx, set, binding, /*event=*/phase==COMMIT)`.
   - at COMMIT (the `default:` arm): **only** `nf_tables_unbind_set(..., event=true)` —
     no `nft_use_dec`. This is the asymmetry that makes `set->use` survive a committed
     rule deletion until the release path.

4. **`activate` is `deactivate`'s inverse, and only for the undo of a delete.** It is
   never called on the "add" path. `nft_objref_activate` is
   `nft_use_inc_restore(&obj->use)` (`nft_objref.c:114`), matching
   `nft_objref_deactivate`'s `nft_use_dec` — which is **skipped entirely when
   `phase == NFT_TRANS_COMMIT`** (`nft_objref.c:103-104`). Same skip in
   `nft_immediate_deactivate` (`nft_immediate.c:180-181`) for the `nft_data_release`.
   **Rule: at COMMIT, references held by a deleted rule are NOT dropped by `deactivate`;
   they are dropped later by `destroy`.**

5. **`nft_flow_offload`** deviates: `nf_tables_deactivate_flowtable` (`:8835-8849`) drops
   `flowtable->use` for PREPARE, PREPARE_ERROR, ABORT and RELEASE, and does nothing for
   COMMIT — but `nft_flow_offload_destroy` (`nft_flow_offload.c:197`) only does
   `nf_ct_netns_put`, it does **not** drop `flowtable->use`. Combined with
   `nft_flow_offload_activate` doing `nft_use_inc_restore`, the PREPARE-then-COMMIT
   sequence drops `use` exactly once (at PREPARE) and never restores it. **Flag:** this
   differs structurally from the set/object pattern and is worth modelling explicitly
   rather than by analogy.

6. **`nft_immediate` owns bound chains.** `nft_immediate_init` (`nft_immediate.c:46`)
   calls `nf_tables_bind_chain` (`:291`), which for a `NFT_CHAIN_BINDING` chain does
   `chain->use++` **and** `chain->bound = true` **and** `nft_chain_trans_bind` (marking
   every queued NEWCHAIN/NEWRULE trans for that chain as `bound`). Then:
   - `activate`: re-activates every rule of the bound chain and `nft_clear`s the chain
     (`nft_immediate.c:115-118`).
   - `deactivate` PREPARE_ERROR: `nf_tables_unbind_chain` + `nft_deactivate_next(chain)`.
   - `deactivate` PREPARE: recursive `nft_rule_expr_deactivate` on the chain's rules +
     `nft_deactivate_next(chain)`.
   - `deactivate` ABORT/COMMIT/RELEASE (`default:`): recursive deactivate,
     **`nft_chain_del(chain)`, `chain->bound = false`, `nft_use_dec(&chain->table->use)`**
     (`nft_immediate.c:168-172`).
   - `destroy`: if `chain->bound` still set, only `nft_use_dec(&chain->use)` and let the
     transaction records free the chain; otherwise `nft_use_dec(&chain->use)`, then for
     every rule `nft_use_dec(&chain->use)` + `nf_tables_rule_destroy`, then
     `nf_tables_chain_destroy(chain)` (`nft_immediate.c:206-225`).

### 4.3 `struct nft_set_ops` (`nf_tables.h:461-514`) and its discipline

```c
/* packet path (fast) */
const struct nft_set_ext *(*lookup)(const struct net*, const struct nft_set*, const u32 *key);
const struct nft_set_ext *(*update)(struct nft_set*, const u32 *key,
                                    const struct nft_expr*, struct nft_regs*);
bool  (*delete)(const struct nft_set*, const u32 *key);
/* control plane */
int   (*insert)(const struct net*, const struct nft_set*, const struct nft_set_elem*,
                struct nft_elem_priv **priv);
void  (*activate)(const struct net*, const struct nft_set*, struct nft_elem_priv*);
struct nft_elem_priv *(*deactivate)(const struct net*, const struct nft_set*,
                                    const struct nft_set_elem*);
void  (*flush)(const struct net*, const struct nft_set*, struct nft_elem_priv*);
void  (*remove)(const struct net*, const struct nft_set*, struct nft_elem_priv*);
void  (*walk)(const struct nft_ctx*, struct nft_set*, struct nft_set_iter*);
struct nft_elem_priv *(*get)(const struct net*, const struct nft_set*,
                             const struct nft_set_elem*, unsigned int flags);
u32   (*ksize)(u32 size);  u32 (*usize)(u32 size);
u32   (*adjust_maxsize)(const struct nft_set*);
void  (*commit)(struct nft_set*);
void  (*abort)(const struct nft_set*);
u64   (*privsize)(const struct nlattr *const nla[], const struct nft_set_desc*);
bool  (*estimate)(const struct nft_set_desc*, u32 features, struct nft_set_estimate*);
int   (*init)(const struct nft_set*, const struct nft_set_desc*, const struct nlattr *const nla[]);
void  (*destroy)(const struct nft_ctx*, const struct nft_set*);
void  (*gc_init)(const struct nft_set*);
bool  abort_skip_removal;
unsigned int elemsize;
```

**Discipline:**

* `privsize` → `estimate` → `init` → … → `destroy`. `privsize` and `estimate` are called
  *before* the set exists (`nf_tables_newset:5639`, `:5651`); `init` after allocation
  (`:5706`); `destroy` from `nft_set_destroy` (`:5771`) **after** `set->use == 0` is
  asserted and after the per-set expressions are destroyed.
* `gc_init` is called from `init` for rhash when `NFT_SET_TIMEOUT|NFT_SET_EVAL`
  (`nft_set_hash.c:531-532`), and from `nft_set_elem_expr_alloc` (`:6754`) when an
  `NFT_EXPR_GC` expression is attached — which also **requires `!(set->flags &
  NFT_SET_TIMEOUT)` and `set->ops->gc_init != NULL`** (`:6749-6754`).
* `insert` returns 0 / `-EEXIST` (and sets `*priv` to the colliding element) /
  `-ENOTEMPTY` (overlap, mapped to `-EEXIST` at `:7623`) / `-ECANCELED`
  (existing nul-element in interval sets, mapped to success at `:7628`) / `-ENOMEM`.
  **`insert` must not activate**: the element is left inactive-in-current with
  `ext->genmask = nft_genmask_cur()` set at `:7566` *before* the insert.
* `activate` is called once per element from `nft_setelem_activate` (`:7042`) at commit,
  **only for non-catch-all elements**. Every backend implements it as
  `nft_clear(net, &elem->ext)`.
* `deactivate` performs a lookup by key and, if found, does the XOR and returns the
  found `priv`; the caller then `kfree`s the throwaway `elem->priv` and replaces it
  (`__nft_setelem_deactivate:7107-7122`). Returning NULL ⇒ `-ENOENT`.
* `flush` is `deactivate` without the lookup — the element is already in hand
  (`nft_setelem_flush:7935`). Both do exactly one `nft_set_elem_change_active`.
* `remove` unlinks from the backend. It is called (a) at commit of DELSETELEM
  (`nft_trans_elems_remove:7183`), (b) at abort of NEWSETELEM
  (`nft_trans_elems_new_abort:7797`, **skipped if `abort_skip_removal`**), (c) from
  GC (`nft_trans_gc_setelem_remove:10480`). It is **never** called for catch-all
  elements — `nft_setelem_remove` (`:7158`) routes those to
  `nft_setelem_catchall_remove`.
* `walk` must honour `iter->type` (`enum nft_iter_type`, `nf_tables.h:321-326`):
  `NFT_ITER_READ` (RCU, dumps), `NFT_ITER_UPDATE` (commit_mutex held, operate on the live
  or already-cloned structure), `NFT_ITER_UPDATE_CLONE` (commit_mutex held, **must
  materialise the clone first**). Unknown type ⇒ `iter->err = -EINVAL` +
  `DEBUG_NET_WARN_ON_ONCE`.
* `commit`/`abort` are optional and are driven from `nft_set_commit_update` (`:10863`)
  and `nft_set_abort_update` (`:11280`) over `nftables_pernet.set_update_list`. A set gets
  onto that list only via `nft_trans_commit_list_add_elem` (`:604`). `commit` is skipped
  for `set->dead` sets (`:10894`).
* `abort_skip_removal` (`:512`) — set only by pipapo (`nft_set_pipapo.c:2437`, `:2462`) —
  tells the abort path not to call `remove`, because the whole clone is thrown away.
* `ksize`/`usize` (rbtree only) translate between userspace element counts and kernel
  element counts (rbtree stores each range as two elements). `adjust_maxsize` adds slack
  for the all-zero no-match element.
* `elemsize` is the offset of `ext` within the backend element, required for
  `nft_set_elem_ext()`.

### 4.4 `nft_set_elem_*` helpers

| helper | line | contract |
|---|---|---|
| `nft_set_elem_init(set, tmpl, key, key_end, data, timeout, expiration, gfp)` | `:6785` | allocates `elemsize + tmpl->len`, `nft_set_ext_init`, bounded `memcpy` of each present extension (`nft_set_ext_memcpy:6774` → `nft_set_ext_check:6764`), and sets `timeout`/`expiration = get_jiffies_64() + (expiration ?: timeout)`. Returns `ERR_PTR(-EINVAL)` on any extension-length mismatch. |
| `nft_set_elem_expr_alloc` | `:6737` | builds a template expression; enforces the `NFT_EXPR_GC` rule above |
| `nft_set_elem_expr_destroy` | `:6844` | iterates `nft_setelem_expr_foreach`, calls `destroy_clone` (+ `module_put`) if present else `nf_tables_expr_destroy` |
| `nft_set_elem_destroy` | `:6874` | **drops** key/data/objref refs (§3.6) |
| `nf_tables_set_elem_destroy` | `:6903` | **does not** drop refs |
| `nft_setelem_data_activate` / `_deactivate` | `:7751` / `:7763` | the *only* legal way to take/release the element's outgoing edges (verdict-chain via `nft_data_hold`/`nft_data_release`, objref via `nft_use_inc_restore`/`nft_use_dec`) |

---

## 5. Set backends

### 5.1 `nft_set_rhash` / `nft_set_hash` / `nft_set_hash_fast` — `net/netfilter/nft_set_hash.c`

Three types share the file:
* `nft_set_rhash_type` (`:844`), features `MAP|OBJECT|TIMEOUT|EVAL` — the only backend with
  `->update` and `->delete` (packet-path insertion for `dynset`) and the only one with an
  **asynchronous** GC worker.
* `nft_set_hash_type` (`:867`) and `nft_set_hash_fast_type` (`:886`), features `MAP|OBJECT`
  — a fixed-bucket chained hash, no timeouts, no GC.

Extra internal state (rhash):
* `struct nft_rhash_elem` adds `node` (rhashtable), `walk_node` (llist), `wq_gc_seq`.
* `priv->wq_gc_seq` — a per-set GC-run counter. Because `rhashtable_walk_next` is
  unstable, each element records the GC run in which it was already queued; elements whose
  `he->wq_gc_seq == priv->wq_gc_seq` are skipped (`:455-461`). "Elements never collected
  use a zero gc worker sequence number", and the counter skips 0 on wrap (`:434-436`).
* `set->in_update_walk` (`nf_tables.h:595`) — set around the callback loop in
  `nft_rhash_walk_update` (`nft_set_hash.c:356`, `:369`). Re-entering a walk returns
  `-EMLINK` (`:313-322`); the comment names the trigger: *"bogus rulesets during ruleset
  validation when a verdict map causes a jump back to the same map."*
* `nft_rhash_walk` for UPDATE/UPDATE_CLONE builds an llist **snapshot** under RCU so the
  `iter->fn` may sleep, and `WARN_ON_ONCE(iter->skip != 0)` (`:379`) because skip is only
  meaningful for READ dumps.
* `nft_rhash_delete` (`:247`) is the packet-path delete: it looks up with
  `NFT_GENMASK_ANY` and only sets the DEAD bit — it never unlinks.

**Historical divergence.** This is the backend where the generic protocol has been
retrofitted most often: the `wq_gc_seq` annotation, the `nft_set_gc_is_pending()` bail-out
(`:427`, using `refcount_read(&s->refs) != 1`, `nf_tables.h:634`), the `gc_seq` re-check
inside the walk (`:449`), and the llist snapshot walk all exist to paper over the fact that
rhashtable iteration is neither stable nor sleepable while the rest of nf_tables assumes a
mutex-protected, stable, sleepable walk.

### 5.2 `nft_set_rbtree` — `net/netfilter/nft_set_rbtree.c`

Features `INTERVAL|MAP|OBJECT|TIMEOUT` (`:1180`). In this tree it is a **dual
representation**:

```c
struct nft_rbtree {
        struct rb_root       root;          /* control-plane authority           */
        rwlock_t             lock;
        struct nft_array __rcu *array;      /* data-plane binary-search blob     */
        struct nft_array     *array_next;   /* staging blob for this transaction */
        unsigned long        start_rbe_cookie;
        unsigned long        last_gc;
        struct list_head     expired;       /* GC staging list                   */
        u64                  last_tstamp;
};
```
`struct nft_rbtree_elem` (`:42`) puts `node` (rb_node) and `list` (list_head) in a **union**
— an element is either in the tree or on the `expired` list, never both.

* `->commit` = `nft_rbtree_commit` (`:1038`): if `!array_next`, nothing to do. Otherwise,
  if `jiffies >= last_gc + gc_interval`, run `nft_rbtree_gc_scan` (`:891`) which walks the
  tree and moves expired start/end pairs to `priv->expired` via `nft_rbtree_gc_elem_move`
  (`:199` — `nft_setelem_data_deactivate` + `rb_erase` + `list_add`). Then the reverse walk
  builds the interval array, `rcu_replace_pointer(priv->array, array_next)`,
  `call_rcu(old)`, and finally `nft_rbtree_gc_queue` (`:931`) which pushes the `expired`
  list into `nft_trans_gc` batches with `nft_trans_gc_queue_sync` + `catchall_sync` +
  `queue_sync_done`.
* `->abort` = `nft_rbtree_abort` (`:1119`): frees `array_next`, sets it NULL. It does
  **not** touch the rbtree — element-level undo is the generic path's job.
* `->gc_init` = `nft_rbtree_gc_init` (`:1132`) merely stamps `last_gc = jiffies`. There is
  **no workqueue**: rbtree GC is entirely synchronous and piggybacks on `->commit`.
* `start_rbe_cookie` / `nft_rbtree_deactivate_same_interval` (`:748`) is extra
  control-plane state used to decide, when deleting, whether the adjacent end element
  belongs to the same interval.
* `->walk` (`:861`) for `NFT_ITER_UPDATE_CLONE` calls `nft_array_may_resize(set, true)`;
  for `NFT_ITER_UPDATE` it asserts `commit_mutex`; for `NFT_ITER_READ` it takes
  `priv->lock` for reading.

**Divergence.** Historically rbtree ran GC from inside `insert` under the write lock and
freed elements directly, which was the source of several UAFs; the current shape (scan →
stage on `expired` → publish new array → `nft_trans_gc` sync queue) is the reconciliation.
Note that GC only runs when the array is being rebuilt (`!priv->array_next` ⇒ early
return, `:1047`), so a set that receives no structural change never garbage-collects.

### 5.3 `nft_set_pipapo` — `net/netfilter/nft_set_pipapo.{c,h}`

Features `INTERVAL|MAP|OBJECT|TIMEOUT|CONCAT` (`:2419`). Two type instances (scalar and
AVX2, `:2418`/`:2443`) sharing all control-plane ops.

**Clone/match duality.** `struct nft_pipapo` (`nft_set_pipapo.h:27-33`) holds
`struct nft_pipapo_match __rcu *match` (what the packet path reads) and
`struct nft_pipapo_match *clone` (what the control plane mutates).
`pipapo_maybe_clone(set)` (`:1262`) lazily creates `clone` from `match` on the first
mutating operation of a transaction.

**Clone state machine** — `enum nft_pipapo_clone_state` (`nft_set_pipapo.h:134-138`),
stored as `m->state:8` (`:151`):

| state | set by | meaning |
|---|---|---|
| `NFT_PIPAPO_CLONE_NEW` | `pipapo_clone` (`nft_set_pipapo.c:1499`) | freshly cloned, no mutation applied yet |
| `NFT_PIPAPO_CLONE_MOD` | end of `nft_pipapo_insert` (`:1403`) | at least one change applied; transaction records now point into this clone |
| `NFT_PIPAPO_CLONE_ERR` | `nft_pipapo_insert` abort path (`:1420`) | a mutation failed *after* earlier successful ones; the clone is poisoned |

Transition logic, verbatim (`:1405-1421`):
```c
abort:
        DEBUG_NET_WARN_ON_ONCE(m->state == NFT_PIPAPO_CLONE_ERR);
        /* Two rollback cases:
         * 1) no previous changes.  nft_pipapo_abort is not
         * guaranteed to be invoked (there might be no further
         * add/delete requests coming after this).
         * 2) we had previous changes: there are transaction
         * records pointing to this set.  Leave the rollback to
         * the transaction handling.
         */
        if (m->state == NFT_PIPAPO_CLONE_NEW)
                nft_pipapo_abort(set); /* releases m */
        else
                m->state = NFT_PIPAPO_CLONE_ERR;
```
Both `nft_pipapo_insert` (`:1301`) and `nft_pipapo_deactivate` (`:1923`) refuse to operate
when `!m || m->state == NFT_PIPAPO_CLONE_ERR` (returning `-ENOMEM` / `NULL`).

* `->commit` = `nft_pipapo_commit` (`:1854`): if no clone, return. Optionally
  `pipapo_gc_scan(set, priv->clone)`; `rcu_replace_pointer(priv->match, priv->clone)`;
  `priv->clone = NULL`; `call_rcu(old, pipapo_reclaim_match)`; `pipapo_gc_queue(set)`.
* `->abort` = `nft_pipapo_abort` (`:1875`): `pipapo_free_match(priv->clone); clone = NULL;`
* `abort_skip_removal = true` — the generic abort path must **not** call `->remove`,
  since the entire clone is discarded.
* `->walk` (`:2195`): UPDATE_CLONE ⇒ `pipapo_maybe_clone`; UPDATE ⇒ `clone ?: match`;
  READ ⇒ `rcu_dereference(match)` under `rcu_read_lock`.
* `->remove` (`:2089`) operates on `priv->clone` **unconditionally** (`m = priv->clone`)
  and ends with `WARN_ON_ONCE(1)` if the element was not found (`:2142`).
* `->gc_init` (`:2411`) only stamps `priv->last_gc`; like rbtree, GC is synchronous and
  commit-driven. `priv->gc_head` is a list of pre-allocated `nft_trans_gc` batches
  populated by `pipapo_gc_scan` (`:1723`) and drained by `pipapo_gc_queue` (`:1793`).

**Divergence.** Pipapo is the backend where `insert`/`activate` and `remove` genuinely
cannot be given commit semantics — the kernel says so explicitly in the
`nft_pipapo_activate` comment (`:1891-1895`): *"Both `nft_pipapo_insert()` and
`nft_pipapo_activate()` are called once for each element, hence we can't purpose either one
as a real commit operation."* The `->commit`/`->abort` hooks were added precisely to give
it a real commit point. The `CLONE_NEW`/`MOD`/`ERR` tri-state exists because a mid-batch
allocation failure has two different correct recoveries depending on whether transaction
records already reference the clone.

### 5.4 `nft_set_bitmap` — `net/netfilter/nft_set_bitmap.c`

`features` is **unset** (i.e. 0, `:305-306`) — it matches only sets with no feature flags
at all, given `nft_set_ops_candidate` (`nf_tables_api.c:4667`):
`(flags & type->features) == (flags & NFT_SET_FEATURES)` where
`NFT_SET_FEATURES = INTERVAL|MAP|TIMEOUT|OBJECT|EVAL` (`:4663-4665`). `nft_bitmap_estimate` further
requires `klen <= 2` and `!desc->expr` (`:293-296`).

Extra internal state: the bitmap encodes a **second copy** of the per-element genmask,
two bits per key value, documented at `:21-45`:
```
11 = active in current gen (and stays active next)
00 = inactive in current gen (and stays inactive)
01 = inactive now, active next   (inserted, commit pending)
10 = active now, inactive next   (deactivated, commit pending)
```
`nft_bitmap_insert` sets `01` (`:150`), `activate` sets `11` (`:181`), `flush`/`deactivate`
set `10` (`:196`, `:216`), `remove` sets `00` (`:166`). The element list
(`priv->list` of `nft_bitmap_elem`) carries the canonical `ext->genmask` in parallel.

**Divergence risk.** Bitmap maintains *two* redundant encodings of the same generation
state and keeps them in sync by hand. `nft_bitmap_lookup` consults only the bitmap;
`nft_bitmap_get`/`nft_bitmap_elem_find` consult only `ext->genmask`. Any model of this
backend must represent both and assert their agreement — divergence between them is
exactly the bug class this backend can exhibit. It has no `->commit`/`->abort` and no GC.

---

## 6. Garbage collection

### 6.1 `gc_seq`

`nftables_pernet.gc_seq` (`nf_tables.h:1954`), manipulated only by:
```c
static unsigned int nft_gc_seq_begin(struct nftables_pernet *nft_net)   /* :10901 */
{ unsigned int gc_seq = READ_ONCE(nft_net->gc_seq);
  WRITE_ONCE(nft_net->gc_seq, ++gc_seq);   /* becomes ODD == "busy"  */
  return gc_seq; }

static void nft_gc_seq_end(struct nftables_pernet *nft_net, unsigned int gc_seq) /* :10912 */
{ WRITE_ONCE(nft_net->gc_seq, ++gc_seq); } /* becomes EVEN == "idle" */
```
Call sites: `nf_tables_commit` `:11022` / `:11219`, and `nf_tables_abort` `:11499` / `:11501`.
So **every** transaction — committed or aborted — bumps `gc_seq` by exactly 2.

An async GC batch records the `gc_seq` it was created under (`nft_trans_gc_alloc`,
`:10577`) and `nft_trans_gc_work_done` (`:10512`) refuses to apply it if
`READ_ONCE(nft_net->gc_seq) != trans->seq || trans->set->dead` (`:10526`).
The async collector also re-checks mid-walk (`nft_set_hash.c:449`).

### 6.2 The `nft_trans_gc` API (`nf_tables.h:1862-1919`, impl `nf_tables_api.c:10472-10702`)

| function | line | semantics |
|---|---|---|
| `nft_trans_gc_alloc(set, gc_seq, gfp)` | `:10559` | `maybe_get_net` + `refcount_inc(&set->refs)`; batch of up to `NFT_TRANS_GC_BATCHCOUNT = 256` (`nf_tables.h:1860`) |
| `nft_trans_gc_elem_add(trans, priv)` | `:10582` | `trans->priv[trans->count++] = priv` — **no bounds check**; callers must have checked `nft_trans_gc_space()` (`nf_tables.h:1872`) |
| `nft_trans_gc_queue_async(gc, gc_seq, gfp)` | `:10596` | if full, hand the batch to the worker and allocate a fresh one |
| `nft_trans_gc_queue_async_done(gc)` | `:10610` | empty ⇒ destroy; else queue |
| `nft_trans_gc_queue_sync(gc, gfp)` | `:10620` | `WARN_ON_ONCE(!lockdep_commit_lock_is_held(gc->net))`; if full, `call_rcu(nft_trans_gc_trans_free)` directly and allocate a fresh batch with `gc_seq = 0` |
| `nft_trans_gc_queue_sync_done(trans)` | `:10636` | asserts commit lock; empty ⇒ destroy; else `call_rcu` |
| `nft_trans_gc_catchall_async(gc, gc_seq)` | `:10648` | RCU walk of `set->catchall_list`; for each expired element, set DEAD (unless already) and add |
| `nft_trans_gc_catchall_sync(gc)` | `:10675` | asserts commit lock; uses `__nft_set_elem_expired(ext, nft_net_tstamp)`; does `nft_setelem_data_deactivate` + `nft_setelem_catchall_destroy` **immediately**, then adds the element to the batch |
| `nft_trans_gc_destroy(trans)` | `:10484` | `nft_set_put` + `put_net` + `kfree` — used when the batch is discarded without freeing elements |

**Async path** (`nft_trans_gc_queue_work` → `trans_gc_work` → `nft_trans_gc_work`, `:10540`):
for each batch, `nft_trans_gc_work_done` takes `commit_mutex`, re-validates `gc_seq` and
`!set->dead`, then `nft_trans_gc_setelem_remove` (`:10472`) does, per element,
`nft_setelem_data_deactivate` + `nft_setelem_remove`; releases the mutex; then
`call_rcu(nft_trans_gc_trans_free)`. `nft_trans_gc_trans_free` (`:10491`) does
`atomic_dec(&set->nelems)` for non-catch-all elements and `nf_tables_set_elem_destroy`
(the **non**-reference-dropping variant, correct because `data_deactivate` already ran),
then `nft_trans_gc_destroy`.
If `work_done` returns false the batch is destroyed **without freeing the elements** —
they stay in the set, marked DEAD, to be re-collected next round.

**Sync path**: `nft_trans_gc_queue_sync*` skips `nft_trans_gc_work_done` entirely (the
caller already holds `commit_mutex` and has already unlinked the elements), going straight
to `call_rcu(nft_trans_gc_trans_free)`.

### 6.3 Per-backend GC

| backend | kind | driver | entry points |
|---|---|---|---|
| rhash | **async** | `INIT_DEFERRABLE_WORK(&priv->gc_work, nft_rhash_gc)` (`nft_set_hash.c:530`), armed by `nft_rhash_gc_init` (`:505`) every `nft_set_gc_interval(set)` (`nf_tables.h:653`: `gc_int ? msecs_to_jiffies(gc_int) : HZ`) | `nft_trans_gc_queue_async`, `nft_trans_gc_catchall_async`, `nft_trans_gc_queue_async_done` |
| hash / hash_fast | none | — | — |
| rbtree | **sync**, commit-driven | `nft_rbtree_commit` → `nft_rbtree_gc_scan` (`:891`) + `nft_rbtree_gc_queue` (`:931`) | `nft_trans_gc_queue_sync`, `nft_trans_gc_catchall_sync`, `nft_trans_gc_queue_sync_done` |
| pipapo | **sync**, commit-driven | `nft_pipapo_commit` → `pipapo_gc_scan` (`:1710`) + `pipapo_gc_queue` (`:1779`) | same three |
| bitmap | none | — | — |

Sync collectors do **not** set the DEAD bit — `pipapo_gc_scan` says so explicitly
(`:1748-1750`): *"synchronous gc never fails, there is no need to set on
`NFT_SET_ELEM_DEAD_BIT`."*

### 6.4 Expiry and the transaction timestamp

```c
static inline bool __nft_set_elem_expired(const struct nft_set_ext *ext, u64 tstamp)  /* :838 */
{
        if (!nft_set_ext_exists(ext, NFT_SET_EXT_TIMEOUT) ||
            READ_ONCE(nft_set_ext_timeout(ext)->timeout) == 0)
                return false;
        return time_after_eq64(tstamp, READ_ONCE(nft_set_ext_timeout(ext)->expiration));
}
static inline bool nft_set_elem_expired(const struct nft_set_ext *ext)  /* :848 */
{ return __nft_set_elem_expired(ext, get_jiffies_64()); }
```
`nft_net_tstamp(net)` (`nf_tables.h:1966`) returns `nft_pernet(net)->tstamp`, which is
stamped **once per batch** in `nf_tables_valid_genid` (`:11531`). Control-plane code uses
`__nft_set_elem_expired(ext, nft_net_tstamp(net))` so that a whole batch sees a single,
frozen notion of "now"; the packet path and async GC use `nft_set_elem_expired` (live
jiffies). A model must treat these as two distinct clocks: expiry decisions made inside a
transaction are stable, expiry decisions in the data plane are not.

A `timeout` of 0 means "never expires" even when the TIMEOUT extension is present.

### 6.5 Catch-all handling

| function | line | note |
|---|---|---|
| `nft_set_catchall_lookup` | `:6969` | data plane; requires active-cur **and** not expired **and** not dead |
| `nft_setelem_catchall_get` | `:6497` | control plane GET; active-cur and not expired |
| `nft_setelem_catchall_insert` | `:6987` | `-EEXIST` if an active-next catch-all already exists; else `kmalloc` + `list_add_tail_rcu` |
| `nft_setelem_catchall_deactivate` | `:7086` | finds the active-next one, **frees the caller's throwaway `elem->priv`**, and XORs |
| `nft_setelem_catchall_remove` / `_destroy` | `:7144` / `:7138` | `list_del_rcu` + `kfree_rcu` |
| `nft_set_catchall_destroy` | `:5741` | set teardown |
| `nft_map_catchall_deactivate` / `_activate` | `:859` / `:5957` | map-element reference juggling |
| `nft_set_catchall_flush` / `__nft_set_catchall_flush` | `:7964` / `:7947` | note `__nft_set_catchall_flush` does **not** XOR; the caller does, at `:7981` |
| `nft_set_catchall_bind_check` | `:5859` | verdict validation on bind |
| `nft_set_catchall_validate` | `:4285` | loop detection |
| `nft_trans_gc_catchall_async` / `_sync` | `:10648` / `:10675` | GC |

Catch-alls are excluded from `nelems`, from `ndeact`, from backend `insert`/`remove`, and
from `abort_skip_removal` (a pipapo catch-all **is** removed on abort, `:7796`).

---

## 7. The enumerable action alphabet

### 7.1 Batch vs standalone (from `nf_tables_cb`, `:9935-10126`, and `nfnetlink.c:491`)

**`NFNL_CB_BATCH` (must be inside `NFNL_MSG_BATCH_BEGIN … BATCH_END`; rejected with
`-EINVAL` outside, and any non-BATCH op inside a batch is also `-EINVAL`):**
NEWTABLE, DELTABLE, DESTROYTABLE, NEWCHAIN, DELCHAIN, DESTROYCHAIN, NEWRULE, DELRULE,
DESTROYRULE, NEWSET, DELSET, DESTROYSET, NEWSETELEM, DELSETELEM, DESTROYSETELEM,
NEWOBJ, DELOBJ, DESTROYOBJ, NEWFLOWTABLE, DELFLOWTABLE, DESTROYFLOWTABLE. **(21)**

**`NFNL_CB_RCU` (standalone only; run under `rcu_read_lock`, no commit mutex, no
transaction):** GETTABLE, GETCHAIN, GETRULE, GETRULE_RESET, GETSET, GETSETELEM,
GETSETELEM_RESET, GETOBJ, GETOBJ_RESET, GETFLOWTABLE, GETGEN. **(11)**

**Never a request:** NEWGEN and TRACE are event-only (no callback entry).
`NFT_MSG_MAX = 34`.

### 7.2 Proposed action alphabet (85 distinguishable batch actions)

Batch actions (the model's real alphabet; `†` marks a variant that changes lifetime
behaviour, not just attributes):

| # | action | distinguishing variant | code evidence |
|---|---|---|---|
| 1 | `NEWTABLE.create` | plain | `:1576` |
| 2 | `NEWTABLE.create_owner` † | `NFT_TABLE_F_OWNER` — table survives only while the socket lives; `nft_rcv_nl_event` (`:12096`) tears it down | `nf_tables.h:1329` |
| 3 | `NEWTABLE.create_persist` † | `NFT_TABLE_F_PERSIST` — orphan-able | `nf_tables.h:1334` |
| 4 | `NEWTABLE.update_dormant_on` † | sets `NFT_TABLE_F_DORMANT`, unregisters all base-chain hooks at commit | `:1466-1470`, `:11040` |
| 5 | `NEWTABLE.update_dormant_off` † | registers hooks **in the prepare phase** (`nf_tables_table_enable`, `:1475`) — can fail | `:1471-1481` |
| 6 | `NEWTABLE.update_claim_owner` † | orphan → owned | `:1483-1488` |
| 7 | `DELTABLE` | recursive flush (`nft_flush_table`, `:1676`) | `:1780` |
| 8 | `DESTROYTABLE` † | same but `-ENOENT` is success | `:1780` |
| 9 | `NEWCHAIN.base` † | `NFTA_CHAIN_HOOK` present ⇒ `nft_base_chain`, registers hooks | `:2763-2803` |
| 10 | `NEWCHAIN.base_netdev` † | family NETDEV or INET+INGRESS ⇒ `hook_list` of `nft_hook` | `nf_tables.h:1340`, `:2521` |
| 11 | `NEWCHAIN.base_hw_offload` † | `NFT_CHAIN_HW_OFFLOAD`; every rule also builds an `nft_flow_rule` | `:4474` |
| 12 | `NEWCHAIN.regular` | no hook, no BINDING | `:2804-2815` |
| 13 | `NEWCHAIN.binding_named` † | `NFT_CHAIN_BINDING` + name | `:2822` |
| 14 | `NEWCHAIN.binding_anon` † | `NFT_CHAIN_BINDING`, no name ⇒ `__chain<N>` | `:2825-2832` |
| 15 | `NEWCHAIN.with_chain_id` † | `NFTA_CHAIN_ID` ⇒ referenceable by `NFTA_VERDICT_CHAIN_ID` later in the same batch | `:670-673`, `:3094` |
| 16 | `NEWCHAIN.update_rename` | `NFTA_CHAIN_NAME` on existing chain | `:10178-10187` |
| 17 | `NEWCHAIN.update_policy` † | deferred if `NF_DROP` | `:10159-10171` |
| 18 | `NEWCHAIN.update_counters` | stats replace | `:2333` |
| 19 | `NEWCHAIN.update_add_hooks` † | netdev base chain, add devices | `:2896` |
| 20 | `DELCHAIN` † | recursive rule delete then `nft_delchain`; `-EBUSY` if `use > 0` after | `:3294-3376` |
| 21 | `DELCHAIN.nonrec` † | `NLM_F_NONREC` ⇒ `-EBUSY` if `use > 0` up front | `:3352-3354` |
| 22 | `DELCHAIN.hooks_only` † | `NFTA_CHAIN_HOOK` present ⇒ `nft_delchain_hook` | `:3239` |
| 23 | `DESTROYCHAIN` † | `-ENOENT` is success; `NFTA_CHAIN_HOOK` rejected | `:3326`, `:3340` |
| 24 | `NEWRULE.plain` | no lifetime edges | `:4315` |
| 25 | `NEWRULE.imm_verdict_chain` † | `nft_immediate` JUMP/GOTO to a regular chain ⇒ `chain->use++` | `nft_immediate.c:79` |
| 26 | `NEWRULE.imm_verdict_binding` † | JUMP/GOTO to a `NFT_CHAIN_BINDING` chain ⇒ `bound = true`, chain ownership transfers | `:291-309` |
| 27 | `NEWRULE.imm_verdict_by_chain_id` † | `NFTA_VERDICT_CHAIN_ID` ⇒ intra-batch reference | `:11799` |
| 28 | `NEWRULE.lookup_set` † | binds a named set | `nft_lookup.c:191` |
| 29 | `NEWRULE.lookup_anon_set` † | binds an anonymous set created earlier in the batch by `NFTA_SET_ID` | `:4812`, `:225` |
| 30 | `NEWRULE.lookup_map_dreg` † | `NFTA_LOOKUP_DREG` ⇒ `binding->flags = NFT_SET_MAP`, triggers element verdict validation on bind | `nft_lookup.c:164-190`, `:5894` |
| 31 | `NEWRULE.dynset` † | binds a set **and** can insert elements from the packet path | `nft_dynset.c:333` |
| 32 | `NEWRULE.objref_imm` † | `obj->use++` | `nft_objref.c:73` |
| 33 | `NEWRULE.objref_map` † | binds an `NFT_SET_OBJECT` set | `nft_objref.c:181` |
| 34 | `NEWRULE.flow_offload` † | `flowtable->use++` | `nft_flow_offload.c:172` |
| 35 | `NEWRULE.append` | `NLM_F_APPEND` set | `:4510-4514` |
| 36 | `NEWRULE.prepend` | `NLM_F_APPEND` clear | `:4516-4520` |
| 37 | `NEWRULE.at_position` † | `NFTA_RULE_POSITION` (handle) or `NFTA_RULE_POSITION_ID` (intra-batch) | `:4390-4403` |
| 38 | `NEWRULE.replace` † | `NLM_F_REPLACE` + handle ⇒ implicit `nft_delrule` of the old rule in the same trans | `:4487-4502` |
| 39 | `NEWRULE.with_rule_id` † | `NFTA_RULE_ID` ⇒ referenceable as POSITION_ID | `:742-745`, `:4553` |
| 40 | `DELRULE.by_handle` | `NFTA_RULE_HANDLE` | `:4609` |
| 41 | `DELRULE.by_rule_id` † | `NFTA_RULE_ID` ⇒ deletes a rule **added earlier in the same batch** (`nft_rule_lookup_byid`, `:4553`) | `:4621` |
| 42 | `DELRULE.by_chain` † | chain given, no handle/id ⇒ `nft_delrule_by_chain` (`:783`), deletes every active rule of that chain | `:4629` |
| 43 | `DELRULE.all_chains` † | no `NFTA_RULE_CHAIN` at all ⇒ loops every active, non-binding chain of the table | `:4632-4642` |
| 44 | `DESTROYRULE` † | `-ENOENT` on the handle lookup is success (`:4612-4614`) | |
| 45 | `NEWSET.named` | | `:5436` |
| 46 | `NEWSET.anonymous` † | `NFT_SET_ANONYMOUS`: must be bound in the same batch or commit fails (`:10943-10947`); cannot be re-declared (`:5611`); cannot take DELSETELEM (`:8032`) | |
| 47 | `NEWSET.timeout` † | `NFT_SET_TIMEOUT` ⇒ TIMEOUT extension on every element, GC eligible | `:7435` |
| 48 | `NEWSET.gc_interval` † | `NFTA_SET_GC_INTERVAL` | `:5546` |
| 49 | `NEWSET.map` † | `NFT_SET_MAP` + `NFTA_SET_DATA_TYPE` | `:5500-5518` |
| 50 | `NEWSET.map_verdict` † | `dtype == NFT_DATA_VERDICT` ⇒ elements hold chain references | `:5509-5516` |
| 51 | `NEWSET.objmap` † | `NFT_SET_OBJECT` + `NFTA_SET_OBJ_TYPE` ⇒ elements hold object references | `:5520-5531` |
| 52 | `NEWSET.interval` † | `NFT_SET_INTERVAL` ⇒ rbtree/pipapo | |
| 53 | `NEWSET.concat` † | `NFT_SET_CONCAT` + `NFTA_SET_DESC_CONCAT` with `field_count > 1` ⇒ pipapo | `:5573-5581` |
| 54 | `NEWSET.constant` † | `NFT_SET_CONSTANT` ⇒ NEWSETELEM/DELSETELEM refused once bound (`:7695`, `:8035`) | |
| 55 | `NEWSET.eval` † | `NFT_SET_EVAL` ⇒ rhash only, dynset-writable | |
| 56 | `NEWSET.with_exprs` † | `NFTA_SET_EXPR`/`NFTA_SET_EXPRESSIONS` ⇒ per-element stateful expressions, needs `clone` | `:5346` |
| 57 | `NEWSET.update` † | existing set + no `NLM_F_EXCL` ⇒ only `timeout`/`gc_int`/`size` change, `nft_set_is_same` must hold | `:5601-5633`, `:5399` |
| 58 | `DELSET` | `-EBUSY` if `set->use` | `:5814` |
| 59 | `DELSET.nonrec` † | `NLM_F_NONREC` + `nelems > 0` ⇒ `-EBUSY` | `:5815-5816` |
| 60 | `DESTROYSET` † | `-ENOENT` is success | `:5807-5809` |
| 61 | `NEWSETELEM.plain` | key only | `:7245` |
| 62 | `NEWSETELEM.data_value` † | `NFTA_SET_ELEM_DATA` on a MAP set | `:7472` |
| 63 | `NEWSETELEM.data_verdict` † | verdict data ⇒ `chain->use++`, triggers `NFT_VALIDATE_NEED` for JUMP/GOTO | `:7496-7500` |
| 64 | `NEWSETELEM.objref` † | `NFTA_SET_ELEM_OBJREF` ⇒ `obj->use++` | `:7461` |
| 65 | `NEWSETELEM.catchall` † | `NFT_SET_ELEM_CATCHALL` flag, no key | `:7280-7282` |
| 66 | `NEWSETELEM.interval_end` † | `NFT_SET_ELEM_INTERVAL_END`, forbids data/objref/timeout/expr/key_end | `:7311-7320` |
| 67 | `NEWSETELEM.range` † | `NFTA_SET_ELEM_KEY_END` (needs CONCAT+INTERVAL, `:7205`) | |
| 68 | `NEWSETELEM.timeout` † | per-element timeout | `:7323` |
| 69 | `NEWSETELEM.expiration` † | needs `timeout != 0` and `expiration <= timeout` | `:7336-7349` |
| 70 | `NEWSETELEM.with_exprs` † | element-local expressions (must match set template ops) | `:7351-7404` |
| 71 | `NEWSETELEM.update_existing` † | duplicate key without `NLM_F_EXCL` and set has TIMEOUT ⇒ **update-only trans** (`elems[i].update != NULL`) | `:7585-7617` |
| 72 | `NEWSETELEM.by_set_id` † | `NFTA_SET_ELEM_LIST_SET_ID` ⇒ intra-batch set reference | `:4832` |
| 73 | `DELSETELEM.by_key` | | `:7825` |
| 74 | `DELSETELEM.catchall` † | | `:7130` |
| 75 | `DELSETELEM.flush_all` † | no `NFTA_SET_ELEM_LIST_ELEMENTS` ⇒ `nft_set_flush` with `NFT_ITER_UPDATE_CLONE` | `:8040-8041` |
| 76 | `DESTROYSETELEM` † | `-ENOENT` per element is skipped | `:8045-8047` |
| 77 | `NEWOBJ.create` | | `:8298` |
| 78 | `NEWOBJ.update` † | existing + `obj->ops->update` ⇒ `nft_trans_obj.newobj`; without `update` op it is a silent no-op (`:8340-8341`) | `:8263` |
| 79 | `DELOBJ` | `-EBUSY` if `obj->use > 0` (`:8710-8713`) | `:8669` |
| 80 | `DESTROYOBJ` † | same, `-ENOENT` tolerated (`:8703-8705`) | `:8669` |
| 81 | `NEWFLOWTABLE.create` | | `:9205` |
| 82 | `NEWFLOWTABLE.update_add_devs` † | `nft_flowtable_update` (`:9113`) | |
| 83 | `DELFLOWTABLE` | `-EBUSY` if `flowtable->use > 0` (`:9448-9451`) | `:9401` |
| 84 | `DESTROYFLOWTABLE` † | same, `-ENOENT` tolerated (`:9435-9437`) | `:9401` |
| 85 | `DELFLOWTABLE.hooks_only` † | `NFTA_FLOWTABLE_HOOK` present ⇒ `nft_delflowtable_hook` (`:9349`), checked **before** the `use` test so it succeeds on an in-use flowtable | `:9445-9446` |

Non-batch (standalone) probes useful as model observations, not state changes:
`GETGEN` (returns `base_seq` — the model's commit counter), `GETTABLE/CHAIN/RULE/SET/
SETELEM/OBJ/FLOWTABLE` (± `NLM_F_DUMP`), and the three **mutating** reads
`GETRULE_RESET`, `GETSETELEM_RESET`, `GETOBJ_RESET` which zero stateful counters via
`dump(..., reset=true)` **without the commit mutex** (`nfnetlink.c:287-290`).

### 7.3 Up-front rejections the model may prune on

Set flags (`nf_tables_newset:5479-5496`):
* unknown flag bits → `-EOPNOTSUPP`
* `MAP | OBJECT` together → `-EOPNOTSUPP`
* `EVAL | OBJECT` together → `-EOPNOTSUPP`
* `ANONYMOUS | TIMEOUT` **without** `EVAL` → `-EOPNOTSUPP`
* `CONSTANT | TIMEOUT` → `-EOPNOTSUPP`
* `NFTA_SET_TIMEOUT` or `NFTA_SET_GC_INTERVAL` with `ANONYMOUS` → `-EOPNOTSUPP` (`:5538`, `:5550`)
* `NFTA_SET_TIMEOUT`/`GC_INTERVAL` without `NFT_SET_TIMEOUT` → `-EINVAL`
* `NFTA_SET_DATA_TYPE` without `MAP`, or `MAP` without it → `-EINVAL`
* `NFTA_SET_OBJ_TYPE` without `OBJECT`, or `OBJECT` without it → `-EINVAL`
* `field_count > 1` without `CONCAT`, or `CONCAT` without `NFTA_SET_DESC` → `-EINVAL`
* `klen == 0 || klen > NFT_DATA_VALUE_MAXLEN` → `-EINVAL`
* existing anonymous set re-declared → `-EOPNOTSUPP` (`:5611`)
* `NLM_F_REPLACE` on a set → `-EOPNOTSUPP` (`:5608`)
* no candidate backend → `-EOPNOTSUPP` (`nft_select_set_ops:4734`)

Chains:
* `NFTA_CHAIN_HOOK` + `NFT_CHAIN_BINDING` → `-EOPNOTSUPP` (`:2770`)
* `NFTA_CHAIN_HOOK` while `table->flags & __NFT_TABLE_F_UPDATE` → `-EINVAL` (`:2767`)
* no hook + `NFT_CHAIN_BASE` → `-EINVAL`; no hook + `NFT_CHAIN_HW_OFFLOAD` → `-EOPNOTSUPP` (`:2805-2808`)
* no name and not BINDING → `-EINVAL` (`:2825`)
* NEWCHAIN on an existing BINDING chain → `-EINVAL` (`:3195`)
* `NFTA_CHAIN_POLICY` on a non-base chain, or on a new chain with no hook → `-EOPNOTSUPP` (`:3162-3172`)
* policy other than `NF_DROP`/`NF_ACCEPT` → `-EINVAL` (`:3180`)
* DELCHAIN on a BINDING chain → `-EOPNOTSUPP` (`:3334`)
* DESTROYCHAIN with `NFTA_CHAIN_HOOK`, or hook-delete on a HW-offload chain → `-EOPNOTSUPP` (`:3340`)
* `nft_delchain_hook` while `__NFT_TABLE_F_UPDATE` → `-EOPNOTSUPP` (`:3251`)

Rules / verdicts:
* NEWRULE on a bound chain → `-EOPNOTSUPP` (`:4365`); DELRULE/DESTROYRULE naming a BINDING chain → `-EOPNOTSUPP` (`:4601-4602`)
* `NLM_F_REPLACE` in a BINDING chain → `-EOPNOTSUPP` (`:4488`)
* neither `NFTA_RULE_CHAIN` nor `NFTA_RULE_CHAIN_ID` → `-EINVAL` (`:4361`)
* no handle and no `NLM_F_CREATE`, or `NLM_F_REPLACE` without handle → `-EINVAL` (`:4385`)
* more than `NFT_RULE_MAXEXPRS = 128` expressions, or `size >= 1<<12` → `-EINVAL`/`-EFBIG` (`:4420`, `:4433`)
* verdict to a base chain → `-EOPNOTSUPP`; to an already-bound chain → `-EINVAL`;
  set-element verdict to any BINDING chain → `-EINVAL` (`:11811-11817`)
* `NF_QUEUE` as an immediate verdict → `-EINVAL` (`:11823-11829`)
* `nf_tables_bind_chain` on a chain whose *containing* chain is itself a binding chain →
  `-EOPNOTSUPP` (`:296`); already-bound target → `-EBUSY` (`:299`)
* jump depth `NFT_JUMP_STACK_SIZE = 16` → `-EMLINK`; jump to base chain from depth > 0 →
  `-ELOOP` (`:4187`, `:4192`)

Set binding / elements:
* binding an anonymous set that already has bindings → `-EBUSY` (`:5891`)
* NEWSETELEM into a bound `CONSTANT` or `ANONYMOUS` set → `-EBUSY` (`:7695`)
* DELSETELEM on an anonymous set → `-EOPNOTSUPP` (`:8032`); on a bound CONSTANT set →
  `-EBUSY` (`:8035`)
* `CATCHALL` together with a key, or neither → `-EINVAL` (`:7280`)
* `NFTA_SET_ELEM_DATA` on a non-MAP set, or missing on a MAP set (unless INTERVAL_END) →
  `-EINVAL` (`:7290-7297`)
* `NFTA_SET_ELEM_OBJREF` on a non-OBJECT set, or missing on one → `-EINVAL` (`:7299-7306`)
* `NFTA_SET_ELEM_KEY_END` unless `CONCAT|INTERVAL` both set; `CATCHALL` + key_end →
  `-EINVAL` (`nft_setelem_valid_key_end:7205`)
* element timeout/expiration on a non-TIMEOUT set → `-EINVAL`; expiration with
  `timeout == 0` → `-EOPNOTSUPP`; `expiration > timeout` → `-ERANGE` (`:7324-7348`)
* element expression count/ops mismatching the set template → `-EOPNOTSUPP`/`-E2BIG`
* set full → `-ENFILE` (returned **after** the element is queued, `:7636`)
* `nft_use_inc` saturation at `UINT_MAX` → `-EMFILE` everywhere
* `NFT_EXPR_GC` element expression on a TIMEOUT set, or on a backend without `gc_init` →
  `-EOPNOTSUPP` (`:6749-6754`)

Tables:
* `NFPROTO_UNSPEC` for DELSET → `-EAFNOSUPPORT` (`:5788`)
* flags outside `NFT_TABLE_F_MASK` → `-EOPNOTSUPP`; dropping OWNER, or claiming OWNER on a
  non-orphan → `-EOPNOTSUPP`; changing PERSIST → `-EOPNOTSUPP` (`:1442-1455`)
* dormant flip while another chain add/del is pending in the same batch → `-EINVAL`
  (`nft_table_pending_update:1412`, `:1458`)

Batch-level:
* any `NFNL_CB_RCU` op inside a batch → `-EINVAL` (`nfnetlink.c:491`)
* `NFNL_MSG_BATCH_BEGIN` twice → batch failure (`nfnetlink.c:464-468`)
* mixed subsystems in one batch → `-EINVAL` (`nfnetlink.c:480`)
* stale `NFNL_BATCH_GENID` → `-ERESTART` (`:11533`)
* anonymous set or binding chain created but never bound → commit returns `-EINVAL`
  (`:10938-10961`)

---

## 8. Known invariants (with assertion sites)

**Reference-count invariants**

1. *A table with live children cannot be freed.*
   `net/netfilter/nf_tables_api.c:1827` — `if (WARN_ON(table->use > 0)) return;` in
   `nf_tables_table_destroy()`.
2. *A chain with live rules or jump references cannot be freed.*
   `nf_tables_api.c:2368` — `if (WARN_ON(chain->use > 0)) return;` in
   `nf_tables_chain_destroy()`.
3. *A set with live bindings cannot be freed.*
   `nf_tables_api.c:5765` — `if (WARN_ON(set->use > 0)) return;` in `nft_set_destroy()`.
   Note all three **leak rather than crash** — they `return` without freeing.
4. *`use` never underflows.*
   `include/net/netfilter/nf_tables.h:1275` —
   `static inline void nft_use_dec(u32 *use) { WARN_ON_ONCE((*use)-- == 0); }`
   (and it still decrements, wrapping to `UINT_MAX`).
5. *`use` saturates rather than wraps on increment.*
   `nf_tables.h:1263-1271` — `nft_use_inc` returns false at `UINT_MAX`; callers map that
   to `-EMFILE`. `nft_use_inc_restore` (`:1279`) asserts the restore always succeeds:
   `WARN_ON_ONCE(!nft_use_inc(use));`

**Chain-binding invariants**

6. *A binding chain is bound at most once.*
   `nf_tables_api.c:299-300` — `if (chain->bound) return -EBUSY;` in `nf_tables_bind_chain`.
7. *A binding chain cannot contain a jump to another binding chain.*
   `nf_tables_api.c:296-297` — `if (nft_chain_binding(ctx->chain)) return -EOPNOTSUPP;`
8. *A bound chain accepts no independent rules.*
   `nf_tables_api.c:4365-4366` — `if (nft_chain_is_bound(chain)) return -EOPNOTSUPP;`
   in `nf_tables_newrule` (`nft_chain_is_bound` = BINDING **and** `bound`, `nf_tables.h:1197`).
9. *A bound chain's transaction records are owned by the binding expression, not by the
   abort path.* `nf_tables_api.c:11351-11354` (NEWCHAIN) and `:11372-11375` (NEWRULE):
   `if (nft_trans_chain_bound(trans)) { nft_trans_destroy(trans); break; }`.
10. *No anonymous set or binding chain may survive a commit unbound.*
    `nf_tables_api.c:10944-10947`, `:10952-10955`:
    `pr_warn_once("nftables ruleset with unbound set\n"); return -EINVAL;`
    and the chain equivalent. An unhandled binding type trips
    `WARN_ONCE(1, "Unhandled bind type %d", trans->msg_type)` (`:10958`).
11. *Chains are always in the name hash while linked.*
    `nf_tables_api.c:10467-10468` —
    `WARN_ON_ONCE(rhltable_remove(&table->chains_ht, &chain->rhlhead, nft_chain_ht_params));`
    in `nft_chain_del`.

**Set / element invariants**

12. *An anonymous set may not have a timeout or a GC interval.*
    `nf_tables_api.c:5491-5493`
    (`(ANONYMOUS|TIMEOUT|EVAL) == (ANONYMOUS|TIMEOUT)` → `-EOPNOTSUPP`), `:5538-5539`,
    `:5550-5551`.
13. *`MAP` and `OBJECT` are mutually exclusive; so are `EVAL` and `OBJECT`.*
    `nf_tables_api.c:5485-5490`.
14. *A `CONSTANT` set may not have a timeout.* `nf_tables_api.c:5494-5496`.
15. *Element transactions carry only NEW/DELSETELEM.*
    `nf_tables_api.c:600-601` —
    `WARN_ON_ONCE(trans->msg_type != NFT_MSG_NEWSETELEM && trans->msg_type != NFT_MSG_DELSETELEM);`
16. *Collapsed element transactions arrive one element at a time.*
    `nf_tables_api.c:513-514` — `if (WARN_ON_ONCE(trans->nelems != 1)) return false;`
    with the comment *"cannot happen, at this time userspace element add requests always
    allocate a new transaction element."*
17. *Removal transactions never carry timeout-update records.*
    `nf_tables_api.c:7175` and `:7197` — `WARN_ON_ONCE(te->elems[i].update);` in
    `nft_trans_elems_remove` and `nft_trans_elems_remove_notify`.
18. *Map walks never fail.*
    `nf_tables_api.c:890` (`nft_map_deactivate`) and `:5983` (`nft_map_activate`) —
    `WARN_ON_ONCE(iter.err);`
19. *`struct nft_set_ext.genmask` is at offset 0* (required for the atomic DEAD bit).
    `include/net/netfilter/nf_tables.h:1639` and `:1647` —
    `BUILD_BUG_ON(offsetof(struct nft_set_ext, genmask) != 0);`
20. *Every backend element starts with `struct nft_elem_priv`.*
    `nft_set_hash.c:521`, `nft_set_rbtree.c:969`, `nft_set_pipapo.c:2291`,
    `nft_set_bitmap.c:271` — `BUILD_BUG_ON(offsetof(struct nft_X_elem, priv) != 0);`
21. *A pipapo `remove` always finds its element.*
    `nft_set_pipapo.c:2142` — `WARN_ON_ONCE(1); /* elem_priv not found */`
22. *A pipapo set has no queued GC batches at destroy time.*
    `nft_set_pipapo.c:2387` — `WARN_ON_ONCE(!list_empty(&priv->gc_head));`
23. *A poisoned pipapo clone is never re-poisoned.*
    `nft_set_pipapo.c:1406` — `DEBUG_NET_WARN_ON_ONCE(m->state == NFT_PIPAPO_CLONE_ERR);`
24. *An `NFT_ITER_UPDATE` rhash walk never skips.*
    `nft_set_hash.c:379` — `WARN_ON_ONCE(iter->skip != 0);`

**Transaction invariants**

25. *The chain blob staging pointer is always consumed.*
    `nf_tables_api.c:2359` — `WARN_ON_ONCE(chain->blob_next);` in
    `nf_tables_chain_free_chain_rules`, with the comment *"should be NULL either via abort
    or via successful commit"*.
26. *Every object update transaction has an `update` op.*
    `nf_tables_api.c:10213` — `if (WARN_ON_ONCE(!obj->ops->update)) return;`
27. *Only one transaction pins the netns.*
    `nf_tables_api.c:10738` — `WARN_ON_ONCE(trans->put_net);`
28. *The commit set list is empty on abort.*
    `nf_tables_api.c:11477` — `WARN_ON_ONCE(!list_empty(&nft_net->commit_set_list));`
29. *Abort drains the commit list completely.*
    `nf_tables_api.c:11510` — `WARN_ON_ONCE(!list_empty(&nft_net->commit_list));`
30. *All notifications are flushed at commit.*
    `nf_tables_api.c:10784` — `WARN_ON_ONCE(!list_empty(&nft_net->notify_list));`
31. *Module autoload cleanup runs on an empty commit list with all requests done.*
    `nf_tables_api.c:10709`, `:10711`.
32. *Every table in the audit list was expected.*
    `nf_tables_api.c:10838` — `WARN_ONCE(1, "table=%s not expected in commit list", table->name);`
33. *Sync GC and rule release run under the commit mutex.*
    `nf_tables_api.c:4142` (`nf_tables_rule_release`), `:6004`
    (`nf_tables_deactivate_set`), `:10624`, `:10638`, `:10683` (the three sync GC entry
    points) — `WARN_ON_ONCE(!lockdep_commit_lock_is_held(...))`.
34. *Netns teardown leaves nothing behind.*
    `nf_tables_api.c:12191-12192` and `:12204-12208` — six `WARN_ON_ONCE(!list_empty(...))`
    over `commit_list`, `commit_set_list`, `tables`, `module_list`, `notify_list`,
    `destroy_list`, `set_update_list`.
35. *Every `nft_trans_*` variant starts with its `nft_trans` (or `nft_trans_binding`).*
    `nf_tables_api.c:12229-12235` — seven `BUILD_BUG_ON(offsetof(...) != 0)`.
36. *Chain lookups are properly protected.*
    `nf_tables_api.c:1899` — `WARN_ON(!rcu_read_lock_held() && !lockdep_commit_lock_is_held(net));`
    and the same for objects at `:8108`.
37. *Validation state never regresses from SKIP straight to DO.*
    `nf_tables_api.c:114` — `WARN_ON_ONCE(new_validate_state == NFT_VALIDATE_DO);`
38. *Chain validation state is only meaningful under a base chain.*
    `nf_tables_api.c:133` and `:4155` — `WARN_ON_ONCE(!nft_is_base_chain(ctx->chain))`.
39. *Register stores are well-formed.* `nf_tables_api.c:11702` —
    `if (WARN_ON_ONCE(len == 0 || reg < 0)) return -EINVAL;`
40. *Unknown `nft_data` types are never released.* `nf_tables_api.c:11974` — `WARN_ON(1)`
    in `nft_data_release`'s default arm.
41. *Bounds on the serialised blob.* `nf_tables_api.c:10336`, `:10343`, `:10351`, `:10365`
    — four `DEBUG_NET_WARN_ON_ONCE(1)` guarding `data > data_boundary` and `size >= 1<<12`.
42. *Jump stack fits in a byte.* `nf_tables_api.c:4186` —
    `BUILD_BUG_ON(NFT_JUMP_STACK_SIZE > 255);` and `:4164`
    `BUILD_BUG_ON(BIT(NF_INET_NUMHOOKS) > U8_MAX);`
43. *The last-rule trailer is at offset 0 of `nft_rule_dp_last`.*
    `nf_tables_api.c:2661` — `BUILD_BUG_ON(offsetof(struct nft_rule_dp_last, end) != 0);`

**Non-asserted but load-bearing invariants** (derived from code, no assertion exists —
these are the ones a model is most useful for):

44. `set->dead` is monotone: it is only ever set to 1 (`:5929`, `:10879`, `:11130`,
    `:11405`) and the field comment says *"set will be freed, never cleared"*
    (`nf_tables.h:572`).
45. An element is in exactly one of: the backend structure, `set->catchall_list`, or an
    `nft_trans_gc` batch. `nft_setelem_is_catchall` (`:7030`) is the discriminator and is
    consulted at every removal/accounting site.
46. `atomic_read(&set->nelems)` counts exactly the non-catch-all elements that have been
    `insert`ed and not yet `remove`d. Incremented at `:7555`, decremented at `:7642`,
    `:7800`, `:7185`, `:10504`.
47. `set->ndeact` ≤ number of elements currently in state DYING. Incremented at `:7119`
    and `:7936`, decremented at `:7186` and `:7821`.
48. A chain's `use` equals (number of active rules) + (number of jump/goto references from
    immediates and map elements) + (1 if bound). `nf_tables_delchain` relies on this
    arithmetic explicitly (`:3356-3373`: `use = chain->use;` … `use--` per deleted rule …
    `if (use > 0) return -EBUSY;`).
49. `refcount_read(&set->refs) == 1` ⟺ no GC batch references the set
    (`nft_set_gc_is_pending`, `nf_tables.h:634`).
50. `gc_seq` is odd exactly while a commit or abort is in progress.

---

## 9. Concurrency surface the model must expose

* **Control plane**: serialised by `nftables_pernet.commit_mutex`. Taken in
  `nf_tables_valid_genid` (`:11530`), released in `nf_tables_commit_release` (`:10748`),
  `nf_tables_abort` (`:11520`), or on genid mismatch (`:11535`).
* **Data plane**: `rcu_read_lock` only. Reads `net->nft.gencursor` (`nf_tables_core.c:259`)
  to pick `blob_gen_0`/`blob_gen_1`, and `net->nft.base_seq` with `smp_load_acquire`
  (`nft_lookup.c:41-50`) to detect a concurrent commit and retry a set lookup
  (`nft_set_do_lookup`, `nft_lookup.c:52-`). The release side is
  `smp_store_release(&net->nft.base_seq, base_seq)` at `nf_tables_api.c:11020`.
* **Async GC worker** (`trans_gc_work`, rhash only) takes `commit_mutex` inside
  `nft_trans_gc_work_done` (`:10519`).
* **Destroy worker** (`destroy_work`) takes no nf_tables lock; it calls
  `synchronize_rcu()` then the destructors.
* **Netdev notifier** (`nf_tables_flowtable_event`, `:9848`) and
  **netlink socket close** (`nft_rcv_nl_event`, `:12096`) both mutate the ruleset
  outside a user batch; the latter does its own `synchronize_rcu()` (`:12134`).

---

## 10. Things I verified as ABSENT, and things I could not determine

**Verified absent in this tree (do not model them):**
* `nft_expr_ops.reduce`, `nft_reg_track`, `NFT_REDUCE_READONLY` — 
  `grep -rn "reduce\|REDUCE" net/netfilter/nf_tables_api.c include/net/netfilter/nf_tables.h include/net/netfilter/nf_tables_core.h` returns **nothing**. The register-tracking /
  expression-reduction pass that existed in 6.x is gone.
* `nft_commit_wait()` — `grep -rn "nft_commit_wait" net/ include/` returns nothing.
* `struct nft_expr_ops.select_ops` — does not exist; `select_ops`/`release_ops` live on
  `struct nft_expr_type` (`nf_tables.h:899-901`) and `nft_object_type` (`:1424`).
* `nft_set_ops.walk` has no `NFT_ITER_UNSPEC` handler — `NFT_ITER_UNSPEC` exists only "to
  catch errors" (`nf_tables.h:316`) and every backend maps it to `-EINVAL`.

**Could not determine from this tree alone (flagged, not guessed):**
* *When* each of the three deltas above landed. The clone is `--depth 1`, so
  `git log` is unavailable; I can only state that the code is absent/present at
  `704340f1cd0d`. Anyone needing the introducing commit must fetch more history.
* Whether `nf_tables_commit`'s early `return -EINVAL` on an unbound set/chain
  (`:10946`, `:10954`) is reached with `commit_mutex` still held **by design** or by
  accident. The code path is: `nf_tables_commit` returns non-zero → `nfnetlink.c:579`
  calls `ss->abort(net, oskb, NFNL_ABORT_NONE)` → `nf_tables_abort` → `mutex_unlock`
  (`:11520`). So the mutex *is* released, but by the caller's error path, and the
  `-EAGAIN` case at `:10966` takes a different route (`NFNL_BATCH_REPLAY`, `nfnetlink.c:575`)
  which also aborts. I traced both and they balance, but the asymmetry with
  `nf_tables_commit_release()` (which unlocks itself) is worth an explicit model check.
* `nft_rbtree_deactivate_same_interval` / `start_rbe_cookie` semantics: I read the code
  (`nft_set_rbtree.c:748-771`, `:793-797`) but the cookie is only meaningful in sequences
  of deactivations within one transaction, and I did not find a comment stating the
  intended invariant. I have described *what* it does, not *what it guarantees*.
* Exact `-EBUSY`/`-ENOENT` behaviour of `DESTROY*` in every corner: I verified
  DESTROYTABLE/CHAIN/SET/SETELEM/OBJ/FLOWTABLE tolerate `-ENOENT`
  (`:3326`, `:5807`, `:8045`, and the equivalents), but I did not exhaustively diff
  DEL vs DESTROY for the flowtable-hook and chain-hook sub-variants.
* Hardware-offload paths (`nf_tables_offload.c`) are referenced here only where they
  intersect the transaction (`nft_flow_rule_offload_commit` at `:10996`,
  `nft_flow_rule_destroy` in commit/abort). Their own internal state machine is **not**
  covered by this document.
