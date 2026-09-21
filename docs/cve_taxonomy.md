# nf_tables / netfilter bug taxonomy, 2021 → Sept 2026

Method: brute-force scan of the official CVE record store (`CVEProject/cvelistV5`) over
~284,000 CVE IDs 2021–2026, keeping every record whose kernel-CNA `programFiles` touches
`net/netfilter/`. Result: **296 netfilter CVE records**, of which **122 are nf_tables-specific**.
Discovery attribution read from `Reported-by:` trailers on ~40 upstream commits fetched
directly; entries where the commit was not read are marked *unverified*.

## Caveats that must be applied to every count below

1. The kernel.org CNA started Feb 2024 and mass-assigns CVEs to nearly every `net/netfilter`
   fix. **Pre-2024 and post-2024 counts are not comparable.**
2. The CNA also *backfilled* old bugs with new-year IDs (CVE-2021-46xxx/47xxx,
   CVE-2022-48xxx/49xxx, CVE-2023-52xxx/53xxx). CVE-ID year ≠ bug year ≠ publication year.
3. Some bugs have two CVE IDs for one fix commit (CVE-2023-4563 ≡ CVE-2023-52924 →
   `24138933b97b`; CVE-2023-4881 ≡ CVE-2023-52628 → `fd94d9dadee5`; CVE-2022-1966 ≡
   CVE-2022-32250; CVE-2023-3390 ≡ CVE-2023-3117).
4. The 2021–2023 "live" CVE set comes from a mix of the ID scan, the
   `nluedtke/linux_kernel_cves` dataset, and verified commits — a raw.githubusercontent
   rate-limit cut the low-ID-range rescan short.

## Buckets

- **a** transaction commit path
- **b** transaction ABORT / error-unwind path
- **c** generation-mask (genmask) activate/deactivate protocol
- **d** anonymous set binding (`NFT_SET_ANONYMOUS`, `set->bindings`)
- **e** chain binding (`NFT_CHAIN_BINDING`) / `nft_immediate` inline chains
- **f** use-counters (`nft_use_inc`/`nft_use_dec`, `chain->use` etc.)
- **g** set element GC (`nft_trans_gc`, async GC, catchall elements)
- **h** set backend internals (pipapo clone/commit/abort, rbtree, rhashtable, bitmap)
- **i** flowtable / netdev hook / netns teardown
- **j** expression-specific parse or eval bug
- **k** conntrack / helpers / expectations
- **l** legacy x_tables / ipset
- **m** other

`TS` = would a sequential lifetime/typestate model — tracking only object existence,
generation state, reference edges, use counts and bound/unbound across a batch plus
commit/abort — have produced a counterexample.

---

## Bug table (82 distinct nf_tables bugs)

| CVE | Subject / fix commit | Aff. (intro→) | File : function | Class | Bucket | Found by | TS |
|---|---|---|---|---|---|---|---|
| CVE-2021-46283 | initialize set before expression setup `ad9f151e560b` | 5.7→5.13 | nf_tables_api.c : nf_tables_newset | uninit/UAF | b,h | *unverified* | MAYBE |
| CVE-2021-46913 | clone set element expression template `4d8f9065830e` | 5.7→5.12 | nf_tables_api.c : nft_set_elem_expr_alloc | UAF | d | syzbot | MAYBE |
| CVE-2021-47106 | UAF in `nft_set_catchall_destroy()` `0f7d9b31ce7a` | 5.13→5.16 | nf_tables_api.c : nft_set_catchall_destroy | UAF | g | syzbot | YES |
| CVE-2021-47394 | unlink table before deleting it `a499b03bf36b` | 5.12→5.14.10 | nf_tables_api.c : __nft_release_hooks | UAF | i | syzbot | MAYBE |
| CVE-2021-47452 | skip netdev events on netns removal `68a3765c659f` | 5.11→5.14.15 | nft_chain_filter.c : nf_tables_netdev_event | UAF | i | syzbot | NO |
| CVE-2022-1015 | validate registers from userspace `6e1acfa387b9` | 5.12→5.17 | nf_tables_api.c : nft_parse_register | int-overflow→OOB write | j | **David Bouman**, manual audit | NO |
| CVE-2022-1016 | initialize registers in `nft_do_chain()` `4c905f6740a3` | 3.13→5.17 | nf_tables_core.c : nft_do_chain | uninit stack infoleak | j | **David Bouman**, manual audit | NO |
| CVE-2022-2586 | disallow SET_ID referring to another table `470ee20e069a` | 3.16→6.0-rc1 | nf_tables_api.c : nft_set_lookup_byid | UAF | d | **Team Orca of Sea Security** (ZDI-CAN-17470) | YES |
| CVE-2022-32250 | disallow non-stateful expr in sets earlier `520778042ccc` | 4.1→5.19-rc1 | nf_tables_api.c : nf_tables_bind_set | UAF | d | **Aaron Adams, NCC Group** | YES |
| CVE-2022-34918 | stricter validation of element data `7e6bc1f6cabc` | 4.1→5.19-rc6 | nf_tables_api.c : nft_setelem_parse_data | type-confusion → OOB | j | **Hugues Anguelkov, Randorisec** | NO |
| CVE-2022-39190 | disallow binding to already bound chain `e02f0d397040` | 5.9→6.0-rc3 | nf_tables_api.c : nft_data_init | UAF/DoS | e | *unverified* | YES |
| CVE-2022-48643 | `nft_counters_enabled` underflow at addchain `921ebde3c0d2` | →5.19.12 | nf_tables_api.c : nf_tables_addchain | counter underflow | f,b | syzbot | YES |
| CVE-2022-49358 | memleak flow rule from commit path `9dd732e0bdf5` | 5.3→5.18.4 | nf_tables_api.c : nf_tables_commit | memleak | a,i | *unverified* | MAYBE |
| CVE-2022-49919 | release flow rule object from commit path `26b5934ff419` | 5.19→6.0.8 | nf_tables_api.c : nf_tables_commit | UAF | a,i | *unverified* | MAYBE |
| CVE-2022-49920 | netlink notifier races to release objects `d4bc8271db21` | 5.12→6.0.8 | nf_tables_api.c : nft_rcv_nl_event | UAF (race) | i | *unverified* | NO |
| CVE-2023-0179 | nft_payload VLAN arithmetic `696e1a48b1a1` | 5.5→6.2-rc5 | nft_payload.c : nft_payload_copy_vlan | OOB read | j | **Davide Ornaghi** | NO |
| CVE-2023-31248 | don't ignore genmask on chain-by-id lookup `515ad530795c` | 5.9→6.5-rc2 | nf_tables_api.c : nft_chain_lookup_byid | UAF | c | **Mingi Cho, Theori** via ZDI | YES |
| CVE-2023-32233 | deactivate anon set from preparation phase `c1592a89942e` | ≤6.4-rc1 | nf_tables_api.c : nft_map_deactivate | UAF | d,c | **Patryk Sondej + Piotr Krysiuk** | YES |
| CVE-2023-35001 | prevent OOB in `nft_byteorder_eval` `caf3ef7468f7` | 3.13→6.5-rc2 | nft_byteorder.c : nft_byteorder_eval | stack OOB r/w | j | **Tanguy Dubroca, Synacktiv** via ZDI | NO |
| CVE-2023-3390 (=3117) | incorrect error path with NFT_MSG_NEWRULE `1240eb93f061` | 3.16→6.4-rc7 | nf_tables_api.c : nf_tables_newrule | UAF | b,d | *unverified* | YES |
| CVE-2023-3610 | fix chain binding transaction logic `4bedf9eee016` | 5.9→6.4 | nf_tables_api.c : nft_data_hold/release | refcount imbalance → UAF | e,f,b | *unverified* | YES |
| CVE-2023-3777 | skip bound chain on rule flush `6eaf41e87a22` | 5.9→6.5-rc3 | nf_tables_api.c : nf_tables_delrule | UAF | e | **Kevin Rich** | YES |
| CVE-2023-4004 | pipapo improper element removal `87b5a5c20940` | 5.6→6.5-rc3 | nft_set_pipapo.c : nft_pipapo_remove | UAF | h | **lonial con** | MAYBE |
| CVE-2023-4015 | skip immediate deactivate in `_PREPARE_ERROR` `0a771f7b266b` | 5.9→6.5-rc4 | nft_immediate.c : nft_immediate_deactivate | UAF | e,b | **Kevin Rich** | YES |
| CVE-2023-4147 | disallow rule add to bound chain via CHAIN_ID `0ebc1064e487` | 5.9→6.5-rc4 | nf_tables_api.c : nf_tables_newrule | UAF | e,c | **Kevin Rich** | YES |
| CVE-2023-4244 | GC transaction races with netns/netlink exit `6a33d8b73dfa` (+ `f6c383b8c31a`) | 5.6→6.5-rc7 | nf_tables_api.c : nft_map_*deactivate / GC worker | refcount underflow → UAF | g,f | **Bien Pham (Sea Security)** | MAYBE |
| CVE-2023-4563 ≡ 52924 | don't skip expired elements during walk `24138933b97b` | 4.1→6.5-rc6 | nf_tables_api.c + all set backends | refcount leak → UAF | g,c | Florian Westphal | YES |
| CVE-2023-4569 | deactivate catchall elements in next generation `90e5b3462efa` | 5.13→6.5-rc7 | nf_tables_api.c : nft_set_catchall_flush | double-deactivation / leak | g,c | **lonial con** | YES |
| CVE-2023-4881 ≡ 52628 | nft_exthdr 4-byte stack OOB write `fd94d9dadee5` | 4.1→6.6-rc1 | nft_exthdr.c : nft_exthdr_tcp_set_eval | stack OOB write | j | *unverified* | NO |
| CVE-2023-5197 | disallow rule removal from chain binding `f15f29fd4779` | 5.9→6.6-rc3 | nf_tables_api.c : nf_tables_delrule | UAF | e | **Kevin Rich** | YES |
| CVE-2023-5972 | NULL deref in `nft_expr_inner_parse()` `505ce0630ad5` | 6.2→6.6-rc7 | nft_inner.c | NULL deref | j | *unverified* | NO |
| CVE-2023-6111 | remove catchall element in GC sync path `93995bf4af2c` | 6.6→6.7-rc1 | nf_tables_api.c : nft_trans_gc_catchall_sync | UAF | g | **lonial con** | YES |
| CVE-2023-6622 | bail out on mismatching dynset/set expressions `3701cd390fd7` | 5.11→6.7-rc5 | nft_dynset.c : nft_dynset_init | NULL deref | j | **Xingyuan Mo** | NO |
| CVE-2023-6817 | pipapo: skip inactive elements during walk `317eb9685095` | 5.6→6.7-rc5 | nft_set_pipapo.c : nft_pipapo_walk | double-deactivation → UAF | h,c | **Xingyuan Mo** | YES |
| CVE-2023-52433 | rbtree: skip sync GC for new elems in this tx `2ee52ae94baa` | 6.5→6.5.4 | nft_set_rbtree.c : nft_rbtree_gc_elem | UAF | g,b | maintainer (Pablo) | YES |
| CVE-2023-52581 | memleak when >255 elements expired `cf5000a7787c` | 6.5→6.5.6 | nf_tables_api.c : nft_trans_gc | memleak | g | *unverified* | MAYBE |
| CVE-2023-52620 | disallow timeout for anonymous sets `e26d3009efda` | 4.1→6.4 | nf_tables_api.c : nf_tables_newset | UAF (enabler) | d,g | maintainer — hardening | YES |
| CVE-2023-52923 | adapt set backend to GC transaction API `f6c383b8c31a` | 4.1→6.1.56+ | all set backends | UAF (class fix) | g | maintainer, prompted by **Bien Pham** | YES |
| CVE-2023-52925 | don't fail inserts if duplicate has expired `7845914f45f0` | →6.4.12 | nft_set_pipapo.c | UAF | h,g | Florian Westphal (selftest) | MAYBE |
| CVE-2024-0193 | skip set commit for deleted/destroyed sets `7315dc1e122c` | 6.5→6.7 | nf_tables_api.c : nf_tables_commit | UAF | g,a | **Kevin Rich** | YES |
| CVE-2024-1085 | check catch-all elem active in next generation `b1db244ffd04` | 5.13→6.8-rc1 | nf_tables_api.c : nft_setelem_catchall_deactivate | UAF | c,g | **lonial con** | YES |
| CVE-2024-1086 | reject QUEUE/DROP verdict parameters `f342de4e2f33` | 3.15→6.8-rc2 | nf_tables_api.c : nft_verdict_init | **double free** | j | **Notselwyn**, manual audit | NO |
| CVE-2024-26581 | rbtree: skip end-interval element from gc `60c0c230c6f0` | 6.5→6.8-rc4 | nft_set_rbtree.c : nft_rbtree_gc_elem | UAF | g,h | **lonial con** | YES |
| CVE-2024-26642 | disallow anonymous set with timeout flag `16603605b667` | 4.1→6.8 | nf_tables_api.c : nf_tables_newset | UAF (enabler) | d,g | **lonial con** | YES |
| CVE-2024-26643 | mark set dead when unbinding anon set w/ timeout `552705a3650b` | 6.5→6.8 | nf_tables_api.c : nf_tables_unbind_set | UAF (async GC race) | d,g | **Mingi Cho** | MAYBE |
| CVE-2024-26808 | handle NETDEV_UNREGISTER for inet/ingress `01acb2e8666a` | 5.10→6.8-rc2 | nft_chain_filter.c | UAF (stale hook) | i | maintainer — kernelCTF-exploited | MAYBE |
| CVE-2024-26809 | pipapo: release clone elements only from destroy `b0e256f3dd2b` | 5.19→6.9-rc1 | nft_set_pipapo.c : nft_pipapo_destroy | **double free** | h,b | **lonial con** (OtterRoot) | YES |
| CVE-2024-26924 | pipapo: do not free live element `3cfc9ec039af` | 5.6→6.8.8 | nft_set_pipapo.c : nft_pipapo_remove | UAF | h | Pablo (stress-testing) | YES |
| CVE-2024-26925 | release mutex after `nft_gc_seq_end` from abort `0d459e2ffb54` | 6.5→6.8.5 | nf_tables_api.c : nf_tables_abort | UAF | b,g | **Kuan-Ting Chen (DEVCORE)** | MAYBE |
| CVE-2024-27011 | fix memleak in map from abort path `86a1471d7cde` | 4.12→6.8.8 | nf_tables_api.c : nft_mapelem_deactivate | refcount/memleak | b,f | maintainer | YES |
| CVE-2024-27012 | restore set elements when delete set fails `e79b47a8615d` | 6.4→6.8.8 | nf_tables_api.c : nft_mapelem_activate | refcount underflow | b,c,f | maintainer | YES |
| CVE-2024-27017 | pipapo: walk over current view on netlink dump `29b359cf6d95` | 6.4→6.8.8 | nft_set_pipapo.c : nft_pipapo_walk | UAF/inconsistency | c,h | maintainer | MAYBE |
| CVE-2024-27397 | use timestamp to check set element timeout `7395dfacfff6` | 4.1→6.6.84 | nf_tables.h : nft_set_elem_expired | UAF | g | *unverified* (kernelCTF-exploited) | YES |
| CVE-2024-35897 | discard table flag update w/ pending basechain deletion `1bc83a019bbe` | 5.13→6.8.5 | nf_tables_api.c : nf_tables_updtable | UAF/stale hook | i,a | maintainer | YES |
| CVE-2024-42070 | fully validate NFT_DATA_VALUE on register store `7931d32955e0` | 3.13→6.6.37 | nf_tables_api.c : nft_validate_register_store | type confusion | j | **Linus Torvalds** | NO |
| CVE-2024-42109 | flush pending work before notifier `9f6958ba2e90` | 6.5→6.9.9 | nf_tables_api.c : nft_rcv_nl_event | UAF | i | **syzbot** | NO |
| CVE-2024-56655 | do not defer rule destruction via call_rcu `b04df3da1b5c` | 6.12→6.12.6 | nf_tables_api.c : nf_tables_rule_release | UAF | a,f | **syzbot** | MAYBE |
| CVE-2024-57947 | pipapo: fix initial map fill `791a615b7ad2` | 5.6→6.6.44 | nft_set_pipapo.c | OOB | h | *unverified* | NO |
| CVE-2025-21826 | reject mismatching field_len sum vs key length `1b9335a8000f` | 6.8→6.6.76 | nf_tables_api.c : nft_set_desc_concat | OOB | h,j | *unverified* | NO |
| CVE-2025-38678 | reject duplicate device on updates `cf5fb87fcdaa` | 5.8→6.6.117 | nf_tables_api.c : nft_netdev_hook parsing | UAF (stale hook) | i | maintainer; kernelCTF exp404 | YES |
| CVE-2025-40206 | validate objref/objrefmap expressions `f359b809d54c` | 5.4→6.6.113 | nft_objref.c | stack exhaustion | m,j | **Georg Pfuetzenreuter (SUSE)** | NO |
| CVE-2025-71160 | avoid chain re-validation if possible `8e1a1bc4f5a4` | 4.18→6.6.121 | nf_tables_api.c : nft_chain_validate | DoS (soft lockup) | m | **Hamza Mahfooz (Microsoft)** | NO |
| **CVE-2026-23111** | **inverted genmask check in `nft_map_catchall_activate()`** `f41c5d151078` | 6.4→6.18.10 | nf_tables_api.c : nft_map_catchall_activate | UAF via `chain->use` underflow | c,f,b,g | patch by **Andrew Fasano (NIST)**; **Exodus Intelligence** exploit | **YES** |
| CVE-2026-23231 | UAF in `nf_tables_addchain()` `71e99ee20fc3` | 3.16→6.18.14 | nf_tables_api.c : nf_tables_addchain error path | UAF | i,b | **Inseo An** | MAYBE |
| CVE-2026-23272 | unconditionally bump `set->nelems` before insertion `def602e498a4` | 4.10→6.18.17 | nf_tables_api.c : nf_tables_newsetelem | UAF (no RCU grace) | a,b | **Inseo An** | MAYBE |
| CVE-2026-23278 | always walk all pending catchall elements `7cb9a23d7ae4` | 6.4→6.18.19 | nf_tables_api.c : nft_setelem_catchall_* | refcount → UAF | g,c,b | **Yiming Qian** | YES |
| CVE-2026-23351 | pipapo: split gc into unlink and reclaim phase `9df95785d3d8` | 5.6→6.18.17 | nft_set_pipapo.c | UAF + RCU stall | g,h | **Yiming Qian** | MAYBE |
| CVE-2026-23385 | clone set on flush only (`NFT_ITER_UPDATE_CLONE`) `fb7fb4016300` | 6.10→6.18.17 | nf_tables_api.c : nft_map_deactivate | WARN / refcount | h,b | **syzbot with fault injection** | YES |
| CVE-2026-23392 | release flowtable after rcu grace on error `d73f4b53aaae` | 4.16→6.18.20 | nf_tables_api.c : nf_tables_newflowtable | UAF | i,b | **Yiming Qian** | MAYBE |
| CVE-2026-23399 | nft_dynset: stateful expr memleak in error path `0548a13b5a14` | 5.11→6.18.20 | nft_dynset.c : nft_dynset_new | memleak | j,b | **Gurpreet Shergill** | NO |
| CVE-2026-43024 | reject immediate NF_QUEUE verdict `da107398cbd4` | 6.8→6.18.22 | nf_tables_api.c : nft_verdict_init | UAF/DoS | j | maintainer | NO |
| CVE-2026-43453 | pipapo: stack OOB read in `pipapo_drop()` `d6d8cd2db236` | 5.6→6.18.19 | nft_set_pipapo.c : pipapo_drop | stack OOB read | h | **Jenny Guanni Qu** | NO |
| CVE-2026-45873 | rbtree: partial overlaps in anonymous sets `4780ec142cbb` | 6.2→6.18.14 | nft_set_rbtree.c : nft_rbtree_overlap | logic/overlap | h,d | maintainer | MAYBE |
| CVE-2026-45901 | revert commit_mutex usage in reset path `7f261bb906bf` | 6.7→6.18.42 | nf_tables_api.c : GET*_RESET | lock inversion | m | **syzbot**; patch Brian Witte | NO |
| CVE-2026-46324 | use `list_del_rcu` for netlink hooks `f3224ee463f8` | 5.19→7.0.10 | nf_tables_api.c : nft_netdev_unregister_hooks | UAF (dump race) | i | maintainer (Florian) | NO |
| CVE-2026-52988 | join hook list via `splice_list_rcu()` in commit `a6134e62dba2` | 5.8→7.0.10 | nf_tables_api.c | UAF (dump race) | i,a | maintainer | MAYBE |
| CVE-2026-63858 | add hook transactions for device deletions `10f79dbd7719` | 5.19→7.0.10 | nf_tables_api.c : nft_trans_hook | UAF (dump race) | i,a | **Xiang Mei (ASU)** | MAYBE |
| CVE-2026-64006 | dst corruption in same-register operation `18014147d3ee` | 5.6→7.0.12 | nft_bitwise.c / nft_byteorder.c | register corruption | j | **Fernando Fernandez Mancera (SUSE)** | NO |
| CVE-2026-72252 | pipapo: don't leak bad clone into future transaction `47e65eff5069` | 5.6→7.1.5 | nft_set_pipapo.c : clone NEW/MOD/ERR | OOB write | h,b | **Seesee** | YES |
| CVE-2026-72320 | nft_lookup: catchall handling with inverted lookups `e6107a4c74b5` | 5.13→7.1.5 | nft_lookup.c : nft_lookup_eval | logic / wrong verdict | j,g | **Tamaki Yanagawa** + `Assisted-by: Claude` | NO |
| CVE-2026-74565 | make `nft_object` rhltable per table `f4f699790590` | 5.1→7.1.8 | nf_tables_api.c : nft_obj_lookup | UAF (cross-netns) | m | maintainer | NO |
| CVE-2026-80744 | offload: suppress WARN_ON_ONCE for ENOMEM in abort `d02f59206434` | 5.5→6.18.46 | nf_tables_offload.c | WARN (robustness) | b,i | *unverified* | NO |
| CVE-2026-80837 | don't queue packet-path object notifications `7904b94768e9` | 5.9→7.2.3 | nf_tables_api.c : nft_obj_notify | UAF (unlocked list) | m,a | **TencentOS Corvus AI** + `Assisted-by: kimi-k3` | NO |

Netfilter-adjacent, excluded from the nf_tables taxonomy: ipset `CVE-2024-39503`,
`CVE-2024-53141`, `CVE-2023-42753`, `CVE-2023-42756`; ipvs `CVE-2025-40018`; x_tables
`CVE-2021-22555`, `CVE-2021-0937`; conntrack `CVE-2023-52927`, `CVE-2026-31665`,
`CVE-2026-80668`. Four of these also have kernelCTF exploits.

---

## Bucket distribution (76 distinct memory-safety bugs)

| Bucket | n | Comment |
|---|---|---|
| (g) set element GC / catchall / nft_trans_gc | 15 | largest single cluster; mostly 2023–2024 + a 2026 pipapo tail |
| (j) expression parse/eval | 13 | the "flat" class — parsing, registers, verdict encoding |
| (i) flowtable / netdev hook / netns | 12 | the class that grew most in 2026 |
| (h) set backend internals | 9 | pipapo alone = 8 of 9 |
| (d) anonymous set binding | 7 | concentrated 2022–2024, essentially closed by 6.8 |
| (e) chain binding | 6 | **all six are 2022–2023**, all from `d0e2c7de92c7` |
| (a) commit path | 4 | |
| (c) genmask protocol | 4 | small but the highest-yield-per-bug class |
| (b) abort path proper | 3 | plus 16 more whose *trigger* is abort |
| (m) other | 3 | |
| (f) use-counters as primary | 1 | but use-counter corruption is the *effect* in ~10 more |

---

## Key aggregate answers

### Abort / error-unwind vs commit path

Of 76 memory-safety bugs, **49 live on a netlink-transaction path**. Of those 49:

- **16 (33%) are reachable only via the ABORT / error-unwind path.**
- 3 more (6%) diverge on both commit and abort (CVE-2023-4244, 2023-4563/52924, 2024-27397).
- → **39% of transaction-path memory-safety bugs involve abort/error-unwind**; 61% are commit-only.
- Measured against *all* memory-safety bugs, the abort-only figure is 16/76 = **21%**.

The abort-only set: CVE-2022-48643, 2023-32233, 2023-3390, 2023-3610, 2023-4015,
2023-52433, 2024-26809, 2024-26925, 2024-27011, 2024-27012, 2026-23111, 2026-23231,
2026-23272, 2026-23278, 2026-23385, 2026-23392, 2026-72252 (+ 2026-80744 as a WARN).

Note that `NFT_TRANS_PREPARE_ERROR` — the mechanism added in 6.5 *to fix* abort-path
unwinding — itself introduced CVE-2023-4015.

### Multiple operations on the same object in one batch

**34 of 76 (45%)** required either two different commands touching the same object in one
netlink batch, or the same command repeated. Canonical shapes:

- DELSET + NEWSETELEM on the same anonymous set → CVE-2023-32233
- DELCHAIN + NEWRULE-by-CHAIN_ID → CVE-2023-31248, 2023-4147
- NEWCHAIN(binding) + NEWRULE that fails → CVE-2023-3610, 2023-4015, 2023-3390
- add rule + delete rule in a bound chain → CVE-2023-5197
- DELSETELEM + DELSET aborted together → CVE-2024-27011
- add element key K, delete it, add another with key K → CVE-2024-26924
- duplicate device listed twice in one chain/flowtable update → CVE-2025-38678
- live catchall element + pending catchall element in one batch → CVE-2026-23278
- failing insert then second insert on the same pipapo clone → CVE-2026-72252

Essentially every kernelCTF nf_tables exploit in 2023–2024 is built on one of these.

### Bugs requiring genuine concurrency

**18 of 76 (24%)**. The racing partner is always one of four things: the async set-GC
workqueue, a concurrent netlink dumper walking an RCU list, the destroy workqueue, or the
packet path.

**The composition has shifted hard.** 2023: 1 of 24 memory-safety bugs needed concurrency.
2026: **9 of 16 do** — mostly concurrent `nfnetlink_hook` / chain / flowtable dumps against
hook-list mutation.

### CVE rate 2021 → 2026

| | 2021 | 2022 | 2023 | 2024 | 2025 | 2026 (to Sep 14) |
|---|---|---|---|---|---|---|
| nf_tables CVE records by **ID year** | 10 | 12 | 13 | 35 | 11 | 41 |
| nf_tables CVE records by **publication date** | – | – | 1 | 51 | 28 | 42 |
| All netfilter CVE records by ID year | 15 | 23 | 18 | 67 | 26 | 147 |
| Est. total kernel CVEs (stride-50 sampling) | – | – | – | ~3,700 | ~3,000 | ~6,250 |
| nf_tables share of all kernel CVEs | – | – | – | 0.95% | 0.37% | 0.66% |

Within the CNA era: **2024 peak (51 published) → 2025 trough (28, −45%) → 2026 rebound
(42 in 8.5 months, ≈59/yr pace)**. But 2026's rebound is smaller than the kernel-wide
rebound, so nf_tables' share fell from 0.95% to 0.66%.

kernelCTF corroborates the qualitative shift: ~20 netfilter CVEs with submissions across
2023–2024, only **two** for 2025 and **none** for 2026.

**Verdict: the subsystem is measurably harder.** The sequential-transaction bug class that
produced the 2022–2024 LPE crop has been largely mined out and structurally hardened.
Raw CVE counts *understate* the difficulty increase because CNA policy inflates them.

---

## Hardening that landed 2023–2026

- **v6.3** — `NFT_MSG_DESTROY*` family added to the uAPI (idempotent deletes).
- **v6.5 — the big one**, all triggered by Bien Pham's GC/control-plane race report:
  - `nft_use_inc()` / `nft_use_dec()` saturating helpers. `nft_use_dec` carries
    `WARN_ON_ONCE((*use)-- == 0)`. This converted silent underflows into loud WARNs —
    which is why so many 2023–2024 reports are "WARN in `nf_tables_chain_destroy`".
  - `nft_trans_gc` transaction API (`nft_trans_gc_alloc/queue_async/queue_sync`, `gc_seq`).
  - `NFT_SET_ELEM_DEAD_BIT` replacing the busy-mark protocol.
- **6.4–6.5 chain-binding wave**: `NFT_TRANS_PREPARE_ERROR`, reject unbound chain/anon set
  before commit, `nft_chain_binding()` in delete paths.
- **v6.9** — `enum nft_iter_type { UNSPEC, READ, UPDATE }` (`29b359cf6d95`): set walks must
  declare read vs mutate, a structural fix for the genmask-confusion class.
- **2024** — transaction timestamp-based element expiry (`7395dfacfff6`); removal of
  `call_rcu` deferral for rule destruction (`b04df3da1b5c`).
- **2025–2026 RCU-reader wave** — `NFT_ITER_UPDATE_CLONE` (`fb7fb4016300`); pipapo GC split
  into unlink + reclaim (`9df95785d3d8`); pipapo clone NEW/MOD/ERR state machine
  (`47e65eff5069`); `nft_object` rhltable made per-table (`f4f699790590`); hook publication
  via `splice_list_rcu()` (`a6134e62dba2`); hook removal via `list_del_rcu()`
  (`f3224ee463f8`); hook deletions given their own transaction objects (`10f79dbd7719`).
- **Distro**: Ubuntu 23.10+ ships AppArmor-restricted unprivileged user namespaces. Every
  kernelCTF nf_tables submission lists `CAP_NET_ADMIN` + userns as requirements — without
  unprivileged userns these are CAP_NET_ADMIN-only bugs, not unprivileged LPEs. (Ubuntu's
  userns restrictions were publicly bypassed in 2025; treat the mitigation as partial.)

---

## Discovery-method distribution (83 curated entries)

| Channel | n | % |
|---|---|---|
| Named external researcher (incl. published manual audits) | 40 | 48% |
| Maintainer self-review (Pablo / Florian, incl. selftest & stress-test) | 15 | 18% |
| Unknown / no reporter trailer | 16 | 19% |
| syzbot / syzkaller | 9 | 11% |
| Static analysis | 0 verified | – |

**syzkaller is a minority contributor to nf_tables memory-safety bugs (~11%)** and its share
of the *exploitable* ones is lower. Syzbot's current open netfilter queue is almost entirely
RCU stalls, task hangs, WARNINGs and a KCSAN benign race — **no open nf_tables UAF**. Its most
valuable recent contribution is fault-injection-driven (CVE-2026-23385), not plain fuzzing.
Total syzbot netfilter bugs fixed ever: 204, across all of netfilter and ~10 years.

### Who is publishing

- **2021–2024 high-volume individuals**: lonial con (7 bugs), Kevin Rich (5 — essentially the
  entire chain-binding class), Bien Pham / Team Orca (the GC-race class), Xingyuan Mo (2).
  Organised teams: NCC Group, Randorisec, Theori (via ZDI), Synacktiv (via ZDI), DEVCORE.
  Published manual audits: David Bouman, Notselwyn.
- **2025–2026 — near-complete roster turnover**: Yiming Qian (3, most prolific), Inseo An (2),
  Xiang Mei (ASU / Kyle Zeng's group), Exodus Intelligence (CVE-2026-23111, found early 2025,
  exploit published June 2026; FuzzingLabs reproduced April 2026), Seesee, Jenny Guanni Qu,
  Gurpreet Shergill. Vendor engineers now appear: SUSE, Microsoft.
- **New channel**: LLM-assisted discovery is visible in netfilter commit trailers as of 2026 —
  CVE-2026-72320 carries `Assisted-by: Claude:claude-sonnet-5`; CVE-2026-80837 carries
  `Reported-by: TencentOS Corvus AI` + `Assisted-by: tencentos-corvus-ai:kimi-k3`.

---

## Typestate model catchability

Over the 76 memory-safety bugs, tracking only *(object existence, generation state, reference
edges, use counts, bound/unbound)* across a batch + commit/abort:

- **YES: 33 (43%)** — a purely sequential model produces a concrete counterexample.
- **MAYBE: 20 (26%)** — divergence exists but needs an extra actor (async GC worker, dumper,
  destroy workqueue) modelled as a nondeterministically scheduled step. Most become YES if the
  model can interleave a single GC/destroy step at transaction boundaries.
- **NO: 23 (30%)** — out of scope by construction.

### The three invariants and what each covers

**Invariant 1 — "after abort, every object's use-count and genmask equals its pre-batch value"**
covers the entire abort-path corpus, 14 bugs: CVE-2022-48643, 2023-3390, 2023-3610, 2023-4015,
2023-4563/52924, 2023-4569, 2023-52433, 2024-26809, 2024-27011, 2024-27012, 2026-23111,
2026-23278, 2026-23385, 2026-72252.

CVE-2026-23111 is the cleanest instance: a single `!` inverted the activate predicate, so each
aborted DELSET permanently decremented `chain->use` until it hit zero and DELCHAIN freed a live
chain.

**Invariant 2 — "an object may not be deactivated twice without an intervening activation"**
covers CVE-2023-4569, 2023-6817, 2024-0193, 2024-1085, 2024-26581, 2024-26924, 2023-4244.

**Invariant 3 — "bound is monotone within a batch; a bound chain accepts no independent
add/del"** covers the whole (e) class: CVE-2022-39190, 2023-3610, 2023-3777, 2023-4015,
2023-4147, 2023-5197.

### The NO set — don't spend model complexity here

Integer/arithmetic bugs (CVE-2022-1015, 2023-0179); pure parse/eval OOB in one expression
(CVE-2022-34918, 2023-35001, 2023-4881, 2026-43453, 2024-57947, 2025-21826); uninitialised
reads (CVE-2022-1016); packet-path verdict-encoding confusion (**CVE-2024-1086 — the
highest-impact bug in the corpus is a model NO**); NULL derefs from missing parameter checks
(CVE-2023-5972, 2023-6622); true multi-CPU races with no sequential witness (CVE-2024-42109,
2026-46324, 2026-80837, 2026-74565).

### Time trend for model value

The YES class peaked in 2023 (most of that year's 24 bugs) and is thinning — 2026's 16
memory-safety bugs are only ~5 YES. A sequential typestate model would have been an
extraordinary 2022–2024 tool; applied to today's mainline it needs the MAYBE extension
(one interleaved GC/destroy/dump step) to keep finding things.

---

## Sources

Data: [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) ·
[torvalds/linux](https://github.com/torvalds/linux) ·
[kernelCTF submissions](https://github.com/google/security-research/tree/master/pocs/linux/kernelctf) ·
[syzkaller netfilter dashboard](https://syzkaller.appspot.com/upstream/s/netfilter) ·
[nluedtke/linux_kernel_cves](https://github.com/nluedtke/linux_kernel_cves) ·
[Ubuntu CVE tracker](https://ubuntu.com/security/cves?q=netfilter)

Writeups: [Notselwyn, "Flipping Pages" (CVE-2024-1086)](https://pwning.tech/nftables/) ·
[David Bouman, "How The Tables Have Turned"](http://blog.dbouman.nl/2022/04/02/How-The-Tables-Have-Turned-CVE-2022-1015-1016/) ·
[OtterRoot (CVE-2024-26809)](https://osec.io/blog/2024-11-25-netfilter-universal-root-1-day/) ·
[Exodus Intelligence, "Off By !" (CVE-2026-23111)](https://blog.exodusintel.com/2026/06/08/off-by-exploiting-a-use-after-free-in-the-linux-kernel/) ·
[NCC Group, CVE-2022-32250](https://www.nccgroup.com/research/settlers-of-netlink-exploiting-a-limited-uaf-in-nf-tables-cve-2022-32250/) ·
[oss-security CVE-2023-32233](https://seclists.org/oss-sec/2023/q2/133) ·
[nftables Adventures: bug hunting](https://kaligulaarmblessed.github.io/post/nftables-adventures-1/)
