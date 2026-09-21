# Pinned baseline

Everything in this repo is written against these exact revisions. When you move
off them, bump this file in the same commit and record what broke.

| Component | Pin | Notes |
|---|---|---|
| Linux mainline | `704340f1cd0dcef829eb62f5b48ae95a2ce17bdf` | v7.3-rc4 window, 2026-09-13. All `file:line` references in `docs/model_spec.md` are against this. |
| syzkaller | *unpinned — set on first use* | Record the SHA the moment you take the arm-A baseline. |
| Go | 1.22+ | |
| QEMU | 8.x+ | KVM required. |

## Why pinning matters here

`nf_tables_commit()` changed as recently as August 2026. Three things that are
true at this pin and were *not* true on older mainline:

1. `nft_expr_ops.reduce` / `nft_reg_track` / `NFT_REDUCE_READONLY` no longer exist.
2. `nft_commit_wait()` is gone and `nf_tables_commit()` performs **no** inline
   `synchronize_rcu()`. The only grace period on the commit path is inside
   `nf_tables_trans_destroy_work` on a workqueue. The *abort* path does
   `synchronize_rcu()` inline and unconditionally.
3. `nft_set_rbtree` was rewritten around an RCU'd interval array with real
   `->commit`/`->abort` hooks. `nft_set_ops` gained `commit`, `abort`,
   `abort_skip_removal`, `ksize`, `usize`, `adjust_maxsize`; `nft_set` gained
   `pending_update` and `in_update_walk`.

A model written from memory of 6.x mainline is wrong in all three places.
