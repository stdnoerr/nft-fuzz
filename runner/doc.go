// Package runner executes traces against a live kernel.
//
// NOT YET IMPLEMENTED beyond cmd/smoke. Contract:
//
//  1. enter a network namespace (see the two-lane note below)
//  2. take a baseline dump
//  3. execute the batch with per-message ACK and extended-ACK collection
//  4. quiesce
//  5. dump every object family
//  6. compare against the model's allowed outcome set
//  7. tear down, preserving teardown events
//
// # Two lanes, on purpose
//
// Deterministic lane: a fresh netns per test. Holdouts, mutants, replay,
// minimisation — anything where reproducibility dominates. Costs a
// synchronize_rcu_expedited() plus an rcu_barrier() per teardown through a
// single-threaded netns_wq, so expect tens of iterations per second. That is
// ample for this lane.
//
// Exploration lane: one long-lived netns, reset by issuing NFT_MSG_DELTABLE
// for every table, then quiesce. Orders of magnitude faster, and used for bulk
// enumeration and fault-injection sweeps. This lane is only sound because
// identity is an ir.Token: DELTABLE does not reset table handles (global and
// monotonic), gc_seq, or module refcounts, so the model must model handle
// drift rather than assume it away.
//
// # The replay trap
//
// nfnetlink_rcv_batch() has replay:/replay_abort: labels and re-executes the
// whole batch after nft_request_module() autoloads an expression module. The
// same input runs once or twice depending on module state. Preload every nft_*
// module at boot (hack/mkinitramfs.sh does) or your runs are irreproducible
// for reasons unrelated to any bug.
package runner
