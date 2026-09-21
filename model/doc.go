// Package model is the shadow model: a bounded, parameterised extended finite
// state machine over an object graph.
//
// NOT YET IMPLEMENTED. This file records the contract so that whoever writes
// it — human or agent — writes the right thing. See MILESTONES.md M3 and
// docs/model_spec.md.
//
// # The shape
//
//	Step(State, ir.Action) -> []ir.Outcome
//
// Step returns a SET. Validation ordering and legitimate nondeterminism mean
// more than one errno can be correct for a rejected batch; a single-valued
// expectation produces a steady drip of false alarms that costs a week to
// diagnose. ir.ReplyClass is the contract; AllowedErrs is advisory until the
// supported slice proves stable.
//
// # Four axes, tracked separately
//
// Publication in nf_tables_commit() is four ordered points, not one atomic
// flip:
//
//  1. nft_set_commit_update()      set backend views
//  2. nf_tables_commit_chain()     chain rule blobs
//  3. smp_store_release(base_seq)  base sequence
//  4. gencursor = next             generation cursor
//
// nft_set_do_lookup() samples base_seq with an acquire load and retries the
// whole lookup if it changed — that retry loop exists because a reader can
// genuinely observe a torn view across the sequence. So the model must track
// logical generation, physical linkage, backend view version and data-plane
// reachability as independent axes, and must NOT assert that every observer
// sees all-old or all-new.
//
// # What is deliberately outside the model
//
//   - Packet matching. The model knows nft_lookup holds a reference to a set.
//     It has no idea what the set matches and never needs to.
//   - Backend data structures. Pipapo's clone is a STATE (CLONE_NEW /
//     CLONE_MOD / CLONE_ERR), not a reimplemented data structure.
//   - Expression payloads beyond ir.OwnershipClass and ir.Flags.
//   - Hardware offload, except where it touches the transaction list.
//
// The test for whether a piece of state belongs here: does getting it wrong
// cause memory unsafety, or just a wrong packet verdict? Wrong verdicts are
// someone else's problem.
//
// # The three core invariants
//
//	I1 abort symmetry        after an abort completes, every object's use
//	                         count and genmask equals its pre-batch value
//	I2 no double deactivation an object may not be deactivated twice without
//	                         an intervening activation
//	I3 binding monotonicity  within a batch `bound` only goes false->true, and
//	                         a bound chain accepts no independent rule add/del
//
// Between them these cover roughly a third of five years of nf_tables
// memory-safety bugs. None are checked by anything today.
//
// # The standing rule
//
// Do not derive this model by reading nf_tables_api.c. A model derived from
// the implementation reproduces whatever the abort path forgets and then
// agrees with the kernel exactly where the kernel is wrong. Every transition
// needs a pinned source anchor (so it is auditable), an independent ownership
// rationale that does not cite the implementation (so it is a specification),
// and an executable conformance test. A failing kernel trace never
// automatically weakens an invariant — it opens a question.
package model
