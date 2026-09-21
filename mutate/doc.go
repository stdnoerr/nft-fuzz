// Package mutate holds the trace mutators.
//
// NOT YET IMPLEMENTED. The templates, in rough order of historical yield.
// 45% of nf_tables memory-safety bugs needed two operations on the same object
// inside one batch, or the same operation repeated.
//
//	A A                     idempotence / duplicate rejection. Weak alone.
//	A B A                   the core contextual duplicate: B changes the
//	                        owner, child, generation, binding or handle
//	                        between the repetitions.
//	A inverse A             delete, recreate, rebind. Fresh incarnation.
//	valid prefix + bad tail abort after every reachable prefix. Highest value
//	                        for unwind symmetry.
//	within vs across batch  same operations, publication boundary moved.
//	delete/recreate/stale   same name, new token, old selector. ABA.
//	expire/scan/update      GC snapshot interleaved with a control operation.
//	close owner / netns exit teardown inserted at a selected prefix.
//
// Shapes with a known CVE behind them:
//
//	DELSET m ; NEWSETELEM m              CVE-2023-32233
//	DELCHAIN c ; NEWRULE (chain_id=c)    CVE-2023-31248, CVE-2023-4147
//	NEWCHAIN(binding) ; NEWRULE (fails)  CVE-2023-3610, 4015, 2023-3390
//	DELSETELEM e ; DELSET s ; abort      CVE-2024-27011
//	NEWELEM k ; DELELEM k ; NEWELEM k    CVE-2024-26924
//	hook dev0 ; hook dev0                CVE-2025-38678
//
// The mutator must preserve object identity and repair selectors after
// mutation — blind byte duplication hits EEXIST or ENOENT before reaching any
// lifetime code. The kernel now explicitly rejects the naive form in at least
// one place: nf_tables_api.c carries the comment
//
//	/* No dormant off/on/off/on games in single transaction */
//
// which followed a bug where consecutive dormant updates unregistered the same
// hook twice. That comment is the clearest possible evidence for this whole
// approach, and also the reason the mutator has to understand intervening
// state rather than duplicate bytes.
package mutate
