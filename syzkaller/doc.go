// Package syzkaller holds descriptor patches and seed export. Kept isolated so
// that a syzkaller fork never becomes load-bearing.
//
// NOT YET IMPLEMENTED. Integration is graduated, and the order is the point:
//
//  1. Correct descriptor drift and record a stock baseline (arm A).
//  2. Export minimised semantic traces as ordinary corpus programs. No fork.
//  3. Only if seeds help: a custom generator/mutator in Go for the nested
//     nft batch special type. Decode to ir, mutate, repair, re-encode.
//  4. Feedback fork last, if ever.
//
// Known descriptor gaps at the pinned revisions. The kernel YAML
// (Documentation/netlink/specs/nftables.yaml) lists ~34 operations; the
// syzkaller nft batch union exposes 14. Missing:
//
//   - the whole NFT_MSG_DESTROY* family (seven messages, landed ~6.3)
//   - NFT_MSG_GETRULE_RESET, NFT_MSG_GETSETELEM_RESET
//   - the PERSIST table flag
//
// Two verbatim TODOs in the descriptor file are the crux of this project:
// chain IDs are "manually limit[ed] to 4 possible ids", and of handles it says
// "most likely we won't be able to guess them correctly". Object identity is
// faked by a three-name alphabet. That is the resource dependency syzlang
// cannot express and a model can supply.
//
// Also: BATCH_END is a mandatory struct field, so a truncated batch — one way
// to force the abort path — is unreachable by construction. Aborts happen only
// accidentally.
//
// Do not replace nftables with a large pseudo-syscall. syzkaller's own
// guidance warns that pseudo-syscalls sacrifice declarative descriptions and
// create brittle maintenance.
//
// One measurement caveat for arms D and E: stock KCOV does not attribute
// asynchronous GC and destroy work to the originating program without remote
// coverage annotations. Semantic events are the first feedback for those
// paths; remote KCOV is a later experiment.
package syzkaller
