// Package ir is the stable interface every other package talks in.
//
// Freeze this early and change it deliberately: the explorer, the model, the
// wire encoder, the mutator, the minimiser and the syzkaller exporter all
// depend on it.
package ir

import "fmt"

// Token is an object's identity in the model.
//
// This is the single most important type in the repository, and the rule is
// non-negotiable:
//
//	allocation token  !=  name  !=  handle  !=  address slot
//
// A Token is monotonically fresh and NEVER reused. Delete-and-recreate always
// produces a new Token even when the name and the handle are identical.
//
// Why: handle and name reuse is exactly where ABA-style identity confusion
// hides. CVE-2024-26924 is "delete a new equal key, then unmap the older
// expired incarnation". If the model keys objects by handle or name it
// silently merges the two incarnations and the bug becomes invisible *to the
// model* — which is worse than not looking, because you would conclude the
// kernel was fine.
//
// Allocator reuse is modelled separately, by AddressSlot, so that a UAF that
// depends on the freed object's memory being recycled can still be explored
// without conflating two incarnations.
type Token uint64

func (t Token) String() string { return fmt.Sprintf("t%d", uint64(t)) }

// AddressSlot is a bounded, deliberately reusable stand-in for the allocator
// slot an object occupies. Two Tokens may share an AddressSlot over time;
// that is the point.
type AddressSlot uint32

type Kind uint8

const (
	KindTable Kind = iota
	KindChain
	KindRule
	KindSet
	KindElement
	KindObject
	KindFlowtable
	KindHook
)

var kindName = [...]string{"table", "chain", "rule", "set", "element", "object", "flowtable", "hook"}

func (k Kind) String() string { return kindName[k] }

type Verb uint8

const (
	VerbNew Verb = iota
	VerbGet
	VerbDel
	VerbDestroy // idempotent delete; the NFT_MSG_DESTROY* family
	VerbUpdate
	VerbFlush
	VerbCommit
	VerbAbort
	VerbQuiesce
	VerbGC // a scheduled GC step, for the concurrency lane
)

// Selector names a target. Exactly one of the fields is authoritative
// depending on how the action addresses the object; the others are recorded
// so the mutator can rewrite between addressing modes (by name vs by handle
// vs by same-batch ID), which is itself a bug-finding transformation —
// CVE-2023-31248 and CVE-2023-4147 both live there.
type Selector struct {
	Token    Token  // model identity; always set for objects the model created
	Name     string // may be reused after delete
	Handle   uint64 // kernel-assigned, monotonic per table, may be stale
	BatchID  uint32 // NFTA_*_ID, valid only within the enclosing batch
	ByHandle bool   // address by handle rather than by name
	ByID     bool   // address by same-batch ID
}

// OwnershipClass groups expressions by their lifetime effect rather than by
// their packet semantics. The model does not care what an expression matches;
// it cares only which references it takes. Forty-odd expression types collapse
// into these.
type OwnershipClass uint8

const (
	OwnNone         OwnershipClass = iota // payload, cmp, meta, bitwise, ...
	OwnChainVerdict                       // nft_immediate with jump/goto: takes chain->use
	OwnSetLookup                          // nft_lookup: takes set->use, binds the set
	OwnObjRef                             // nft_objref: takes obj->use
	OwnAnonSetBind                        // inline anonymous set, bound to this rule
	OwnDynsetUpdate                       // nft_dynset: writes into a set
	OwnTimeoutElem                        // element carrying a timeout: GC-eligible
)

// FaultPoint requests an injected allocation failure. N counts only
// allocations whose stack passes through netfilter, because the stacktrace
// filter composes with /proc/thread-self/fail-nth. Zero means no injection.
type FaultPoint struct {
	N int
}

// Action is one operation. A Trace is a sequence of them; batch boundaries are
// explicit VerbCommit / VerbAbort actions rather than implicit structure, so
// that "move this repetition across a commit boundary" is a single mutation.
type Action struct {
	Actor  ActorID
	Verb   Verb
	Kind   Kind
	Target Selector
	Parent Selector
	Flags  Flags
	Exprs  []OwnershipClass
	Fault  FaultPoint
}

type ActorID uint8

const (
	ActorConfig ActorID = iota
	ActorPacket
	ActorGC
	ActorDumper
	ActorNetnsExit
)

// Flags are the abstract, lifetime-relevant variants. Deliberately not a
// mirror of the uAPI flag words: only the bits that change ownership
// behaviour appear here.
type Flags struct {
	Anonymous   bool // NFT_SET_ANONYMOUS
	Binding     bool // NFT_CHAIN_BINDING
	BaseChain   bool // registers a hook
	Map         bool // set carries data
	VerdictData bool // ... and the data type is a verdict, so elements hold chain refs
	Timeout     bool
	Catchall    bool
	Dormant     bool
	Persist     bool
}

// ReplyClass is the primary contract. Exact errno is secondary and stays
// secondary until the supported slice is stable: validation ordering and
// legitimate nondeterminism mean several errnos can be correct for one
// rejected batch, and a single-valued expectation produces a steady drip of
// false alarms.
type ReplyClass uint8

const (
	ReplyAccept ReplyClass = iota
	ReplyReject
	ReplyUnsupported
	ReplyRetryable // the nfnetlink replay path: module autoload re-runs the batch
)

// Outcome is one acceptable result of a Step. Step returns a SET of these.
type Outcome struct {
	Reply       ReplyClass
	AllowedErrs []int32
	Events      []Event
}

// Event is a semantic lifecycle fact the runtime monitor can emit and the
// model can predict.
type Event struct {
	Token  Token
	Kind   Kind
	Phase  Phase
	What   string // "activate" | "deactivate" | "use_inc" | "use_dec" | "destroy" | ...
	Reason string // why the reference was taken; ownership ledger tagging
}

// Phase mirrors the kernel's own enum nft_trans_phase, which is the automaton
// the maintainers already wrote down and that nothing currently checks.
type Phase uint8

const (
	PhasePrepare Phase = iota
	PhasePrepareError
	PhaseAbort
	PhaseCommit
	PhaseRelease
	PhaseGC
	PhaseTeardown
)
