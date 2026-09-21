# Supported feature manifest

The declared pilot boundary. Anything not listed is out of scope, and saying so
explicitly is what keeps the state product finite.

| Dimension | Pilot | Expansion rule |
|---|---|---|
| Address family | `inet` only | add `netdev` and `bridge` when hook and device lifetime enters scope |
| Objects | table, chain, rule, named set, anonymous set, element | stateful objects and flowtables later |
| Expressions | by ownership class only: none, immediate verdict, lookup, chain verdict, anonymous binding, objref | grouped by lifetime effect, never enumerated individually |
| Transactions | create, update, delete, destroy, commit, abort, replay, selected failure points | exact errno not normative |
| Generation | current/next, base_seq, dual rule view | required in pilot |
| Set backend | one simple backend first (rhashtable) | rbtree, then pipapo, as separate slices |
| Environment | fresh netns, quiesce, selected socket close | packet reader and netns exit later |
| Concurrency | none in the sequential slice; then one GC step | one reader after that |
| Excluded | compat x_tables, parsers, offload, device notifiers, module unload, concrete packet payloads | use other tools until a new ownership protocol justifies modelling |

## Model soundness statement

Write this into any result, unchanged:

> Exhaustive exploration covers all behaviours of the configured finite
> abstraction. It does not cover omitted objects, values, actors, schedules,
> implementation details or weak-memory effects. Over-approximation can produce
> spurious traces; under-approximation can hide bugs. Runtime monitoring covers
> only events emitted correctly and captured without loss. Property-based and
> coverage-guided fuzzing sample behaviour and never prove absence. Partial
> order and symmetry reductions are sound only if their independence and
> equivalence assumptions are correct.

Validate every reduction on the smallest scope by comparing reachable invariant
projections with and without it. Treat publication, commit, abort, GC sequence
changes, namespace teardown and queue operations as globally dependent until
evidence supports a narrower footprint.
