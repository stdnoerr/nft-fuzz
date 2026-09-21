// Package minimize shrinks a diverging trace to its smallest reproducing form.
//
// NOT YET IMPLEMENTED. Four axes, reduced in this order: actions, then
// transactions (merge or split batches), then expressions (drop to
// ir.OwnNone), then schedules (fewest gate releases).
//
// The acceptance criterion for a finding, which minimisation must preserve:
// the trace fails on the vulnerable or mutant revision, does NOT fail on its
// fixed parent, reproduces, and minimises. All four, or it does not count.
package minimize
