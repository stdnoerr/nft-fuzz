// Command smoke is the M0 exit criterion: prove that a batch goes in over raw
// nfnetlink and trustworthy kernel state comes back out.
//
// It runs as init inside the initramfs. Five checks, in order:
//
//  1. the oracle exists and the dump parses
//  2. a table + chain batch commits
//  3. the dump shows them with the use counts we expect
//  4. deleting the table returns the dump to its baseline
//  5. 1000 quiet iterations produce a byte-identical normalised dump
//
// Check 5 is the one that matters. If the dump is not stable at rest, every
// divergence the model reports later is noise.
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/stdnoerr/nft-fuzz/oracle"
	"github.com/stdnoerr/nft-fuzz/wire"
)

var failures int

func check(name string, cond bool, detail string) {
	if cond {
		fmt.Printf("  ok    %s\n", name)
		return
	}
	failures++
	fmt.Printf("  FAIL  %s\n", name)
	for _, l := range strings.Split(strings.TrimRight(detail, "\n"), "\n") {
		if l != "" {
			fmt.Printf("        %s\n", l)
		}
	}
}

func must(name string, err error) {
	if err != nil {
		failures++
		fmt.Printf("  FAIL  %s: %v\n", name, err)
	}
}

func settledDump() (*oracle.State, error) {
	if err := oracle.Quiesce(); err != nil {
		return nil, err
	}
	return oracle.Read()
}

func main() {
	fmt.Println("== nft-fuzz M0 smoke ==")

	// --- 1. oracle present -------------------------------------------------
	base, err := settledDump()
	if err != nil {
		fmt.Printf("  FAIL  oracle unavailable: %v\n", err)
		fmt.Println("        Is CONFIG_NF_TABLES_STATE_ORACLE=y and debugfs mounted?")
		os.Exit(1)
	}
	check("oracle readable", true, "")
	if settled, which := base.Settled(); !settled {
		check("baseline settled", false, "transaction list not empty at rest: "+which)
	} else {
		check("baseline settled", true, "")
	}
	baseNorm := base.Normalise()

	c, err := wire.Dial()
	if err != nil {
		fmt.Printf("  FAIL  nfnetlink socket: %v\n", err)
		os.Exit(1)
	}
	defer c.Close()

	// --- 2. a batch commits ------------------------------------------------
	acks, err := c.Batch(
		wire.NftMsg(wire.NFT_MSG_NEWTABLE, wire.NFPROTO_INET, 0x400, /* NLM_F_CREATE */
			wire.StrAttr(wire.NFTA_TABLE_NAME, "smoke")),
		wire.NftMsg(wire.NFT_MSG_NEWCHAIN, wire.NFPROTO_INET, 0x400,
			wire.StrAttr(wire.NFTA_CHAIN_TABLE, "smoke"),
			wire.StrAttr(wire.NFTA_CHAIN_NAME, "c0")),
	)
	must("batch send", err)
	check("batch accepted", wire.FirstError(acks) == 0,
		fmt.Sprintf("first errno = %d", wire.FirstError(acks)))

	// --- 3. the dump shows what we built -----------------------------------
	after, err := settledDump()
	must("dump after create", err)
	if after != nil {
		var sawTable, sawChain bool
		var tableUse, chainUse uint64
		for _, e := range after.Entries {
			switch {
			case e.Kind == "table" && e.S("name") == "smoke":
				sawTable, tableUse = true, e.U("use")
			case e.Kind == "chain" && e.S("name") == "c0" && e.Parent == "smoke":
				sawChain, chainUse = true, e.U("use")
			}
		}
		check("table visible", sawTable, after.Raw)
		check("chain visible", sawChain, after.Raw)
		// One chain in the table, so table->use is 1. Nothing references the
		// chain, so chain->use is 0. If either is wrong the oracle is lying.
		check("table use == 1", tableUse == 1, fmt.Sprintf("got %d", tableUse))
		check("chain use == 0", chainUse == 0, fmt.Sprintf("got %d", chainUse))
		if settled, which := after.Settled(); !settled {
			check("settled after commit", false, "pending: "+which)
		} else {
			check("settled after commit", true, "")
		}
	}

	// --- 4. teardown returns to baseline -----------------------------------
	acks, err = c.Batch(
		wire.NftMsg(wire.NFT_MSG_DELTABLE, wire.NFPROTO_INET, 0,
			wire.StrAttr(wire.NFTA_TABLE_NAME, "smoke")),
	)
	must("delete batch", err)
	check("delete accepted", wire.FirstError(acks) == 0,
		fmt.Sprintf("first errno = %d", wire.FirstError(acks)))

	back, err := settledDump()
	must("dump after delete", err)
	if back != nil {
		check("returned to baseline", oracle.Diff(base, back) == "", oracle.Diff(base, back))
	}

	// --- 5. the one that actually matters ----------------------------------
	fmt.Println("  ..    1000 quiet iterations")
	drift := ""
	for i := 0; i < 1000; i++ {
		s, err := settledDump()
		if err != nil {
			drift = fmt.Sprintf("iteration %d: %v", i, err)
			break
		}
		if n := s.Normalise(); n != baseNorm {
			drift = fmt.Sprintf("iteration %d diverged:\n%s", i, oracle.Diff(base, s))
			break
		}
	}
	check("dump stable over 1000 quiet reads", drift == "", drift)

	fmt.Println()
	if failures == 0 {
		fmt.Println("PASS — M0 oracle is trustworthy")
		os.Exit(0)
	}
	fmt.Printf("FAIL — %d check(s) failed\n", failures)
	os.Exit(1)
}
