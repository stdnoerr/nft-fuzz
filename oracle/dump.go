// Package oracle reads and compares nf_tables control-plane state.
//
// The kernel side is kernel/patches/0001-*.patch, which exposes
// /sys/kernel/debug/nf_tables/{dump,quiesce}. This package parses that dump
// into a value that can be diffed, and drives quiesce.
//
// The reason this exists rather than a netlink dump: `nft list ruleset` and
// the NFT_MSG_GET* dumps do not show `use` counters, genmask, bound or dead
// bits. A leaked reference count is invisible through every supported
// interface, which is precisely why the bug class survives.
package oracle

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

const (
	DumpPath    = "/sys/kernel/debug/nf_tables/dump"
	QuiescePath = "/sys/kernel/debug/nf_tables/quiesce"
)

// Quiesce drains the deferred paths so a following Read reflects settled
// state. Always call this before Read; without it you will chase differences
// that are work not yet done rather than defects.
func Quiesce() error {
	f, err := os.OpenFile(QuiescePath, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open %s (is CONFIG_NF_TABLES_STATE_ORACLE on and debugfs mounted?): %w", QuiescePath, err)
	}
	defer f.Close()
	_, err = f.Write([]byte("1"))
	return err
}

// Entry is one line of the dump: a kind plus its key=value fields.
type Entry struct {
	Kind   string // netns | pending | table | chain | rule | set | object | flowtable
	Fields map[string]string
	Parent string // owning table name, for nested kinds
}

func (e Entry) U(k string) uint64 {
	v := e.Fields[k]
	v = strings.TrimPrefix(v, "0x")
	n, _ := strconv.ParseUint(v, 0, 64)
	return n
}
func (e Entry) S(k string) string { return e.Fields[k] }

// State is a parsed dump.
type State struct {
	Netns   Entry
	Pending Entry
	Entries []Entry
	Raw     string
}

// Read parses the current dump. It does not quiesce first — call Quiesce
// explicitly so that the choice is always visible at the call site.
func Read() (*State, error) {
	b, err := os.ReadFile(DumpPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", DumpPath, err)
	}
	return Parse(string(b))
}

func Parse(raw string) (*State, error) {
	st := &State{Raw: raw}
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	table := ""

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t")
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		fields := strings.Fields(line)
		e := Entry{Kind: fields[0], Fields: map[string]string{}}
		for _, kv := range fields[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			e.Fields[k] = v
		}
		switch e.Kind {
		case "netns":
			st.Netns = e
			continue
		case "pending":
			st.Pending = e
			continue
		case "table":
			table = e.S("name")
		default:
			if indent > 0 {
				e.Parent = table
			}
		}
		st.Entries = append(st.Entries, e)
	}
	return st, sc.Err()
}

// Settled reports whether every per-netns transaction list is empty. A
// non-empty list at quiescence is a defect on its own, independent of any
// model prediction.
func (s *State) Settled() (bool, string) {
	for _, k := range []string{"commit", "destroy", "binding", "set_update", "module", "notify"} {
		if s.Pending.Fields[k] == "1" {
			return false, k
		}
	}
	return true, ""
}

// Key identifies an object across dumps. Deliberately NOT the handle:
// handles are monotonic and per-table, names are reusable, and both get
// recycled. The model owns identity via allocation tokens (see ir.Token);
// this key is only for diffing two dumps of the same live kernel.
func (e Entry) Key() string {
	return e.Kind + "/" + e.Parent + "/" + e.S("name") + "/h" + e.Fields["handle"]
}

// Normalise renders a dump in a stable, comparable form: sorted, with fields
// that legitimately drift between runs removed.
//
// base_seq is dropped because it is monotonic across the life of the netns and
// carries no ownership information. gencursor is KEPT: it is one bit and it is
// part of the protocol state we are testing.
func (s *State) Normalise() string {
	var b strings.Builder
	fmt.Fprintf(&b, "gencursor=%d gc_seq=%d validate_state=%d\n",
		s.Netns.U("gencursor"), s.Netns.U("gc_seq"), s.Netns.U("validate_state"))
	settled, which := s.Settled()
	fmt.Fprintf(&b, "settled=%v%s\n", settled, map[bool]string{true: "", false: " pending:" + which}[settled])

	lines := make([]string, 0, len(s.Entries))
	for _, e := range s.Entries {
		keys := make([]string, 0, len(e.Fields))
		for k := range e.Fields {
			if k == "handle" { // monotonic, never reused, not ownership state
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys)+2)
		parts = append(parts, e.Kind)
		if e.Parent != "" {
			parts = append(parts, "in="+e.Parent)
		}
		for _, k := range keys {
			parts = append(parts, k+"="+e.Fields[k])
		}
		lines = append(lines, strings.Join(parts, " "))
	}
	sort.Strings(lines)
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}

// UseCounts extracts every `use` counter, keyed by object. This is the value
// the abort-symmetry invariant compares.
func (s *State) UseCounts() map[string]uint64 {
	m := map[string]uint64{}
	for _, e := range s.Entries {
		if _, ok := e.Fields["use"]; ok {
			m[e.Key()] = e.U("use")
		}
	}
	return m
}

// Diff returns a human-readable difference between two normalised dumps, or
// "" if they match.
func Diff(want, got *State) string {
	a, b := want.Normalise(), got.Normalise()
	if a == b {
		return ""
	}
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	inB := map[string]bool{}
	for _, l := range bl {
		inB[l] = true
	}
	inA := map[string]bool{}
	for _, l := range al {
		inA[l] = true
	}
	var out strings.Builder
	for _, l := range al {
		if l != "" && !inB[l] {
			fmt.Fprintf(&out, "- %s\n", l)
		}
	}
	for _, l := range bl {
		if l != "" && !inA[l] {
			fmt.Fprintf(&out, "+ %s\n", l)
		}
	}
	return out.String()
}
