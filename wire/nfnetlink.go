// Package wire speaks raw nfnetlink. It deliberately does not depend on the
// nft userspace library or on libmnl: the oracle compares raw kernel replies
// and raw dumps, and a userspace formatter in the middle would normalise away
// exactly the fields we care about.
//
// Stdlib only, so the guest binary builds static with CGO_ENABLED=0 and drops
// into an initramfs with no runtime dependencies.
package wire

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

// Netlink / nfnetlink constants. Values verified against
// include/uapi/linux/netfilter/nfnetlink.h and nf_tables.h at the pinned SHA
// (see BASELINE.md). Do not "simplify" these into x/sys/unix: several are
// absent there and the explicit table is the documentation.
const (
	NETLINK_NETFILTER = 12

	NFNL_SUBSYS_NONE     = 0
	NFNL_SUBSYS_NFTABLES = 10

	// NLMSG_MIN_TYPE is 16; the batch control messages sit at 16 and 17.
	NFNL_MSG_BATCH_BEGIN = 16
	NFNL_MSG_BATCH_END   = 17

	NFNETLINK_V0 = 0
)

// enum nf_tables_msg_types
const (
	NFT_MSG_NEWTABLE = iota
	NFT_MSG_GETTABLE
	NFT_MSG_DELTABLE
	NFT_MSG_NEWCHAIN
	NFT_MSG_GETCHAIN
	NFT_MSG_DELCHAIN
	NFT_MSG_NEWRULE
	NFT_MSG_GETRULE
	NFT_MSG_DELRULE
	NFT_MSG_NEWSET
	NFT_MSG_GETSET
	NFT_MSG_DELSET
	NFT_MSG_NEWSETELEM
	NFT_MSG_GETSETELEM
	NFT_MSG_DELSETELEM
	NFT_MSG_NEWGEN
	NFT_MSG_GETGEN
	NFT_MSG_TRACE
	NFT_MSG_NEWOBJ
	NFT_MSG_GETOBJ
	NFT_MSG_DELOBJ
	NFT_MSG_GETOBJ_RESET
	NFT_MSG_NEWFLOWTABLE
	NFT_MSG_GETFLOWTABLE
	NFT_MSG_DELFLOWTABLE
	NFT_MSG_GETRULE_RESET
	NFT_MSG_DESTROYTABLE
	NFT_MSG_DESTROYCHAIN
	NFT_MSG_DESTROYRULE
	NFT_MSG_DESTROYSET
	NFT_MSG_DESTROYSETELEM
	NFT_MSG_DESTROYOBJ
	NFT_MSG_DESTROYFLOWTABLE
	NFT_MSG_GETSETELEM_RESET
)

// Attribute numbers, per object family.
const (
	NFTA_TABLE_NAME  = 1
	NFTA_TABLE_FLAGS = 2

	NFTA_CHAIN_TABLE = 1
	NFTA_CHAIN_NAME  = 3
	NFTA_CHAIN_FLAGS = 11
)

// nfproto families
const (
	NFPROTO_UNSPEC = 0
	NFPROTO_INET   = 1
	NFPROTO_IPV4   = 2
	NFPROTO_IPV6   = 10
)

const (
	nlmsgHdrLen = 16
	nfgenMsgLen = 4

	// Not in the stdlib syscall package.
	solNetlink    = 270 // SOL_NETLINK
	netlinkExtAck = 11  // NETLINK_EXT_ACK
)

func align4(n int) int { return (n + 3) &^ 3 }

// Attr is one netlink attribute. Nested attributes carry Children instead of
// Value; the NLA_F_NESTED bit is set automatically.
type Attr struct {
	Type     uint16
	Value    []byte
	Children []Attr
	Nested   bool
}

func StrAttr(t uint16, s string) Attr { return Attr{Type: t, Value: append([]byte(s), 0)} }
func U32Attr(t uint16, v uint32) Attr {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v) // nftables attributes are big-endian
	return Attr{Type: t, Value: b}
}
func NestAttr(t uint16, kids ...Attr) Attr { return Attr{Type: t, Children: kids, Nested: true} }

func (a Attr) encode() []byte {
	var payload []byte
	if a.Nested {
		for _, k := range a.Children {
			payload = append(payload, k.encode()...)
		}
	} else {
		payload = a.Value
	}
	l := 4 + len(payload)
	out := make([]byte, align4(l))
	binary.LittleEndian.PutUint16(out[0:2], uint16(l))
	typ := a.Type
	if a.Nested {
		typ |= 0x8000 // NLA_F_NESTED
	}
	binary.LittleEndian.PutUint16(out[2:4], typ)
	copy(out[4:], payload)
	return out
}

// Msg is one netlink message inside a batch.
type Msg struct {
	Type   uint16
	Flags  uint16
	Family uint8
	ResID  uint16
	Attrs  []Attr
}

func (m Msg) encode(seq uint32) []byte {
	var body []byte
	nfg := make([]byte, nfgenMsgLen)
	nfg[0] = m.Family
	nfg[1] = NFNETLINK_V0
	binary.BigEndian.PutUint16(nfg[2:4], m.ResID) // res_id is __be16
	body = append(body, nfg...)
	for _, a := range m.Attrs {
		body = append(body, a.encode()...)
	}

	l := nlmsgHdrLen + len(body)
	out := make([]byte, align4(l))
	binary.LittleEndian.PutUint32(out[0:4], uint32(l))
	binary.LittleEndian.PutUint16(out[4:6], m.Type)
	binary.LittleEndian.PutUint16(out[6:8], m.Flags)
	binary.LittleEndian.PutUint32(out[8:12], seq)
	binary.LittleEndian.PutUint32(out[12:16], 0) // pid: kernel fills in
	copy(out[nlmsgHdrLen:], body)
	return out
}

// NftMsg builds the message type for an nf_tables command.
func NftMsg(cmd int, family uint8, flags uint16, attrs ...Attr) Msg {
	return Msg{
		Type:   uint16(NFNL_SUBSYS_NFTABLES)<<8 | uint16(cmd),
		Flags:  flags | syscall.NLM_F_REQUEST | syscall.NLM_F_ACK,
		Family: family,
		Attrs:  attrs,
	}
}

// Conn is an nfnetlink socket.
type Conn struct {
	fd  int
	seq uint32
}

func Dial() (*Conn, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("socket(AF_NETLINK, NETLINK_NETFILTER): %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bind: %w", err)
	}
	// Extended ACKs carry the offending attribute and a message. Without this
	// a rejected batch tells you only an errno and you cannot tell which of
	// eight messages failed.
	_ = syscall.SetsockoptInt(fd, solNetlink, netlinkExtAck, 1)
	return &Conn{fd: fd, seq: 1}, nil
}

func (c *Conn) Close() error { return syscall.Close(c.fd) }

// Ack is one kernel reply to a message inside a batch.
type Ack struct {
	Seq   uint32
	Errno int32 // 0 means success
}

// Batch wraps msgs in BATCH_BEGIN/BATCH_END, sends it as one sendto, and
// collects every ACK. The whole transaction is one syscall — which is exactly
// why syzkaller's call-level choice model cannot see the ordering of messages
// inside it.
func (c *Conn) Batch(msgs ...Msg) ([]Ack, error) {
	begin := Msg{
		Type:   NFNL_MSG_BATCH_BEGIN,
		Flags:  syscall.NLM_F_REQUEST,
		Family: NFPROTO_UNSPEC,
		ResID:  NFNL_SUBSYS_NFTABLES,
	}
	end := Msg{
		Type:   NFNL_MSG_BATCH_END,
		Flags:  syscall.NLM_F_REQUEST,
		Family: NFPROTO_UNSPEC,
		ResID:  NFNL_SUBSYS_NFTABLES,
	}

	var buf []byte
	firstSeq := c.seq
	for _, m := range append([]Msg{begin}, append(msgs, end)...) {
		buf = append(buf, m.encode(c.seq)...)
		c.seq++
	}

	if err := syscall.Sendto(c.fd, buf, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("sendto: %w", err)
	}
	return c.drain(firstSeq, c.seq-1)
}

// drain reads replies until every sequence number in [lo,hi] is accounted for
// or the socket goes quiet.
func (c *Conn) drain(lo, hi uint32) ([]Ack, error) {
	if err := setRcvTimeout(c.fd, 2); err != nil {
		return nil, err
	}
	var acks []Ack
	seen := map[uint32]bool{}
	rb := make([]byte, 1<<16)

	for uint32(len(seen)) < hi-lo+1 {
		n, _, err := syscall.Recvfrom(c.fd, rb, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
				break // kernel has nothing more to say
			}
			return acks, fmt.Errorf("recvfrom: %w", err)
		}
		for off := 0; off+nlmsgHdrLen <= n; {
			l := int(binary.LittleEndian.Uint32(rb[off : off+4]))
			if l < nlmsgHdrLen || off+l > n {
				break
			}
			typ := binary.LittleEndian.Uint16(rb[off+4 : off+6])
			seq := binary.LittleEndian.Uint32(rb[off+8 : off+12])
			if typ == syscall.NLMSG_ERROR && off+nlmsgHdrLen+4 <= n {
				e := int32(binary.LittleEndian.Uint32(rb[off+nlmsgHdrLen : off+nlmsgHdrLen+4]))
				acks = append(acks, Ack{Seq: seq, Errno: -e})
				seen[seq] = true
			}
			off += align4(l)
		}
	}
	return acks, nil
}

func setRcvTimeout(fd int, secs int64) error {
	tv := syscall.Timeval{Sec: secs}
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd),
		uintptr(syscall.SOL_SOCKET), uintptr(syscall.SO_RCVTIMEO),
		uintptr(unsafe.Pointer(&tv)), unsafe.Sizeof(tv), 0)
	if e != 0 {
		return fmt.Errorf("SO_RCVTIMEO: %w", e)
	}
	return nil
}

// FirstError returns the first non-zero errno in a set of acks, or 0.
func FirstError(acks []Ack) int32 {
	for _, a := range acks {
		if a.Errno != 0 {
			return a.Errno
		}
	}
	return 0
}
