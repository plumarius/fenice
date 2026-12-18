package hardening

import (
	"bytes"
	"slices"
	"syscall"
	"testing"
)

// The bytes below are in little-endian host order, as on the Mac and on
// the Host. Each line is one struct of the kernel's uapi headers.

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func TestRtNewLink(t *testing.T) {
	want := join(
		// struct nlmsghdr: length 48, RTM_NEWLINK, flags
		// REQUEST|ACK|EXCL|CREATE, seq 1, port id 0.
		[]byte{48, 0, 0, 0, 16, 0, 0x05, 0x06, 1, 0, 0, 0, 0, 0, 0, 0},
		// struct ifinfomsg, all zeros.
		make([]byte, 16),
		// IFLA_LINKINFO, nested, length 16.
		[]byte{16, 0, 18, 0x80},
		// IFLA_INFO_KIND, length 9: "veth" and its NUL, then 3 bytes of
		// padding.
		[]byte{9, 0, 1, 0, 'v', 'e', 't', 'h', 0, 0, 0, 0},
	)
	if got := rtNewLink(1, "veth"); !bytes.Equal(got, want) {
		t.Errorf("got  % x\nwant % x", got, want)
	}
}

func TestRtNewVeth(t *testing.T) {
	want := join(
		// struct nlmsghdr: length 88, RTM_NEWLINK, flags
		// REQUEST|ACK|EXCL|CREATE, seq 1, port id 0.
		[]byte{88, 0, 0, 0, 16, 0, 0x05, 0x06, 1, 0, 0, 0, 0, 0, 0, 0},
		// struct ifinfomsg, all zeros.
		make([]byte, 16),
		// IFLA_IFNAME, length 8: "fp0" and its NUL.
		[]byte{8, 0, 3, 0, 'f', 'p', '0', 0},
		// IFLA_LINKINFO, nested, length 48.
		[]byte{48, 0, 18, 0x80},
		// IFLA_INFO_KIND: "veth", padded.
		[]byte{9, 0, 1, 0, 'v', 'e', 't', 'h', 0, 0, 0, 0},
		// IFLA_INFO_DATA, nested, length 32.
		[]byte{32, 0, 2, 0x80},
		// VETH_INFO_PEER, not marked nested, length 28: a struct ifinfomsg
		// of zeros, then IFLA_IFNAME "fp1".
		[]byte{28, 0, 1, 0},
		make([]byte, 16),
		[]byte{8, 0, 3, 0, 'f', 'p', '1', 0},
	)
	if got := rtNewVeth(1, "fp0", "fp1"); !bytes.Equal(got, want) {
		t.Errorf("got  % x\nwant % x", got, want)
	}
}

func TestRtNewAddr(t *testing.T) {
	want := join(
		// struct nlmsghdr: length 40, RTM_NEWADDR, flags
		// REQUEST|ACK|EXCL|CREATE, seq 2.
		[]byte{40, 0, 0, 0, 20, 0, 0x05, 0x06, 2, 0, 0, 0, 0, 0, 0, 0},
		// struct ifaddrmsg: AF_INET, prefix length 16, no flags, scope
		// universe, index 7 as a u32 in host byte order.
		[]byte{2, 16, 0, 0, 7, 0, 0, 0},
		// IFA_LOCAL, then IFA_ADDRESS: 10.99.0.1.
		[]byte{8, 0, 2, 0, 10, 99, 0, 1},
		[]byte{8, 0, 1, 0, 10, 99, 0, 1},
	)
	if got := rtNewAddr(2, 7, [4]byte{10, 99, 0, 1}, 16); !bytes.Equal(got, want) {
		t.Errorf("got  % x\nwant % x", got, want)
	}
}

func TestNftNewChain(t *testing.T) {
	want := join(
		// struct nlmsghdr: length 48, NFNL_SUBSYS_NFTABLES<<8 |
		// NFT_MSG_NEWCHAIN, flags REQUEST|ACK|CREATE, seq 2.
		[]byte{48, 0, 0, 0, 3, 10, 0x05, 0x04, 2, 0, 0, 0, 0, 0, 0, 0},
		[]byte{1, 0, 0, 0},
		// NFTA_CHAIN_TABLE: "fenice-proof", padded.
		[]byte{17, 0, 1, 0}, []byte("fenice-proof"), []byte{0, 0, 0, 0},
		// NFTA_CHAIN_NAME, length 6: "c" and its NUL, padded.
		[]byte{6, 0, 3, 0, 'c', 0, 0, 0},
	)
	if got := nftNewChain(2); !bytes.Equal(got, want) {
		t.Errorf("got  % x\nwant % x", got, want)
	}
}

func TestNftNewLogRule(t *testing.T) {
	header := func(length byte) []byte {
		// struct nlmsghdr: NFNL_SUBSYS_NFTABLES<<8 | NFT_MSG_NEWRULE, flags
		// REQUEST|ACK|CREATE, seq 3.
		return []byte{length, 0, 0, 0, 6, 10, 0x05, 0x04, 3, 0, 0, 0, 0, 0, 0, 0}
	}
	place := join(
		[]byte{1, 0, 0, 0},
		// NFTA_RULE_TABLE: "fenice-proof", padded.
		[]byte{17, 0, 1, 0}, []byte("fenice-proof"), []byte{0, 0, 0, 0},
		// NFTA_RULE_CHAIN: "c", padded.
		[]byte{6, 0, 2, 0, 'c', 0, 0, 0},
	)
	// NFTA_EXPR_NAME, length 8: "log" and its NUL.
	name := []byte{8, 0, 1, 0, 'l', 'o', 'g', 0}
	// NFTA_LOG_PREFIX, length 11: "proof " and its NUL, padded.
	prefix := join([]byte{11, 0, 2, 0}, []byte("proof "), []byte{0, 0})
	tests := []struct {
		name string
		got  []byte
		want []byte
	}{
		{"group 1", nftNewLogRule(3, true), join(
			header(88),
			place,
			// NFTA_RULE_EXPRESSIONS, nested, length 40, with one
			// NFTA_LIST_ELEM, nested, length 36.
			[]byte{40, 0, 4, 0x80},
			[]byte{36, 0, 1, 0x80},
			name,
			// NFTA_EXPR_DATA, nested, length 24: NFTA_LOG_GROUP 1 as a
			// big-endian u16, padded, then the prefix.
			[]byte{24, 0, 2, 0x80},
			[]byte{6, 0, 1, 0, 0, 1, 0, 0},
			prefix,
		)},
		{"no group", nftNewLogRule(3, false), join(
			header(80),
			place,
			[]byte{32, 0, 4, 0x80},
			[]byte{28, 0, 1, 0x80},
			name,
			// NFTA_EXPR_DATA: only the prefix, and no NFTA_LOG_LEVEL.
			[]byte{16, 0, 2, 0x80},
			prefix,
		)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !bytes.Equal(tt.got, tt.want) {
				t.Errorf("got  % x\nwant % x", tt.got, tt.want)
			}
		})
	}
}

func TestNftNewCTHelper(t *testing.T) {
	want := join(
		// struct nlmsghdr: length 84, NFNL_SUBSYS_NFTABLES<<8 |
		// NFT_MSG_NEWOBJ, flags REQUEST|ACK|CREATE, seq 2, port id 0.
		[]byte{84, 0, 0, 0, 18, 10, 0x05, 0x04, 2, 0, 0, 0, 0, 0, 0, 0},
		// struct nfgenmsg: NFPROTO_INET, version 0, res_id 0.
		[]byte{1, 0, 0, 0},
		// NFTA_OBJ_TABLE, length 17: "fenice-proof" and its NUL, padded.
		[]byte{17, 0, 1, 0}, []byte("fenice-proof"), []byte{0, 0, 0, 0},
		// NFTA_OBJ_NAME, length 8: "ftp" and its NUL.
		[]byte{8, 0, 2, 0, 'f', 't', 'p', 0},
		// NFTA_OBJ_TYPE: NFT_OBJECT_CT_HELPER as a big-endian u32.
		[]byte{8, 0, 3, 0, 0, 0, 0, 3},
		// NFTA_OBJ_DATA, nested, length 28.
		[]byte{28, 0, 4, 0x80},
		// NFTA_CT_HELPER_NAME: "ftp".
		[]byte{8, 0, 1, 0, 'f', 't', 'p', 0},
		// NFTA_CT_HELPER_L3PROTO, length 6: NFPROTO_IPV4 as a big-endian
		// u16, padded.
		[]byte{6, 0, 2, 0, 0, 2, 0, 0},
		// NFTA_CT_HELPER_L4PROTO, length 5: IPPROTO_TCP, padded.
		[]byte{5, 0, 3, 0, 6, 0, 0, 0},
	)
	if got := nftNewCTHelper(2, "ftp", 6); !bytes.Equal(got, want) {
		t.Errorf("got  % x\nwant % x", got, want)
	}
}

func TestNftNewCTExpect(t *testing.T) {
	want := join(
		// struct nlmsghdr: length 100, NFT_MSG_NEWOBJ, flags
		// REQUEST|ACK|CREATE, seq 2.
		[]byte{100, 0, 0, 0, 18, 10, 0x05, 0x04, 2, 0, 0, 0, 0, 0, 0, 0},
		[]byte{1, 0, 0, 0},
		[]byte{17, 0, 1, 0}, []byte("fenice-proof"), []byte{0, 0, 0, 0},
		// NFTA_OBJ_NAME, length 6: "e" and its NUL, padded.
		[]byte{6, 0, 2, 0, 'e', 0, 0, 0},
		// NFTA_OBJ_TYPE: NFT_OBJECT_CT_EXPECT as a big-endian u32.
		[]byte{8, 0, 3, 0, 0, 0, 0, 9},
		// NFTA_OBJ_DATA, nested, length 44.
		[]byte{44, 0, 4, 0x80},
		// NFTA_CT_EXPECT_L3PROTO: NFPROTO_IPV4, big-endian u16.
		[]byte{6, 0, 1, 0, 0, 2, 0, 0},
		// NFTA_CT_EXPECT_L4PROTO: IPPROTO_TCP.
		[]byte{5, 0, 2, 0, 6, 0, 0, 0},
		// NFTA_CT_EXPECT_DPORT: 21, big-endian u16.
		[]byte{6, 0, 3, 0, 0, 21, 0, 0},
		// NFTA_CT_EXPECT_TIMEOUT: 1000 ms, a u32 in host byte order.
		[]byte{8, 0, 4, 0, 0xe8, 0x03, 0, 0},
		// NFTA_CT_EXPECT_SIZE: 1.
		[]byte{5, 0, 5, 0, 1, 0, 0, 0},
	)
	if got := nftNewCTExpect(2); !bytes.Equal(got, want) {
		t.Errorf("got  % x\nwant % x", got, want)
	}
}

func TestCtGetTuple(t *testing.T) {
	header := func(length, seq byte) []byte {
		// struct nlmsghdr: NFNL_SUBSYS_CTNETLINK<<8 | IPCTNL_MSG_CT_GET,
		// flags REQUEST|ACK.
		return []byte{length, 0, 0, 0, 1, 1, 0x05, 0, seq, 0, 0, 0, 0, 0, 0, 0}
	}
	ip := join(
		// CTA_TUPLE_IP, nested: CTA_IP_V4_SRC and CTA_IP_V4_DST.
		[]byte{20, 0, 1, 0x80},
		[]byte{8, 0, 1, 0, 192, 0, 2, 1},
		[]byte{8, 0, 2, 0, 192, 0, 2, 2},
	)
	tests := []struct {
		name string
		got  []byte
		want []byte
	}{
		{"UDP-Lite without ports", ctGetTuple(2, ipprotoUDPLite, false), join(
			header(56, 2),
			// struct nfgenmsg: AF_INET, version 0, res_id 0.
			[]byte{2, 0, 0, 0},
			// CTA_TUPLE_ORIG, nested, length 36.
			[]byte{36, 0, 1, 0x80},
			ip,
			// CTA_TUPLE_PROTO, nested: CTA_PROTO_NUM 136, padded.
			[]byte{12, 0, 2, 0x80},
			[]byte{5, 0, 1, 0, 136, 0, 0, 0},
		)},
		{"UDP with ports", ctGetTuple(1, ipprotoUDP, true), join(
			header(72, 1),
			[]byte{2, 0, 0, 0},
			[]byte{52, 0, 1, 0x80},
			ip,
			// CTA_TUPLE_PROTO: CTA_PROTO_NUM 17, then CTA_PROTO_SRC_PORT 5000
			// and CTA_PROTO_DST_PORT 5001, big-endian u16s, padded.
			[]byte{28, 0, 2, 0x80},
			[]byte{5, 0, 1, 0, 17, 0, 0, 0},
			[]byte{6, 0, 2, 0, 0x13, 0x88, 0, 0},
			[]byte{6, 0, 3, 0, 0x13, 0x89, 0, 0},
		)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !bytes.Equal(tt.got, tt.want) {
				t.Errorf("got  % x\nwant % x", tt.got, tt.want)
			}
		})
	}
}

func TestNftNewFlowtable(t *testing.T) {
	want := join(
		// struct nlmsghdr: length 68, NFT_MSG_NEWFLOWTABLE, flags
		// REQUEST|ACK|CREATE, seq 2.
		[]byte{68, 0, 0, 0, 22, 10, 0x05, 0x04, 2, 0, 0, 0, 0, 0, 0, 0},
		[]byte{1, 0, 0, 0},
		// NFTA_FLOWTABLE_TABLE and NFTA_FLOWTABLE_NAME.
		[]byte{17, 0, 1, 0}, []byte("fenice-proof"), []byte{0, 0, 0, 0},
		[]byte{6, 0, 2, 0, 'f', 0, 0, 0},
		// NFTA_FLOWTABLE_HOOK, nested: NFTA_FLOWTABLE_HOOK_NUM
		// NF_NETDEV_INGRESS and NFTA_FLOWTABLE_HOOK_PRIORITY 0, big-endian.
		[]byte{20, 0, 3, 0x80},
		[]byte{8, 0, 1, 0, 0, 0, 0, 0},
		[]byte{8, 0, 2, 0, 0, 0, 0, 0},
	)
	if got := nftNewFlowtable(2); !bytes.Equal(got, want) {
		t.Errorf("got  % x\nwant % x", got, want)
	}
}

func TestNftBatch(t *testing.T) {
	table := nftNewTable(1)
	want := join(
		// NFNL_MSG_BATCH_BEGIN, REQUEST, seq 0; struct nfgenmsg with
		// res_id NFNL_SUBSYS_NFTABLES in network byte order.
		[]byte{20, 0, 0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		[]byte{0, 0, 0, 10},
		table,
		// NFNL_MSG_BATCH_END.
		[]byte{20, 0, 0, 0, 17, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		[]byte{0, 0, 0, 10},
	)
	if got := nftBatch(table); !bytes.Equal(got, want) {
		t.Errorf("got  % x\nwant % x", got, want)
	}
}

// nlmsgerr is an NLMSG_ERROR answer to the request with sequence number
// seq: struct nlmsghdr, the error as a negative int32, and the request's
// header.
func nlmsgerr(seq uint32, code int32) []byte {
	orig := nlMsg(rtmNewLink, nlmFRequest, seq)
	return nlMsg(nlmsgError, 0, seq, []byte{byte(code), byte(code >> 8), byte(code >> 16), byte(code >> 24)}, orig)
}

func TestReadAnswers(t *testing.T) {
	// An ACK, a message that is no answer, and ENOENT, in one datagram.
	b := join(nlmsgerr(1, 0), nlMsg(rtmNewLink, 0, 9), nlmsgerr(2, -int32(syscall.ENOENT)))
	got, err := readAnswers(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []nlAnswer{{1, 0}, {2, syscall.ENOENT}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, bad := range [][]byte{
		b[:10],                  // shorter than a header
		nlmsgerr(1, 0)[:30],     // the length says 36
		nlMsg(nlmsgError, 0, 1), // no room for the error
		join([]byte{8, 0, 0, 0, 2, 0}, make([]byte, 10)), // a length below the header's
	} {
		if _, err := readAnswers(bad); err == nil {
			t.Errorf("readAnswers(% x) gave no error", bad)
		}
	}
}
