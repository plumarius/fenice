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
