package hardening

// The netlink messages of the nftables and link proofs
// (nft_linux_amd64.go) and of the ARP proofs (arp_linux_amd64.go). No
// build tag: the encoder only builds bytes, so its tests run on the Mac.
// The netlink headers are in host byte order. The values that the kernel
// reads with nla_get_be16 or nla_get_be32 are in network byte order.

import (
	"encoding/binary"
	"errors"
	"syscall"
)

// From the uapi headers of Linux 6.18: linux/netlink.h, linux/rtnetlink.h,
// linux/if_link.h, linux/if_addr.h, linux/veth.h,
// linux/netfilter/nfnetlink.h and
// linux/netfilter/nf_tables.h. The syscall package has only some of them,
// and none on darwin.
const (
	nlmsgHdrLen = 16 // struct nlmsghdr
	nlmsgError  = 2  // NLMSG_ERROR
	nlmFRequest = 0x1
	nlmFAck     = 0x4
	nlmFExcl    = 0x200
	nlmFCreate  = 0x400
	nlaFNested  = 0x8000

	rtmNewLink    = 16 // RTM_NEWLINK
	rtmNewAddr    = 20 // RTM_NEWADDR
	ifInfoMsgLen  = 16 // struct ifinfomsg
	ifAddrMsgLen  = 8  // struct ifaddrmsg
	iflaIfname    = 3  // IFLA_IFNAME
	iflaLinkInfo  = 18 // IFLA_LINKINFO
	iflaInfoKind  = 1  // IFLA_INFO_KIND
	iflaInfoData  = 2  // IFLA_INFO_DATA
	vethInfoPeer  = 1  // VETH_INFO_PEER, linux/veth.h
	ifaAddress    = 1  // IFA_ADDRESS, linux/if_addr.h
	ifaLocal      = 2  // IFA_LOCAL
	nfGenMsgLen   = 4  // struct nfgenmsg
	nfnlBatchBeg  = 16 // NFNL_MSG_BATCH_BEGIN
	nfnlBatchEnd  = 17 // NFNL_MSG_BATCH_END
	nfnlSubsysNFT = 10 // NFNL_SUBSYS_NFTABLES
	nfprotoInet   = 1  // NFPROTO_INET
	nfprotoIPv4   = 2  // NFPROTO_IPV4

	nftMsgNewTable     = 0  // NFT_MSG_NEWTABLE
	nftMsgNewChain     = 3  // NFT_MSG_NEWCHAIN
	nftMsgNewRule      = 6  // NFT_MSG_NEWRULE
	nftMsgNewObj       = 18 // NFT_MSG_NEWOBJ
	nftMsgNewFlowtable = 22 // NFT_MSG_NEWFLOWTABLE
	nftaTableName      = 1  // NFTA_TABLE_NAME
	nftaChainTable     = 1  // NFTA_CHAIN_TABLE
	nftaChainName      = 3  // NFTA_CHAIN_NAME
	nftaRuleTable      = 1  // NFTA_RULE_TABLE
	nftaRuleChain      = 2  // NFTA_RULE_CHAIN
	nftaRuleExprs      = 4  // NFTA_RULE_EXPRESSIONS
	nftaListElem       = 1  // NFTA_LIST_ELEM
	nftaExprName       = 1  // NFTA_EXPR_NAME
	nftaExprData       = 2  // NFTA_EXPR_DATA
	nftaLogGroup       = 1  // NFTA_LOG_GROUP
	nftaLogPrefix      = 2  // NFTA_LOG_PREFIX
	nftaObjTable       = 1  // NFTA_OBJ_TABLE
	nftaObjName        = 2  // NFTA_OBJ_NAME
	nftaObjType        = 3  // NFTA_OBJ_TYPE
	nftaObjData        = 4  // NFTA_OBJ_DATA
	nftObjectCTHelper  = 3  // NFT_OBJECT_CT_HELPER
	nftaCTHelperName   = 1  // NFTA_CT_HELPER_NAME
	nftaCTHelperL3     = 2  // NFTA_CT_HELPER_L3PROTO
	nftaCTHelperL4     = 3  // NFTA_CT_HELPER_L4PROTO
	nftObjectCTExpect  = 9  // NFT_OBJECT_CT_EXPECT
	nftaCTExpectL3     = 1  // NFTA_CT_EXPECT_L3PROTO
	nftaCTExpectL4     = 2  // NFTA_CT_EXPECT_L4PROTO
	nftaCTExpectDport  = 3  // NFTA_CT_EXPECT_DPORT
	nftaCTExpectTime   = 4  // NFTA_CT_EXPECT_TIMEOUT
	nftaCTExpectSize   = 5  // NFTA_CT_EXPECT_SIZE
	ipprotoTCP         = 6  // IPPROTO_TCP
	nftaFlowtableTable = 1  // NFTA_FLOWTABLE_TABLE
	nftaFlowtableName  = 2  // NFTA_FLOWTABLE_NAME
	nftaFlowtableHook  = 3  // NFTA_FLOWTABLE_HOOK
	nftaFlowHookNum    = 1  // NFTA_FLOWTABLE_HOOK_NUM
	nftaFlowHookPrio   = 2  // NFTA_FLOWTABLE_HOOK_PRIORITY
	nfNetdevIngress    = 0  // NF_NETDEV_INGRESS

	nfnlSubsysCT    = 1   // NFNL_SUBSYS_CTNETLINK
	ipctnlMsgCTGet  = 1   // IPCTNL_MSG_CT_GET
	afInet          = 2   // AF_INET
	ctaTupleOrig    = 1   // CTA_TUPLE_ORIG
	ctaTupleIP      = 1   // CTA_TUPLE_IP
	ctaTupleProto   = 2   // CTA_TUPLE_PROTO
	ctaIPv4Src      = 1   // CTA_IP_V4_SRC
	ctaIPv4Dst      = 2   // CTA_IP_V4_DST
	ctaProtoNum     = 1   // CTA_PROTO_NUM
	ctaProtoSrcPort = 2   // CTA_PROTO_SRC_PORT
	ctaProtoDstPort = 3   // CTA_PROTO_DST_PORT
	ipprotoUDP      = 17  // IPPROTO_UDP
	ipprotoUDPLite  = 136 // IPPROTO_UDPLITE
)

// nftProofTable is the inet table that the nftables proofs add, each in a
// network namespace of its own.
const nftProofTable = "fenice-proof"

// nlMsg is one netlink message: a struct nlmsghdr, then the parts of the
// body.
func nlMsg(typ, flags uint16, seq uint32, body ...[]byte) []byte {
	b := make([]byte, nlmsgHdrLen)
	for _, part := range body {
		b = append(b, part...)
	}
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], seq)
	// b[12:16] is the port id, 0: the message goes to the kernel.
	return b
}

// nlAttr is one attribute: a struct nlattr, the data, and zeros up to a
// multiple of 4 bytes. The length in the header does not count the
// padding.
func nlAttr(typ uint16, data ...[]byte) []byte {
	b := make([]byte, 4)
	for _, part := range data {
		b = append(b, part...)
	}
	binary.NativeEndian.PutUint16(b[0:], uint16(len(b)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// nlString is s with the NUL that nla_put_string adds too.
func nlString(s string) []byte { return append([]byte(s), 0) }

func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// nfGenMsg is a struct nfgenmsg: the family, version 0, and the resource
// id in network byte order.
func nfGenMsg(family uint8, resID uint16) []byte {
	return append([]byte{family, 0}, be16(resID)...)
}

// nftBatch puts msgs between the begin and end messages of one nftables
// transaction. Only msgs ask for an ACK; the kernel answers the begin
// message only when it refuses the whole batch.
func nftBatch(msgs ...[]byte) []byte {
	b := nlMsg(nfnlBatchBeg, nlmFRequest, 0, nfGenMsg(0, nfnlSubsysNFT))
	for _, msg := range msgs {
		b = append(b, msg...)
	}
	return append(b, nlMsg(nfnlBatchEnd, nlmFRequest, 0, nfGenMsg(0, nfnlSubsysNFT))...)
}

// nftNew is a request that creates an nftables thing of family inet, such
// as a table.
func nftNew(msg uint16, seq uint32, attrs ...[]byte) []byte {
	body := append([][]byte{nfGenMsg(nfprotoInet, 0)}, attrs...)
	return nlMsg(nfnlSubsysNFT<<8|msg, nlmFRequest|nlmFCreate|nlmFAck, seq, body...)
}

// nftNewTable adds the table nftProofTable.
func nftNewTable(seq uint32) []byte {
	return nftNew(nftMsgNewTable, seq, nlAttr(nftaTableName, nlString(nftProofTable)))
}

// nftNewChain adds the regular chain "c", with no hook, to nftProofTable,
// as `nft add chain inet fenice-proof c` does.
func nftNewChain(seq uint32) []byte {
	return nftNew(nftMsgNewChain, seq,
		nlAttr(nftaChainTable, nlString(nftProofTable)),
		nlAttr(nftaChainName, nlString("c")))
}

// nftNewLogRule adds a rule with one log expression to the chain "c" of
// nftProofTable. With group, it is `log group 1 prefix "proof "`; without,
// `log prefix "proof "`. The kernel reads the group in network byte order.
// The rule has no level: nft_log_init takes the default, warning.
func nftNewLogRule(seq uint32, group bool) []byte {
	var data [][]byte
	if group {
		data = append(data, nlAttr(nftaLogGroup, be16(1)))
	}
	data = append(data, nlAttr(nftaLogPrefix, nlString("proof ")))
	return nftNew(nftMsgNewRule, seq,
		nlAttr(nftaRuleTable, nlString(nftProofTable)),
		nlAttr(nftaRuleChain, nlString("c")),
		nlAttr(nftaRuleExprs|nlaFNested,
			nlAttr(nftaListElem|nlaFNested,
				nlAttr(nftaExprName, nlString("log")),
				nlAttr(nftaExprData|nlaFNested, data...))))
}

// nftNewCTHelper adds a ct helper object to nftProofTable, as
// `nft add ct helper inet fenice-proof h { type "ftp" protocol tcp; l3proto ip; }`
// does.
func nftNewCTHelper(seq uint32, helper string, l4proto uint8) []byte {
	return nftNew(nftMsgNewObj, seq,
		nlAttr(nftaObjTable, nlString(nftProofTable)),
		nlAttr(nftaObjName, nlString(helper)),
		nlAttr(nftaObjType, be32(nftObjectCTHelper)),
		nlAttr(nftaObjData|nlaFNested,
			nlAttr(nftaCTHelperName, nlString(helper)),
			nlAttr(nftaCTHelperL3, be16(nfprotoIPv4)),
			nlAttr(nftaCTHelperL4, []byte{l4proto})))
}

// nftNewCTExpect adds a ct expectation object to nftProofTable, as
// `nft add ct expectation inet fenice-proof e { protocol tcp; dport 21;
// timeout 1s; size 1; l3proto ip; }` does. The kernel reads the timeout,
// in milliseconds, in host byte order (nla_get_u32), and the port in
// network byte order.
func nftNewCTExpect(seq uint32) []byte {
	return nftNew(nftMsgNewObj, seq,
		nlAttr(nftaObjTable, nlString(nftProofTable)),
		nlAttr(nftaObjName, nlString("e")),
		nlAttr(nftaObjType, be32(nftObjectCTExpect)),
		nlAttr(nftaObjData|nlaFNested,
			nlAttr(nftaCTExpectL3, be16(nfprotoIPv4)),
			nlAttr(nftaCTExpectL4, []byte{ipprotoTCP}),
			nlAttr(nftaCTExpectDport, be16(21)),
			nlAttr(nftaCTExpectTime, binary.NativeEndian.AppendUint32(nil, 1000)),
			nlAttr(nftaCTExpectSize, []byte{1})))
}

// nftNewFlowtable adds a flowtable with the ingress hook, priority 0 and
// no devices to nftProofTable. The hook number and priority must be there:
// without them nft_flowtable_parse_hook gives ENOENT too, also on a kernel
// with flowtables.
func nftNewFlowtable(seq uint32) []byte {
	return nftNew(nftMsgNewFlowtable, seq,
		nlAttr(nftaFlowtableTable, nlString(nftProofTable)),
		nlAttr(nftaFlowtableName, nlString("f")),
		nlAttr(nftaFlowtableHook|nlaFNested,
			nlAttr(nftaFlowHookNum, be32(nfNetdevIngress)),
			nlAttr(nftaFlowHookPrio, be32(0))))
}

// ctGetTuple asks ctnetlink for the conntrack entry of the IPv4 tuple
// 192.0.2.1 -> 192.0.2.2 with protocol proto, as `conntrack -G` does.
// With ports, the source port is 5000 and the destination port 5001;
// without, the tuple has no port attributes. The addresses are from
// TEST-NET-1, so no entry has them.
func ctGetTuple(seq uint32, proto uint8, ports bool) []byte {
	protoAttrs := [][]byte{nlAttr(ctaProtoNum, []byte{proto})}
	if ports {
		protoAttrs = append(protoAttrs,
			nlAttr(ctaProtoSrcPort, be16(5000)),
			nlAttr(ctaProtoDstPort, be16(5001)))
	}
	return nlMsg(nfnlSubsysCT<<8|ipctnlMsgCTGet, nlmFRequest|nlmFAck, seq,
		nfGenMsg(afInet, 0),
		nlAttr(ctaTupleOrig|nlaFNested,
			nlAttr(ctaTupleIP|nlaFNested,
				nlAttr(ctaIPv4Src, []byte{192, 0, 2, 1}),
				nlAttr(ctaIPv4Dst, []byte{192, 0, 2, 2})),
			nlAttr(ctaTupleProto|nlaFNested, protoAttrs...)))
}

// rtNewLink creates a link of kind, with a name the kernel picks, as
// `ip link add type <kind>` does. The struct ifinfomsg is all zeros.
func rtNewLink(seq uint32, kind string) []byte {
	return nlMsg(rtmNewLink, nlmFRequest|nlmFCreate|nlmFExcl|nlmFAck, seq,
		make([]byte, ifInfoMsgLen),
		nlAttr(iflaLinkInfo|nlaFNested, nlAttr(iflaInfoKind, nlString(kind))))
}

// rtNewVeth creates a veth pair, name and its peer peer, as
// `ip link add <name> type veth peer name <peer>` does. VETH_INFO_PEER
// holds a struct ifinfomsg for the peer, all zeros, and then the peer's
// attributes (rtnl_nla_parse_ifinfomsg), so it is not a plain nested
// attribute and has no NLA_F_NESTED.
func rtNewVeth(seq uint32, name, peer string) []byte {
	return nlMsg(rtmNewLink, nlmFRequest|nlmFCreate|nlmFExcl|nlmFAck, seq,
		make([]byte, ifInfoMsgLen),
		nlAttr(iflaIfname, nlString(name)),
		nlAttr(iflaLinkInfo|nlaFNested,
			nlAttr(iflaInfoKind, nlString("veth")),
			nlAttr(iflaInfoData|nlaFNested,
				nlAttr(vethInfoPeer, make([]byte, ifInfoMsgLen), nlAttr(iflaIfname, nlString(peer))))))
}

// rtNewAddr adds the IPv4 address addr/prefixLen to the link with index
// index, as `ip addr add <addr>/<prefixLen> dev <link>` does. The struct
// ifaddrmsg is AF_INET, the prefix length, no flags, scope universe (0)
// and the index. IFA_LOCAL is the address itself; on a link that is not
// point to point, IFA_ADDRESS is the same.
func rtNewAddr(seq uint32, index int32, addr [4]byte, prefixLen uint8) []byte {
	msg := []byte{afInet, prefixLen, 0, 0}
	msg = binary.NativeEndian.AppendUint32(msg, uint32(index))
	return nlMsg(rtmNewAddr, nlmFRequest|nlmFCreate|nlmFExcl|nlmFAck, seq,
		msg,
		nlAttr(ifaLocal, addr[:]),
		nlAttr(ifaAddress, addr[:]))
}

// An nlAnswer is one NLMSG_ERROR from the kernel: the sequence number of
// the request it answers, and its error, 0 for an ACK.
type nlAnswer struct {
	seq   uint32
	errno syscall.Errno
}

// readAnswers reads the NLMSG_ERROR messages in b, one datagram from a
// netlink socket, and skips the others. Each holds a struct nlmsgerr: the
// negative errno, then the header of the request.
func readAnswers(b []byte) ([]nlAnswer, error) {
	var answers []nlAnswer
	for len(b) > 0 {
		if len(b) < nlmsgHdrLen {
			return nil, errors.New("netlink: short header")
		}
		n := int(binary.NativeEndian.Uint32(b[0:]))
		if n < nlmsgHdrLen || n > len(b) {
			return nil, errors.New("netlink: bad message length")
		}
		if binary.NativeEndian.Uint16(b[4:]) == nlmsgError {
			if n < nlmsgHdrLen+4 {
				return nil, errors.New("netlink: short error message")
			}
			code := int32(binary.NativeEndian.Uint32(b[nlmsgHdrLen:]))
			answers = append(answers, nlAnswer{binary.NativeEndian.Uint32(b[8:]), syscall.Errno(-code)})
		}
		// Messages start at multiples of 4 bytes.
		b = b[min((n+3)&^3, len(b)):]
	}
	return answers, nil
}
