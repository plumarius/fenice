package hardening

import (
	"fmt"
	"runtime"
	"syscall"
)

// The proofs of the netfilter and link options that ADR 0013 keeps off.
// Each runs as root in a new network namespace, so what it adds goes away
// with the child. Each has a control that must work first: a broken
// encoder then fails the control, instead of passing as "the feature is
// missing".

// newNetns moves this thread into a new network namespace. The namespace
// belongs to this thread only; the child exits after the try, so the
// thread stays locked.
func newNetns() error {
	runtime.LockOSThread()
	return syscall.Unshare(syscall.CLONE_NEWNET)
}

// nlTalk sends msg on a new netlink socket of protocol proto, and gives the
// kernel's answer to the request with sequence number seq: 0 for an ACK, or
// its errno. An error answer to any other request, such as the begin
// message of a batch that the kernel refused as a whole, is an error.
func nlTalk(proto int, msg []byte, seq uint32) (syscall.Errno, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return 0, err
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, err
	}
	buf := make([]byte, 1<<16)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return 0, err
		}
		answers, err := readAnswers(buf[:n])
		if err != nil {
			return 0, err
		}
		for _, a := range answers {
			if a.seq == seq {
				return a.errno, nil
			}
			if a.errno != 0 {
				return 0, fmt.Errorf("request %d: %w", a.seq, a.errno)
			}
		}
	}
}

// nftControl adds the inet table nftProofTable and then each of msgs in
// one batch, and wants an ACK for the last request, sequence number seq.
// An error for an earlier request fails it too (nlTalk). It shows that
// nftables is there and that the batch is well formed. The table stays
// for the try, so an ENOENT there cannot mean "no such table".
func nftControl(seq uint32, msgs ...[]byte) error {
	errno, err := nlTalk(syscall.NETLINK_NETFILTER, nftBatch(append([][]byte{nftNewTable(1)}, msgs...)...), seq)
	if err == nil && errno != 0 {
		err = errno
	}
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return nil
}

// tryCTHelper adds an nftables ct helper object for the conntrack helper
// name, such as "ftp". With the helper off, nft_ct_helper_obj_init finds
// no helper of that name and, with MODULES off, asks for no module, so it
// gives ENOENT. A kernel with the helper adds the object; one with modules
// loads nf_conntrack_<name> first. The control adds a ct expectation
// object, whose type NFT_CT registers together with the ct helper type
// (nft_ct_module_init). Without NFT_CT, nft_obj_type_get gives the same
// ENOENT for the helper, so the control shows that the ENOENT is about
// the helper, not the object type.
func tryCTHelper(name string, l4proto uint8) func() error {
	return func() error {
		if err := newNetns(); err != nil {
			return fmt.Errorf("control: %w", err)
		}
		if err := nftControl(2, nftNewCTExpect(2)); err != nil {
			return err
		}
		errno, err := nlTalk(syscall.NETLINK_NETFILTER, nftBatch(nftNewCTHelper(3, name, l4proto)), 3)
		if err != nil {
			return err
		}
		return wantErrno(errnoOf(errno), syscall.ENOENT)
	}
}

// tryFlowtable adds an inet flowtable. With NF_FLOW_TABLE off, no
// flowtable type is registered for the family, and nf_tables_newflowtable
// gives ENOENT before it reads the hook. A kernel with flowtables adds it;
// one with modules loads nf_flow_table_inet first.
func tryFlowtable() error {
	if err := newNetns(); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if err := nftControl(1); err != nil {
		return err
	}
	errno, err := nlTalk(syscall.NETLINK_NETFILTER, nftBatch(nftNewFlowtable(2)), 2)
	if err != nil {
		return err
	}
	return wantErrno(errnoOf(errno), syscall.ENOENT)
}

// trySyslogLog adds an nftables rule with a log expression and no group,
// which logs through the syslog logger. With NF_LOG_SYSLOG off, no logger
// of that type is registered, so nf_logger_find_get in nft_log_init gives
// ENOENT. With MODULES off, nft_log_modprobe gives ENOENT too and leaves
// the error as it is. A kernel with the logger adds the rule; one with
// modules loads nf_log_syslog first. The control adds a chain and the same
// rule with group 1, which logs through nfnetlink_log: that shows the log
// expression and the rule are well formed. The rule must not have level
// audit: nft_log_init skips the logger lookup for it, so it would load
// on any kernel.
func trySyslogLog() error {
	if err := newNetns(); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if err := nftControl(3, nftNewChain(2), nftNewLogRule(3, true)); err != nil {
		return err
	}
	errno, err := nlTalk(syscall.NETLINK_NETFILTER, nftBatch(nftNewLogRule(4, false)), 4)
	if err != nil {
		return err
	}
	return wantErrno(errnoOf(errno), syscall.ENOENT)
}

// tryNewLink creates a link of kind, such as "macvlan". With its driver
// off and MODULES off, rtnl_newlink finds no link ops for the kind and
// gives EOPNOTSUPP. A kernel with the driver gets past that: it creates the
// link, or refuses the missing lower device or attributes with another
// error. The control creates a veth pair, which the Host has.
func tryNewLink(kind string) func() error {
	return func() error {
		if err := newNetns(); err != nil {
			return fmt.Errorf("control: %w", err)
		}
		errno, err := nlTalk(syscall.NETLINK_ROUTE, rtNewLink(1, "veth"), 1)
		if err == nil && errno != 0 {
			err = errno
		}
		if err != nil {
			return fmt.Errorf("control: new veth: %w", err)
		}
		errno, err = nlTalk(syscall.NETLINK_ROUTE, rtNewLink(2, kind), 2)
		if err != nil {
			return err
		}
		return wantErrno(errnoOf(errno), syscall.EOPNOTSUPP)
	}
}

// tryUDPLiteTuple asks ctnetlink for a UDP-Lite entry with a tuple that has
// no ports. With UDP-Lite tracking on, ctnetlink_parse_tuple_proto hands
// the tuple to the UDP-Lite tracker, whose nf_ct_port_nlattr_to_tuple
// wants both ports and gives EINVAL. With it off, the generic tracker
// reads no ports, so the lookup runs and finds no entry: ENOENT. The
// control asks for a UDP tuple with both ports, which must find no entry
// either; that shows the request is well formed. The request only reads,
// so it runs in the Host's own network namespace.
func tryUDPLiteTuple() error {
	errno, err := nlTalk(syscall.NETLINK_NETFILTER, ctGetTuple(1, ipprotoUDP, true), 1)
	if err == nil && errno != syscall.ENOENT {
		err = fmt.Errorf("got %v, want ENOENT", errnoOf(errno))
	}
	if err != nil {
		return fmt.Errorf("control: UDP tuple: %w", err)
	}
	errno, err = nlTalk(syscall.NETLINK_NETFILTER, ctGetTuple(2, ipprotoUDPLite, false), 2)
	if err != nil {
		return err
	}
	return wantErrno(errnoOf(errno), syscall.ENOENT)
}
