package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/plumarius/fenice/internal/dnsworker"
	"github.com/plumarius/fenice/internal/oplog"
)

// The sockets that the launcher hands to feniced dns-worker: file descriptors
// 3 and 4 are the first two of ExtraFiles (os/exec).
const (
	dnsUDPFile = 3
	dnsTCPFile = 4
)

// dnsWorker runs "feniced dns-worker", the DNS forwarder of one VM. feniced
// starts it, not a person: both sockets are already bound to the VM's
// gateway. The lookups go to stdout, one JSON object per line. Errors go to
// stderr. It returns the exit status.
func dnsWorker(args []string) int {
	flags := flag.NewFlagSet("feniced dns-worker", flag.ExitOnError)
	vm := flags.Int("vm", 0, "the VM's short id")
	var addr netip.AddrPort
	flags.TextVar(&addr, "upstream", addr, "the address and port of the public resolver, such as 1.1.1.1:53")
	_ = flags.Parse(args) // it exits on an error
	if !addr.Addr().Is4() || *vm < 1 {
		_, _ = fmt.Fprintln(os.Stderr, "feniced dns-worker: need -vm ID and -upstream IPv4:PORT")
		return 2
	}

	// Without this, Go ends the process when the reader of stdout is gone.
	signal.Ignore(syscall.SIGPIPE)
	udp, tcp, err := dnsSockets()
	if err == nil {
		err = dnsworker.Run(context.Background(), dnsworker.Config{VM: *vm, UDP: udp, TCP: tcp, Upstream: addr, Log: os.Stdout})
	}
	log := slog.New(oplog.NewHandler(os.Stderr, nil)).With(oplog.Component("dns-worker"), oplog.VMIdx(*vm))
	log.Error("DNS worker stopped", oplog.Err(err))
	return 1
}

// dnsSockets returns the two sockets from the launcher.
func dnsSockets() (net.PacketConn, net.Listener, error) {
	udpFile, tcpFile := os.NewFile(dnsUDPFile, "dns-udp"), os.NewFile(dnsTCPFile, "dns-tcp")
	// The net package works on a copy of each descriptor.
	defer func() { _ = udpFile.Close() }()
	defer func() { _ = tcpFile.Close() }()

	udp, err := net.FilePacketConn(udpFile)
	if err != nil {
		return nil, nil, fmt.Errorf("file descriptor %d: %w", dnsUDPFile, err)
	}
	tcp, err := net.FileListener(tcpFile)
	if err != nil {
		return nil, nil, fmt.Errorf("file descriptor %d: %w", dnsTCPFile, err)
	}
	return udp, tcp, nil
}
