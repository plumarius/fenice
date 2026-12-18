// Command netprobe is the probe of the ruleset tests of #316. It is test
// code: nothing of tests/jail is in a Host image. make jail-tools builds
// it for linux/amd64 with no cgo, and tests/jail/stage writes it into the
// guests of VM 1 and VM 2. One binary plays four roles:
//
//  1. The guest agent, in the Debian guests of VM 1 and VM 2, started as
//     root by a systemd unit. It runs one command per TCP connection from
//     a fixed list, in its own process; it never runs a shell or another
//     program.
//  2. The Host's client of that agent, run as root inside a VM namespace,
//     from the gateway address and a port of the forward range, as
//     feniced will (ADR 0020).
//  3. Servers and probes in the namespace inet, which plays the LAN and
//     the internet, and listeners in the root and in a VM namespace.
//  4. An NFLOG reader in the root namespace.
//
// Usage:
//
//	netprobe hello
//	netprobe tcp [-src ADDR] [-t SEC] DST PORT
//	netprobe ping [-t SEC] DST
//	netprobe conns [-src ADDR] [-t SEC] [-hold SEC] [-all] [-parallel P] DST PORT N
//	netprobe udpflow [-src ADDR] -sport P [-every MS] DST DPORT SEC
//	netprobe udplisten ADDR PORT SEC
//	netprobe serve [-tcp ADDR:PORT]... [-udp ADDR:PORT]...
//	netprobe raw KIND ARGS...
//	netprobe gre [-t SEC] DST
//	netprobe arp -dev DEV COUNT TARGET
//	netprobe nflog [-t SEC] GROUP...
//	netprobe agent [-listen ADDR:PORT]
//	netprobe call [-t SEC] [-from ADDR] [-ports FIRST-LAST] DST:PORT CMD [ARGS...]
//
// Addresses are IPv4, ports 1 to 65535, and SEC whole seconds. What each
// command does and prints:
//
//   - hello prints "netprobe ready", so a shell can wait for the agent.
//   - tcp makes one TCP connection, within -t seconds (default 2), from
//     ADDR when given, and prints connected, refused, timeout, unreachable
//     (EHOSTUNREACH or ENETUNREACH), or "error ENAME" for another errno.
//   - ping sends one ICMP echo request and prints reply or timeout after
//     -t seconds (default 2).
//   - conns opens up to N TCP connections, P at a time (default 1), each
//     within -t seconds (default 5). It stops at the first that fails,
//     unless -all is given. It prints "opened K of N", then one line per
//     kind of failure with its count, such as "refused 3", then, with
//     -hold above 0, "holding SEC", and keeps the connections open that
//     long.
//   - udpflow sends 16 bytes from ADDR:P (ADDR default 0.0.0.0) to
//     DST:DPORT every MS milliseconds (default 200) for SEC seconds, and
//     prints "replies R errors E": the datagrams that came back, and the
//     reads and writes that failed with an errno, such as the
//     ECONNREFUSED of an ICMP port unreachable.
//   - udplisten counts the datagrams to ADDR:PORT for SEC seconds; it
//     prints listening, then "received K".
//   - serve accepts and holds every TCP connection on each -tcp address,
//     and echoes every datagram on each -udp address, until SIGTERM or
//     SIGINT. It prints serving once every socket is bound.
//   - raw sends one hand-made IPv4 packet, or two for frags, with any
//     source address, and prints "sent P packets". KIND and ARGS are one
//     of: udp, frag1, frags, ipopt, syn or ack, each with SRC DST DPORT;
//     gre SRC DST; icmperr SRC DST QSRC QSPORT QDST QDPORT.
//   - gre sends one GRE packet to DST with the kernel's source address,
//     and prints the first ICMP destination unreachable that quotes it,
//     as "icmp TYPE/CODE from ADDR", or nothing, after -t seconds
//     (default 2).
//   - arp sends COUNT ARP requests (at most 60000) for TARGET on DEV, the
//     i-th from the sender address 10.200.(i/250).(i%250+1), and prints
//     "sent COUNT".
//   - nflog binds to each NFLOG GROUP, prints ready, then for -t seconds
//     (default 10) prints a line per record, such as
//     "group 1 tcp 10.122.1.2:40000 -> 8.8.8.8:443", and overrun when the
//     kernel dropped records.
//   - agent runs commands for call on ADDR:PORT (default 0.0.0.0:7000).
//     It does not run agent, call, serve or nflog.
//   - call sends CMD ARGS to the agent at DST:PORT, prints its output and
//     exits with the command's exit status. It connects from ADDR and a
//     port in FIRST-LAST (default 40000-40999), and waits -t seconds in
//     total (default 30).
//
// Examples, one per role (VM 1's guest is 10.122.1.2, its gateway
// 10.122.1.1):
//
//	netprobe agent
//	ip netns exec vm-1 netprobe call -from 10.122.1.1 10.122.1.2:7000 tcp -t 2 8.8.8.8 443
//	ip netns exec inet netprobe serve -tcp 8.8.8.8:443 -udp 8.8.8.8:53
//	netprobe nflog -t 20 1 2
//
// Exit status: 0 when the command ran, whatever its outcome (timeout is an
// outcome, not an error); 1 when a local step failed, such as a socket
// that could not be made or a bind that failed, with "netprobe: MESSAGE"
// on stderr; 2 on bad usage, with the usage on stderr. call exits with
// the status of the command the agent ran.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const usage = `usage:
  netprobe hello
  netprobe tcp [-src ADDR] [-t SEC] DST PORT
  netprobe ping [-t SEC] DST
  netprobe conns [-src ADDR] [-t SEC] [-hold SEC] [-all] [-parallel P] DST PORT N
  netprobe udpflow [-src ADDR] -sport P [-every MS] DST DPORT SEC
  netprobe udplisten ADDR PORT SEC
  netprobe serve [-tcp ADDR:PORT]... [-udp ADDR:PORT]...
  netprobe raw udp|frag1|frags|ipopt|syn|ack SRC DST DPORT
  netprobe raw gre SRC DST
  netprobe raw icmperr SRC DST QSRC QSPORT QDST QDPORT
  netprobe gre [-t SEC] DST
  netprobe arp -dev DEV COUNT TARGET
  netprobe nflog [-t SEC] GROUP...
  netprobe agent [-listen ADDR:PORT]
  netprobe call [-t SEC] [-from ADDR] [-ports FIRST-LAST] DST:PORT CMD [ARGS...]
`

// The commands the agent refuses: they serve or listen until killed, or
// call another agent.
var notInAgent = map[string]bool{"agent": true, "call": true, "serve": true, "nflog": true}

// The most ARP requests arp sends: arpSender gives 60000 addresses.
const maxARP = 60000

// The file limit main asks for. The cap test of #316 holds more than 4096
// connections in one process.
const nofile = 65536

// A Linux interface name: at most 15 bytes, no "/" and no space.
var ifname = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func main() {
	raiseNofile()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// raiseNofile raises the soft and hard limits on open files to nofile,
// where they are lower. An error is ignored: a user that is not root
// cannot raise the hard limit, and the command may need fewer files.
func raiseNofile() {
	var l syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &l); err != nil {
		return
	}
	l.Cur, l.Max = max(l.Cur, nofile), max(l.Max, nofile)
	_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &l)
}

// run is main with its arguments and output passed in, for the tests.
// SIGTERM and SIGINT end serve and agent with status 0.
func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return dispatch(ctx, args, stdout, stderr, false)
}

// usageError is bad usage: exit status 2.
type usageError string

func (e usageError) Error() string { return string(e) }

func badUsage(format string, a ...any) error {
	return usageError(fmt.Sprintf(format, a...))
}

// exitStatus is the exit status of a command the agent ran, for call.
type exitStatus int

func (e exitStatus) Error() string { return "exit status " + strconv.Itoa(int(e)) }

// dispatch runs the command args[0] and returns its exit status. The
// agent calls it with inAgent set, for each command it runs; so nothing
// it reaches keeps state outside the call.
func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer, inAgent bool) int {
	if len(args) == 0 {
		say(stderr, "netprobe: no command\n%s", usage)
		return 2
	}
	name, rest := args[0], args[1:]
	if inAgent && notInAgent[name] {
		say(stderr, "netprobe: the agent does not run %s\n", name)
		return 2
	}
	var err error
	switch name {
	case "hello":
		err = cmdHello(rest, stdout)
	case "tcp":
		err = cmdTCP(ctx, rest, stdout)
	case "ping":
		err = cmdPing(rest, stdout)
	case "conns":
		err = cmdConns(ctx, rest, stdout)
	case "udpflow":
		err = cmdUDPFlow(rest, stdout)
	case "udplisten":
		err = cmdUDPListen(rest, stdout)
	case "serve":
		err = cmdServe(ctx, rest, stdout)
	case "raw":
		err = cmdRaw(rest, stdout)
	case "gre":
		err = cmdGRE(rest, stdout)
	case "arp":
		err = cmdARP(rest, stdout)
	case "nflog":
		err = cmdNflog(rest, stdout)
	case "agent":
		err = cmdAgent(ctx, rest, stdout)
	case "call":
		err = cmdCall(rest, stdout)
	default:
		err = badUsage("no command %q", name)
	}
	var ue usageError
	var es exitStatus
	switch {
	case err == nil:
		return 0
	case errors.As(err, &es):
		return int(es)
	case errors.As(err, &ue):
		say(stderr, "netprobe: %s: %s\n%s", name, ue, usage)
		return 2
	}
	say(stderr, "netprobe: %s\n", describe(err))
	return 1
}

// flags returns an empty flag set for a command, which neither prints
// nor exits.
func flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parse parses args with fs and returns what follows the flags, which
// must be between least and most arguments (most -1: no limit).
func parse(fs *flag.FlagSet, args []string, least, most int) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		return nil, usageError(err.Error())
	}
	rest := fs.Args()
	if len(rest) < least || (most >= 0 && len(rest) > most) {
		return nil, badUsage("%d arguments", len(rest))
	}
	return rest, nil
}

// addr4 parses an IPv4 address.
func addr4(s string) ([4]byte, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return [4]byte{}, badUsage("%q is not an IPv4 address", s)
	}
	return a.As4(), nil
}

// optAddr4 parses an IPv4 address that may be left out.
func optAddr4(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}
	a, err := addr4(s)
	return netip.AddrFrom4(a), err
}

// port parses a port, 1 to 65535.
func port(s string) (uint16, error) {
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return 0, badUsage("%q is not a port", s)
	}
	return uint16(p), nil
}

// addrPort parses ADDR:PORT, an IPv4 address and a port 1 to 65535.
func addrPort(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || !ap.Addr().Is4() || ap.Port() == 0 {
		return netip.AddrPort{}, badUsage("%q is not an IPv4 ADDR:PORT", s)
	}
	return ap, nil
}

// count parses a whole number from least to most.
func count(s string, least, most int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < least || n > most {
		return 0, badUsage("%q is not a number from %d to %d", s, least, most)
	}
	return n, nil
}

// atLeast checks the value of a number flag.
func atLeast(name string, v, least int) error {
	if v < least {
		return badUsage("-%s %d is below %d", name, v, least)
	}
	return nil
}

// seconds is a whole number of seconds as a duration.
func seconds(n int) time.Duration {
	return time.Duration(n) * time.Second
}

func cmdHello(args []string, out io.Writer) error {
	if _, err := parse(flags("hello"), args, 0, 0); err != nil {
		return err
	}
	say(out, "netprobe ready\n")
	return nil
}

func cmdTCP(ctx context.Context, args []string, out io.Writer) error {
	fs := flags("tcp")
	src := fs.String("src", "", "the source address")
	t := fs.Int("t", 2, "the timeout in seconds")
	rest, err := parse(fs, args, 2, 2)
	if err != nil {
		return err
	}
	if err := atLeast("t", *t, 1); err != nil {
		return err
	}
	from, err := optAddr4(*src)
	if err != nil {
		return err
	}
	dst, err := addr4(rest[0])
	if err != nil {
		return err
	}
	p, err := port(rest[1])
	if err != nil {
		return err
	}
	res, err := tcpOnce(ctx, from, netip.AddrPortFrom(netip.AddrFrom4(dst), p), seconds(*t))
	if err != nil {
		return err
	}
	say(out, "%s\n", res)
	return nil
}

func cmdPing(args []string, out io.Writer) error {
	fs := flags("ping")
	t := fs.Int("t", 2, "the timeout in seconds")
	rest, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	if err := atLeast("t", *t, 1); err != nil {
		return err
	}
	dst, err := addr4(rest[0])
	if err != nil {
		return err
	}
	ok, err := ping(dst, seconds(*t))
	if err != nil {
		return err
	}
	if ok {
		say(out, "reply\n")
	} else {
		say(out, "timeout\n")
	}
	return nil
}

func cmdConns(ctx context.Context, args []string, out io.Writer) error {
	fs := flags("conns")
	src := fs.String("src", "", "the source address")
	o := connsOpts{}
	fs.IntVar(&o.timeout, "t", 5, "the timeout of each connect in seconds")
	fs.IntVar(&o.hold, "hold", 0, "how long to keep the connections, in seconds")
	fs.BoolVar(&o.all, "all", false, "try all N, also after a failure")
	fs.IntVar(&o.parallel, "parallel", 1, "connects at a time")
	rest, err := parse(fs, args, 3, 3)
	if err != nil {
		return err
	}
	if err := errors.Join(atLeast("t", o.timeout, 1), atLeast("hold", o.hold, 0), atLeast("parallel", o.parallel, 1)); err != nil {
		return usageError(err.Error())
	}
	if o.src, err = optAddr4(*src); err != nil {
		return err
	}
	dst, err := addr4(rest[0])
	if err != nil {
		return err
	}
	p, err := port(rest[1])
	if err != nil {
		return err
	}
	o.dst = netip.AddrPortFrom(netip.AddrFrom4(dst), p)
	if o.n, err = count(rest[2], 1, 1<<20); err != nil {
		return err
	}
	return conns(ctx, o, out)
}

func cmdUDPFlow(args []string, out io.Writer) error {
	fs := flags("udpflow")
	src := fs.String("src", "0.0.0.0", "the source address")
	sport := fs.Int("sport", 0, "the source port")
	every := fs.Int("every", 200, "milliseconds between datagrams")
	rest, err := parse(fs, args, 3, 3)
	if err != nil {
		return err
	}
	if *sport < 1 || *sport > 65535 {
		return badUsage("-sport %d is not a port", *sport)
	}
	if err := atLeast("every", *every, 1); err != nil {
		return err
	}
	from, err := addr4(*src)
	if err != nil {
		return err
	}
	dst, err := addr4(rest[0])
	if err != nil {
		return err
	}
	p, err := port(rest[1])
	if err != nil {
		return err
	}
	n, err := count(rest[2], 1, 1<<20)
	if err != nil {
		return err
	}
	replies, errs, err := udpFlow(
		netip.AddrPortFrom(netip.AddrFrom4(from), uint16(*sport)),
		netip.AddrPortFrom(netip.AddrFrom4(dst), p),
		time.Duration(*every)*time.Millisecond, seconds(n))
	if err != nil {
		return err
	}
	say(out, "replies %d errors %d\n", replies, errs)
	return nil
}

func cmdUDPListen(args []string, out io.Writer) error {
	rest, err := parse(flags("udplisten"), args, 3, 3)
	if err != nil {
		return err
	}
	a, err := addr4(rest[0])
	if err != nil {
		return err
	}
	p, err := port(rest[1])
	if err != nil {
		return err
	}
	n, err := count(rest[2], 1, 1<<20)
	if err != nil {
		return err
	}
	return udpListen(netip.AddrPortFrom(netip.AddrFrom4(a), p), seconds(n), out)
}

// addrs is a flag that may be given more than once, each an IPv4
// ADDR:PORT.
type addrs []netip.AddrPort

func (a *addrs) String() string { return fmt.Sprint(*a) }

func (a *addrs) Set(s string) error {
	ap, err := addrPort(s)
	if err != nil {
		return err
	}
	*a = append(*a, ap)
	return nil
}

func cmdServe(ctx context.Context, args []string, out io.Writer) error {
	fs := flags("serve")
	var tcps, udps addrs
	fs.Var(&tcps, "tcp", "a TCP address to accept on")
	fs.Var(&udps, "udp", "a UDP address to echo on")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if len(tcps)+len(udps) == 0 {
		return badUsage("no -tcp or -udp")
	}
	return serve(ctx, tcps, udps, out)
}

func cmdRaw(args []string, out io.Writer) error {
	if len(args) == 0 {
		return badUsage("no KIND")
	}
	r := rawPacket{kind: args[0]}
	n, ok := rawArgs[r.kind]
	if !ok {
		return badUsage("no packet %q", r.kind)
	}
	a := args[1:]
	if len(a) != n {
		return badUsage("raw %s takes %d arguments, not %d", r.kind, n, len(a))
	}
	var err error
	if r.src, err = addr4(a[0]); err != nil {
		return err
	}
	if r.dst, err = addr4(a[1]); err != nil {
		return err
	}
	switch n {
	case 3:
		if r.dport, err = port(a[2]); err != nil {
			return err
		}
	case 6:
		if r.qsrc, err = addr4(a[2]); err != nil {
			return err
		}
		if r.qsport, err = port(a[3]); err != nil {
			return err
		}
		if r.qdst, err = addr4(a[4]); err != nil {
			return err
		}
		if r.qdport, err = port(a[5]); err != nil {
			return err
		}
	}
	r.seq, r.ack = randUint32(), randUint32()
	pkts, err := r.build()
	if err != nil {
		return err
	}
	sent, err := sendRaw(r.dst, pkts)
	if err != nil {
		return err
	}
	say(out, "sent %d packets\n", sent)
	return nil
}

func cmdGRE(args []string, out io.Writer) error {
	fs := flags("gre")
	t := fs.Int("t", 2, "how long to wait for an ICMP error, in seconds")
	rest, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	if err := atLeast("t", *t, 1); err != nil {
		return err
	}
	dst, err := addr4(rest[0])
	if err != nil {
		return err
	}
	// The kernel writes the outer header with the real source address;
	// the inner packet only has to be a valid one, so it is from 0.0.0.0.
	line, err := greProbe(dst, gre([4]byte{}, dst), seconds(*t))
	if err != nil {
		return err
	}
	say(out, "%s\n", line)
	return nil
}

func cmdARP(args []string, out io.Writer) error {
	fs := flags("arp")
	dev := fs.String("dev", "", "the interface")
	rest, err := parse(fs, args, 2, 2)
	if err != nil {
		return err
	}
	if !ifname.MatchString(*dev) {
		return badUsage("-dev %q is not an interface name", *dev)
	}
	n, err := count(rest[0], 1, maxARP)
	if err != nil {
		return err
	}
	target, err := addr4(rest[1])
	if err != nil {
		return err
	}
	if err := sendARP(*dev, n, target); err != nil {
		return err
	}
	say(out, "sent %d\n", n)
	return nil
}

func cmdNflog(args []string, out io.Writer) error {
	fs := flags("nflog")
	t := fs.Int("t", 10, "how long to read records, in seconds")
	rest, err := parse(fs, args, 1, -1)
	if err != nil {
		return err
	}
	if err := atLeast("t", *t, 1); err != nil {
		return err
	}
	groups := make([]uint16, len(rest))
	for i, s := range rest {
		g, err := count(s, 0, 65535)
		if err != nil {
			return err
		}
		groups[i] = uint16(g)
	}
	return nflog(groups, seconds(*t), out)
}

func cmdAgent(ctx context.Context, args []string, out io.Writer) error {
	fs := flags("agent")
	listen := fs.String("listen", "0.0.0.0:7000", "the address to listen on")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	ap, err := addrPort(*listen)
	if err != nil {
		return err
	}
	return agent(ctx, ap, out)
}

func cmdCall(args []string, out io.Writer) error {
	fs := flags("call")
	t := fs.Int("t", 30, "how long to wait in total, in seconds")
	from := fs.String("from", "", "the source address")
	ports := fs.String("ports", "40000-40999", "the source ports")
	rest, err := parse(fs, args, 2, -1)
	if err != nil {
		return err
	}
	if err := atLeast("t", *t, 1); err != nil {
		return err
	}
	src, err := optAddr4(*from)
	if err != nil {
		return err
	}
	first, last, ok := strings.Cut(*ports, "-")
	if !ok {
		return badUsage("-ports %q is not FIRST-LAST", *ports)
	}
	lo, err := port(first)
	if err != nil {
		return err
	}
	hi, err := port(last)
	if err != nil {
		return err
	}
	if lo > hi {
		return badUsage("-ports %q is not FIRST-LAST", *ports)
	}
	dst, err := addrPort(rest[0])
	if err != nil {
		return err
	}
	for _, a := range rest[1:] {
		if strings.ContainsAny(a, "\r\n") {
			return badUsage("%q has a line break", a)
		}
	}
	return call(callOpts{src: src, lo: lo, hi: hi, dst: dst, line: strings.Join(rest[1:], " "), wait: seconds(*t)}, out)
}

// errnoNames names the errnos a probe may meet, so the output says
// "error EPERM" rather than a message whose wording changes.
var errnoNames = map[syscall.Errno]string{
	syscall.EPERM:           "EPERM",
	syscall.ENOENT:          "ENOENT",
	syscall.EINTR:           "EINTR",
	syscall.EACCES:          "EACCES",
	syscall.EAGAIN:          "EAGAIN",
	syscall.ENOMEM:          "ENOMEM",
	syscall.EBUSY:           "EBUSY",
	syscall.EEXIST:          "EEXIST",
	syscall.ENODEV:          "ENODEV",
	syscall.EINVAL:          "EINVAL",
	syscall.ENFILE:          "ENFILE",
	syscall.EMFILE:          "EMFILE",
	syscall.EPIPE:           "EPIPE",
	syscall.EMSGSIZE:        "EMSGSIZE",
	syscall.ENOPROTOOPT:     "ENOPROTOOPT",
	syscall.EPROTONOSUPPORT: "EPROTONOSUPPORT",
	syscall.EOPNOTSUPP:      "EOPNOTSUPP",
	syscall.EAFNOSUPPORT:    "EAFNOSUPPORT",
	syscall.EADDRINUSE:      "EADDRINUSE",
	syscall.EADDRNOTAVAIL:   "EADDRNOTAVAIL",
	syscall.ENETDOWN:        "ENETDOWN",
	syscall.ENETUNREACH:     "ENETUNREACH",
	syscall.ENETRESET:       "ENETRESET",
	syscall.ECONNABORTED:    "ECONNABORTED",
	syscall.ECONNRESET:      "ECONNRESET",
	syscall.ENOBUFS:         "ENOBUFS",
	syscall.EISCONN:         "EISCONN",
	syscall.ENOTCONN:        "ENOTCONN",
	syscall.ETIMEDOUT:       "ETIMEDOUT",
	syscall.ECONNREFUSED:    "ECONNREFUSED",
	syscall.EHOSTDOWN:       "EHOSTDOWN",
	syscall.EHOSTUNREACH:    "EHOSTUNREACH",
}

// errnoName returns the name of e, or "errno N" for one not in the table.
func errnoName(e syscall.Errno) string {
	if name, ok := errnoNames[e]; ok {
		return name
	}
	return "errno " + strconv.Itoa(int(e))
}

// describe adds the errno's name to an error, so a test can look for
// "EPERM" whatever the message's wording.
func describe(err error) string {
	var e syscall.Errno
	if !errors.As(err, &e) {
		return err.Error()
	}
	return fmt.Sprintf("%v (%s)", err, errnoName(e))
}

// say prints a line of output. Each call is one write, and nothing
// buffers it: in the agent the writer is the TCP connection, and the
// shell reads the lines as they come. There is nothing to do when the
// write fails.
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
