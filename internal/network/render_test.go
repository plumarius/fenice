package network

import (
	"fmt"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/plumarius/fenice/internal/vmnet"
)

// The example values of the tests, inside the default prefixes of
// ADR 0017.
var (
	exampleRoot = Root{
		Uplink:      "eth0",
		FenicedPort: 8443,
		VMPrefix:    netip.MustParsePrefix("10.122.0.0/16"),
		LinkPrefix:  netip.MustParsePrefix("10.123.0.0/16"),
	}
	exampleVM = VM{
		ID:       3,
		Veth:     "vf-3",
		Guest:    netip.MustParseAddr("10.122.3.2"),
		Resolver: netip.MustParseAddr("10.123.3.1"),
	}
	exampleNS = VMNamespace{
		Guest:        netip.MustParseAddr("10.122.3.2"),
		Gateway:      netip.MustParseAddr("10.122.3.1"),
		Resolver:     netip.MustParseAddr("10.123.3.1"),
		ForwardFirst: 40000,
		ForwardLast:  40999,
	}
)

func TestRenderRefusesBadValues(t *testing.T) {
	root := func(f func(*Root)) func() error {
		return func() error {
			r := exampleRoot
			f(&r)
			_, err := RenderRoot(r)
			return err
		}
	}
	vm := func(f func(*VM)) func() error {
		return func() error {
			v := exampleVM
			f(&v)
			_, errAdd := RenderVMAdd(v)
			_, errDel := RenderVMDel(v)
			if (errAdd == nil) != (errDel == nil) {
				return fmt.Errorf("add says %v, del says %v", errAdd, errDel)
			}
			return errAdd
		}
	}
	ns := func(f func(*VMNamespace)) func() error {
		return func() error {
			n := exampleNS
			f(&n)
			_, err := RenderVMNamespace(n)
			return err
		}
	}
	for _, c := range []struct {
		name   string
		render func() error
	}{
		{"uplink with a space", root(func(r *Root) { r.Uplink = "eth0 accept" })},
		{"uplink with a quote", root(func(r *Root) { r.Uplink = `eth0" accept` })},
		{"uplink with a star", root(func(r *Root) { r.Uplink = "eth*" })},
		{"uplink of 16 bytes", root(func(r *Root) { r.Uplink = "abcdefghijklmnop" })},
		{"empty uplink", root(func(r *Root) { r.Uplink = "" })},
		{"feniced port 0", root(func(r *Root) { r.FenicedPort = 0 })},
		{"VM prefix not a /16", root(func(r *Root) { r.VMPrefix = netip.MustParsePrefix("10.122.0.0/15") })},
		{"VM prefix with host bits", root(func(r *Root) { r.VMPrefix = netip.MustParsePrefix("10.122.3.0/16") })},
		{"link prefix in IPv6", root(func(r *Root) { r.LinkPrefix = netip.MustParsePrefix("fd00::/16") })},
		{"no link prefix", root(func(r *Root) { r.LinkPrefix = netip.Prefix{} })},
		{"VM prefix outside the private ranges", root(func(r *Root) { r.VMPrefix = netip.MustParsePrefix("198.18.0.0/16") })},
		{"link prefix in CGNAT", root(func(r *Root) { r.LinkPrefix = netip.MustParsePrefix("100.64.0.0/16") })},
		{"VM prefix equal to the link prefix", root(func(r *Root) { r.LinkPrefix = r.VMPrefix })},
		{"id 0", vm(func(v *VM) { v.ID = 0 })},
		{"id above MaxID", vm(func(v *VM) { v.ID = MaxID + 1 })},
		{"negative id", vm(func(v *VM) { v.ID = -3 })},
		{"veth with a space", vm(func(v *VM) { v.Veth = "vf 3" })},
		{"veth with a brace", vm(func(v *VM) { v.Veth = "vf-3}" })},
		{"guest in IPv6", vm(func(v *VM) { v.Guest = netip.MustParseAddr("fd00::2") })},
		{"guest mapped into IPv6", vm(func(v *VM) { v.Guest = netip.MustParseAddr("::ffff:10.122.3.2") })},
		{"no resolver", vm(func(v *VM) { v.Resolver = netip.Addr{} })},
		{"gateway in IPv6", ns(func(n *VMNamespace) { n.Gateway = netip.MustParseAddr("fd00::1") })},
		{"first forward port 0", ns(func(n *VMNamespace) { n.ForwardFirst = 0 })},
		{"forward ports reversed", ns(func(n *VMNamespace) { n.ForwardFirst, n.ForwardLast = 40999, 40000 })},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.render(); err == nil {
				t.Error("rendered; want an error")
			}
		})
	}
}

func TestRenderTakesTheEdgesOfTheIDRange(t *testing.T) {
	for _, id := range []int{MinID, MaxID} {
		v := exampleVM
		v.ID = id
		b, err := RenderVMAdd(v)
		if err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
		if want := fmt.Sprintf("log group %d snaplen", 100+id); !strings.Contains(string(b), want) {
			t.Errorf("id %d: no %q in\n%s", id, want, b)
		}
	}
}

// rendered returns the example files, rendered, by template name.
func rendered(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, render := range map[string]func() ([]byte, error){
		"fenice.nft.tmpl":    func() ([]byte, error) { return RenderRoot(exampleRoot) },
		"vm-add.nft.tmpl":    func() ([]byte, error) { return RenderVMAdd(exampleVM) },
		"vm-del.nft.tmpl":    func() ([]byte, error) { return RenderVMDel(exampleVM) },
		"fenice_vm.nft.tmpl": func() ([]byte, error) { return RenderVMNamespace(exampleNS) },
	} {
		b, err := render()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = string(b)
	}
	return out
}

// sources returns the templates as they are in nft/, by name.
func sources(t *testing.T) map[string]string {
	t.Helper()
	names, err := fs.Glob(files, "nft/*.nft.tmpl")
	if err != nil || len(names) != 4 {
		t.Fatalf("templates: %v, %v; want 4", names, err)
	}
	out := map[string]string{}
	for _, n := range names {
		b, err := fs.ReadFile(files, n)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimPrefix(n, "nft/")] = string(b)
	}
	return out
}

// statements returns the lines of an nft file without comments,
// indentation or empty lines, and without the named counters: the
// counter declarations and each rule's 'counter name "..."' are checked
// by TestEveryDropIsCounted, so the other tests read the rules alone.
// The files hold no "#" inside a string.
func statements(text string) []string {
	var out []string
	for _, l := range rawStatements(text) {
		if counterDecl.MatchString(l) {
			continue
		}
		out = append(out, strings.TrimSpace(counterRef.ReplaceAllString(l, " ")))
	}
	return out
}

var (
	counterDecl = regexp.MustCompile(`^counter (\S+) \{\}$`)
	counterRef  = regexp.MustCompile(`(?:^| )counter name "([^"]+)" ?`)
)

// rawStatements is statements with the named counters left in.
func rawStatements(text string) []string {
	var out []string
	for l := range strings.Lines(text) {
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = l[:i]
		}
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// block returns the statements inside "head {" ... "}", such as the
// body of "chain input", or nil when there is no such block.
func block(text, head string) []string {
	return blockOf(statements(text), head)
}

func blockOf(lines []string, head string) []string {
	start := slices.Index(lines, head+" {")
	if start < 0 {
		return nil
	}
	depth := 0
	for i := start; i < len(lines); i++ {
		depth += strings.Count(lines[i], "{") - strings.Count(lines[i], "}")
		if depth == 0 {
			return lines[start+1 : i]
		}
	}
	return nil
}

// inOrder fails unless lines holds a line matching each pattern, in the
// order given. With next, each match must be the line right after the
// one before.
func inOrder(lines []string, next bool, patterns ...string) error {
	i := 0
	for n, p := range patterns {
		re := regexp.MustCompile("^" + p + "$")
		found := false
		for ; i < len(lines); i++ {
			if re.MatchString(lines[i]) {
				found = true
				i++
				break
			}
			if next && n > 0 {
				break
			}
		}
		if !found {
			return fmt.Errorf("no line %q in order in:\n%s", p, strings.Join(lines, "\n"))
		}
	}
	return nil
}

// TestRuleset checks that each rule of #134 is in the rendered files: the
// 13 rules of the root table and the additions to the VM namespace's
// table, so a later edit cannot drop one without a test naming it.
func TestRuleset(t *testing.T) {
	r := rendered(t)
	root, add, vmns := r["fenice.nft.tmpl"], r["vm-add.nft.tmpl"], r["fenice_vm.nft.tmpl"]
	vmChain := block(add, "chain vm_3")
	for _, c := range []struct {
		name  string
		check func() error
	}{
		{"1 every base chain of the root table drops what is not IPv4 first", func() error {
			return nfprotoFirst(root, 5)
		}},
		{"2 anti-spoof at -450 with policy drop, only vm_src from other interfaces", func() error {
			return inOrder(block(root, "chain antispoof"), true,
				`type filter hook prerouting priority -450; policy drop;`,
				`meta nfproto != ipv4 drop`,
				`iifname "eth0" ip saddr \{ 10\.122\.0\.0/16, 10\.123\.0\.0/16 \} drop`,
				`iifname \{ "eth0", "lo" \} accept`,
				`ip frag-off & 0x3fff != 0 drop`,
				`iifname \. ip saddr @vm_src accept`)
		}},
		{"3 no interface name pattern", func() error { return noPattern(sources(t)) }},
		{"4a input drops every interface but the uplink and lo first", func() error {
			return inOrder(block(root, "chain input"), true,
				`type filter hook input priority filter; policy drop;`,
				`meta nfproto != ipv4 drop`,
				`iifname != \{ "eth0", "lo" \} drop`)
		}},
		{"4b feniced's port takes a capped number of connections per source", func() error {
			return inOrder(block(root, "chain input"), true,
				`iifname "eth0" tcp dport 8443 ct state new add @feniced_conns \{ ip saddr ct count over \d+ \} drop`,
				`iifname "eth0" tcp dport 8443 ct state new accept`)
		}},
		{"5a forward drops invalid packets first", func() error {
			return inOrder(block(root, "chain forward"), true,
				`meta nfproto != ipv4 drop`,
				`ct state invalid drop`)
		}},
		{"5b forward accepts established, and related only from the uplink", func() error {
			lines := block(root, "chain forward")
			if err := inOrder(lines, false, `ct state established accept`, `iifname "eth0" ct state related accept`); err != nil {
				return err
			}
			accepts := slices.DeleteFunc(slices.Clone(lines), func(l string) bool {
				return !strings.Contains(l, "related") || !strings.HasSuffix(l, "accept")
			})
			if len(accepts) != 1 {
				return fmt.Errorf("%d lines in forward accept related; want 1: %q", len(accepts), accepts)
			}
			return nil
		}},
		{"5c forward drops related from other interfaces before any VM chain", func() error {
			return inOrder(block(root, "chain forward"), false,
				`iifname "eth0" ct state related accept`,
				`ct state related drop`,
				`iifname vmap @egress`)
		}},
		{"5e forward drops a guest SYN that conntrack calls established, before it accepts established", func() error {
			return inOrder(block(root, "chain forward"), false,
				`ct state invalid drop`,
				`iifname != "eth0" tcp flags & \(syn \| ack\) == syn ct state established drop`,
				`ct state established accept`)
		}},
		{"5f a later packet of an accepted flow skips the VM chain, so limit and log count connections", func() error {
			return inOrder(block(root, "chain forward"), false,
				`ct state established accept`,
				`ct state new ct status confirmed accept`,
				`iifname vmap @egress`)
		}},
		{"5d forward drops ICMP redirects before it accepts related", func() error {
			return inOrder(block(root, "chain forward"), false,
				`icmp type redirect drop`,
				`iifname "eth0" ct state related accept`)
		}},
		{"6 private destinations dropped before any per-VM rule", func() error {
			set := strings.FieldsFunc(strings.Join(block(root, "set private4"), " "), func(r rune) bool { return r == ' ' || r == ',' })
			for _, p := range privateDestinations {
				if !slices.Contains(set, p) {
					return fmt.Errorf("set private4 lacks %s: %s", p, set)
				}
			}
			return inOrder(block(root, "chain forward"), false, `ip daddr @private4 drop`, `iifname vmap @egress`)
		}},
		{"7 each VM's veth jumps to its own chain, which counts and accepts", func() error {
			if err := inOrder(statements(add), false, `add element inet fenice egress \{ "vf-3" : jump vm_3 \}`); err != nil {
				return err
			}
			return inOrder(vmChain, false, `counter`, `ct state new add @conns_3 .* accept`)
		}},
		{"8 the ct count cap per VM accepts last and fails closed: what it does not accept is rejected", func() error {
			if len(vmChain) < 2 {
				return fmt.Errorf("chain vm_3 is too short: %q", vmChain)
			}
			m := regexp.MustCompile(`size (\d+)`).FindStringSubmatch(strings.Join(block(add, "set conns_3"), "\n"))
			if m == nil {
				return fmt.Errorf("set conns_3 has no size")
			}
			if n, _ := strconv.Atoi(m[1]); n < 4 {
				return fmt.Errorf("set conns_3 has size %d, want at least 4", n)
			}
			return inOrder(vmChain[len(vmChain)-2:], true,
				`ct state new add @conns_3 \{ ip saddr ct count \d+ \} accept`,
				`ct state new reject`)
		}},
		{"9 one NFLOG group per VM, with a limit and a small snaplen", func() error {
			return inOrder(vmChain, false,
				`ct state new limit rate over \d+/second burst \d+ packets drop`,
				`ct state new log group 103 snaplen \d+`)
		}},
		{"9a a VM opens only TCP, UDP and ICMP, after the log", func() error {
			return inOrder(vmChain, false,
				`ct state new log group 103 snaplen \d+`,
				`ct state new meta l4proto != \{ tcp, udp, icmp \} reject with icmp type prot-unreachable`,
				`ct state new add @conns_3 .* accept`)
		}},
		{"9b a VM cannot open UDP 443 (QUIC) or TCP 853 (DoT), after the log and before the cap", func() error {
			return inOrder(vmChain, false,
				`ct state new log group 103 snaplen \d+`,
				`ct state new udp dport 443 reject`,
				`ct state new tcp dport 853 reject with tcp reset`,
				`ct state new add @conns_3 .* accept`)
		}},
		{"10 masquerade fully-random to the uplink, to ports 1024 and up", func() error {
			return inOrder(block(root, "chain postrouting"), false,
				`oifname "eth0" ip saddr \{ 10\.122\.0\.0/16, 10\.123\.0\.0/16 \} meta l4proto \{ tcp, udp \} masquerade to :1024-65535 fully-random`,
				`oifname "eth0" ip saddr \{ 10\.122\.0\.0/16, 10\.123\.0\.0/16 \} masquerade fully-random`)
		}},
		{"11 ct mark set to the short id, on new connections only", func() error {
			if len(vmChain) == 0 {
				return fmt.Errorf("no chain vm_3")
			}
			return inOrder(vmChain[:1], true, `ct state new ct mark set 3`)
		}},
		{"12 the Host opens no new connection to a VM or a link", func() error {
			return inOrder(block(root, "chain output"), false,
				`type filter hook output priority filter; policy accept;`,
				`ip daddr \{ 10\.122\.0\.0/16, 10\.123\.0\.0/16 \} ct state new drop`)
		}},
		{"13 no flowtable", func() error { return noFlowtable(sources(t)) }},
		{"VM table: every chain drops what is not IPv4 first", func() error {
			return nfprotoFirst(vmns, 3)
		}},
		{"VM table: no conntrack, and fragments from up0 are forwarded so a large reply reaches the guest", func() error {
			for _, l := range block(vmns, "chain forward") {
				if strings.Contains(l, "frag-off") || strings.Contains(l, "hdrlength") {
					return fmt.Errorf("forward drops fragments or options from up0 too: %q", l)
				}
			}
			for _, l := range statements(vmns) {
				if regexp.MustCompile(`\bct\b`).MatchString(l) {
					return fmt.Errorf("the VM table uses ct, so its namespace gets conntrack: %q", l)
				}
			}
			return nil
		}},
		{"VM table: the guest reaches only the forward port range (ADR 0020)", func() error {
			return inOrder(block(vmns, "chain input"), false,
				`iifname "tap0" ip saddr 10\.122\.3\.2 ip daddr 10\.122\.3\.1 tcp dport 40000-40999 accept`)
		}},
		{"VM table: before routing, fragments and IP options from tap0 are dropped", func() error {
			return inOrder(block(vmns, "chain prerouting"), true,
				`type filter hook prerouting priority -450; policy accept;`,
				`meta nfproto != ipv4 drop`,
				`iifname "tap0" ip frag-off & 0x3fff != 0 drop`,
				`iifname "tap0" ip hdrlength != 5 drop`)
		}},
		{"VM table: forward drops a source other than the guest from tap0", func() error {
			return inOrder(block(vmns, "chain forward"), false,
				`meta nfproto != ipv4 drop`,
				`iifname "tap0" ip saddr != 10\.122\.3\.2 drop`)
		}},
		{"VM table: forward drops private destinations from tap0, after the source check", func() error {
			return inOrder(block(vmns, "chain forward"), false,
				`iifname "tap0" ip saddr != 10\.122\.3\.2 drop`,
				`iifname "tap0" ip daddr @private4 drop`)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.check(); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestPrivate4IsTheSameInBothTables: the VM namespace's table repeats
// the root table's set private4, because a set cannot be shared between
// tables. A range added to one list must be added to the other.
func TestPrivate4IsTheSameInBothTables(t *testing.T) {
	r := rendered(t)
	root, vmns := elements(r["fenice.nft.tmpl"], "set private4"), elements(r["fenice_vm.nft.tmpl"], "set private4")
	if len(root) == 0 {
		t.Fatal("the root table has no elements in set private4")
	}
	if !slices.Equal(root, vmns) {
		t.Errorf("set private4 differs:\nroot table: %q\nVM table:   %q", root, vmns)
	}
	want := slices.Sorted(slices.Values(privateDestinations))
	if !slices.Equal(root, want) {
		t.Errorf("set private4 differs from vmnet.NonGlobal:\nroot table: %q\nNonGlobal:  %q", root, want)
	}
}

// elements returns the elements of the set head in text, sorted.
func elements(text, head string) []string {
	out := strings.FieldsFunc(strings.Join(blockOf(block(text, head), "elements ="), " "), func(r rune) bool { return r == ' ' || r == ',' })
	slices.Sort(out)
	return out
}

// privateDestinations are the destinations no VM may reach (#134, item 6).
// The DNS worker refuses answers from the same list.
var privateDestinations = func() []string {
	var out []string
	for _, p := range vmnet.NonGlobal {
		out = append(out, p.String())
	}
	return out
}()

// nfprotoFirst fails unless text has want base chains, and each starts
// with the drop of everything that is not IPv4.
func nfprotoFirst(text string, want int) error {
	lines := statements(text)
	n := 0
	for i, l := range lines {
		if !regexp.MustCompile(`^type \w+ hook `).MatchString(l) {
			continue
		}
		n++
		if i+1 >= len(lines) || lines[i+1] != "meta nfproto != ipv4 drop" {
			return fmt.Errorf("the base chain of %q does not start with meta nfproto != ipv4 drop", l)
		}
	}
	if n != want {
		return fmt.Errorf("%d base chains; want %d", n, want)
	}
	return nil
}

func noPattern(files map[string]string) error {
	for name, text := range files {
		for _, l := range statements(text) {
			if strings.Contains(l, "ifname") && strings.Contains(l, "*") {
				return fmt.Errorf("%s: an interface name pattern: %q", name, l)
			}
		}
	}
	return nil
}

func noFlowtable(files map[string]string) error {
	for name, text := range files {
		for _, l := range statements(text) {
			if strings.Contains(strings.ToLower(l), "flowtable") {
				return fmt.Errorf("%s: a flowtable: %q", name, l)
			}
		}
	}
	return nil
}

// TestEveryLogHasAGroup: a log statement without a group writes each
// packet to the kernel log, with no rate limit of its own. The Host
// kernel has no syslog logger and refuses it, but Ubuntu's kernel
// accepts it, so the namespace test would not catch it.
func TestEveryLogHasAGroup(t *testing.T) {
	word := regexp.MustCompile(`\blog\b`)
	for name, text := range sources(t) {
		for _, l := range statements(text) {
			if word.MatchString(l) && !regexp.MustCompile(`\blog\b.*\bgroup \S+`).MatchString(l) {
				t.Errorf("%s: a log statement with no group: %q", name, l)
			}
		}
	}
}

// TestEveryDropIsCounted: every rule that drops or rejects a packet,
// except the IPv4-only line, names a counter that its table declares,
// and every chain with policy drop ends in a counted drop. Then "nft
// list counters" shows why a packet was refused, also when legit
// traffic is blocked by mistake.
func TestEveryDropIsCounted(t *testing.T) {
	r := rendered(t)
	for name, text := range r {
		lines := rawStatements(text)
		declared, used := map[string]bool{}, map[string]int{}
		for _, l := range lines {
			if m := counterDecl.FindStringSubmatch(l); m != nil {
				declared[m[1]] = true
			}
		}
		for _, l := range lines {
			verdict := regexp.MustCompile(`\b(drop|reject)\b[^;]*$`).MatchString(l)
			if !verdict || strings.HasPrefix(l, "type ") || l == "meta nfproto != ipv4 drop" {
				continue
			}
			m := counterRef.FindStringSubmatch(l)
			if m == nil {
				t.Errorf("%s: a drop with no named counter: %q", name, l)
				continue
			}
			if !declared[m[1]] {
				t.Errorf("%s: counter %q is not declared", name, m[1])
			}
			used[m[1]]++
		}
		for c := range declared {
			if used[c] != 1 {
				t.Errorf("%s: counter %q is used %d times; want 1", name, c, used[c])
			}
		}
		for _, l := range lines {
			if !strings.HasPrefix(l, "chain ") {
				continue
			}
			body := blockOf(lines, strings.TrimSuffix(l, " {"))
			if len(body) > 0 && strings.HasSuffix(body[0], "policy drop;") && !counterRef.MatchString(body[len(body)-1]) {
				t.Errorf("%s: %s has policy drop but does not end in a counted drop: %q", name, l, body[len(body)-1])
			}
		}
	}
}

// TestNoVMPrefixInTemplates: the VM and link prefixes are a setting
// (ADR 0017), so the templates hold no address of them. The only IPv4
// literals allowed are the private destinations of set private4.
func TestNoVMPrefixInTemplates(t *testing.T) {
	ipv4 := regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?\b`)
	for name, text := range sources(t) {
		for _, l := range statements(text) {
			for _, lit := range ipv4.FindAllString(l, -1) {
				if !slices.Contains(privateDestinations, lit) {
					t.Errorf("%s: the literal address %s: %q", name, lit, l)
				}
			}
		}
	}
}
