package dnsworker

import (
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/plumarius/fenice/internal/vmnet"
)

// verdict says what happened to a query. The log shows it.
type verdict string

const (
	forward   verdict = "forward"   // ask upstream, and pass on what it says
	noData    verdict = "nodata"    // the name may exist, but not with this type
	refused   verdict = "refused"   // a type or class the worker does not serve
	blocked   verdict = "blocked"   // the answer held an address no VM may reach
	failed    verdict = "failed"    // no usable reply from upstream
	malformed verdict = "malformed" // the query cannot be read
)

// dnsmessage has no name for this type.
const typeCAA = dnsmessage.Type(257)

// decide says what to do with a query of this type and class. A type that is
// not in the table is refused: dnsworker passes on nothing it does not know.
func decide(t dnsmessage.Type, c dnsmessage.Class) verdict {
	if c != dnsmessage.ClassINET {
		return refused
	}
	switch t {
	case dnsmessage.TypeA, dnsmessage.TypeCNAME, dnsmessage.TypeMX, dnsmessage.TypeNS,
		dnsmessage.TypePTR, dnsmessage.TypeSOA, dnsmessage.TypeSRV, dnsmessage.TypeTXT, typeCAA:
		return forward
	case dnsmessage.TypeAAAA:
		// VMs have no IPv6. NODATA, not an error: after an error for AAAA, a
		// client may give up on the name and never use its A record (RFC 4074).
		return noData
	case dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB:
		// These carry addresses of their own, outside any A record.
		return noData
	default:
		return refused
	}
}

// hasBlockedAddress reports whether an A record names an address that no VM
// may reach. Without this check, whoever owns a name could point a guest at
// the home network. nftables drops such traffic too (ADR 0013).
func hasBlockedAddress(records []dnsmessage.Resource) bool {
	for _, r := range records {
		if a, ok := r.Body.(*dnsmessage.AResource); ok && vmnet.IsNonGlobal(netip.AddrFrom4(a.A)) {
			return true
		}
	}
	return false
}
