package dnsworker

import (
	"errors"
	"fmt"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// minUDP is what a client can take over UDP when it does not say
	// (RFC 1035 section 4.2.1).
	minUDP = 512
	// maxUDP is the largest message sent or accepted over UDP. It fits in
	// one packet on any normal link. The VM namespace drops fragments, so a
	// larger one would be lost.
	maxUDP = 1232
	// maxTCP is the largest message that its 2-byte length can describe.
	maxTCP = 65535
	// maxReply and maxRecords limit one reply from upstream. The guest can
	// own the name it asks for, so it can choose the reply. Each string of a
	// TXT record counts as a record too: an empty one is 1 byte in the reply
	// and 16 in memory. The largest reply then takes about 110 KiB.
	maxReply   = 16 << 10
	maxRecords = 128
)

// The fields of EDNS0 that dnsmessage has no name for (RFC 6891, RFC 8914).
const (
	rcodeBadVersion = dnsmessage.RCode(16)
	optionReason    = 15 // Extended DNS Error
	reasonBlocked   = 15
)

// query is what the worker needs from a guest's message.
type query struct {
	id               uint16
	recursionDesired bool
	question         *dnsmessage.Question // nil when it cannot be read
	edns             bool                 // the guest speaks EDNS0
	udpSize          int                  // the largest reply it takes over UDP
}

// parseQuery reads a guest's message. A code other than RCodeSuccess is the
// error to answer with. ok is false when nothing may be sent back: there is
// no whole header, or the message is itself a reply. Answering a reply could
// make two servers talk to each other forever.
func parseQuery(raw []byte) (q query, code dnsmessage.RCode, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil || h.Response {
		return query{}, 0, false
	}
	q = query{id: h.ID, recursionDesired: h.RecursionDesired, udpSize: minUDP}
	if h.OpCode != 0 {
		return q, dnsmessage.RCodeNotImplemented, true
	}
	question, err := p.Question()
	if err != nil {
		return q, dnsmessage.RCodeFormatError, true
	}
	q.question = &question
	// Exactly one question (RFC 9619).
	if err := p.SkipQuestion(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return q, dnsmessage.RCodeFormatError, true
	}
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return q, dnsmessage.RCodeFormatError, true
	}
	for {
		h, err := p.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return q, dnsmessage.RCodeSuccess, true
		}
		if err != nil {
			return q, dnsmessage.RCodeFormatError, true
		}
		if h.Type == dnsmessage.TypeOPT {
			if q.edns { // only one is allowed (RFC 6891 section 6.1.1)
				return q, dnsmessage.RCodeFormatError, true
			}
			// EDNS0 keeps the size in the class, and the version in the TTL.
			q.edns = true
			q.udpSize = min(max(int(h.Class), minUDP), maxUDP)
			if version := h.TTL >> 16 & 0xff; version != 0 {
				return q, rcodeBadVersion, true
			}
		}
		if err := p.SkipAdditional(); err != nil {
			return q, dnsmessage.RCodeFormatError, true
		}
	}
}

// buildQuery writes the message that goes upstream. It holds the question
// and nothing else from the guest.
func buildQuery(id uint16, q dnsmessage.Question) ([]byte, error) {
	m := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions:   []dnsmessage.Question{q},
		Additionals: []dnsmessage.Resource{edns0(dnsmessage.RCodeSuccess)},
	}
	return m.Pack()
}

// answer is what the worker takes from an upstream reply.
type answer struct {
	code        dnsmessage.RCode
	records     []dnsmessage.Resource
	authorities []dnsmessage.Resource // the zone's SOA, or nothing
}

var (
	// errMismatch means that the message is not the reply to our query.
	errMismatch = errors.New("not the reply to this query")
	// errTruncated means that the whole reply is only there over TCP.
	errTruncated = errors.New("the reply is truncated")
)

// parseReply reads the reply to the query with this id and question. It
// keeps records of the asked type and CNAMEs, and skips all others.
func parseReply(raw []byte, id uint16, q dnsmessage.Question) (answer, error) {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil || !h.Response || h.ID != id {
		return answer{}, errMismatch
	}
	got, err := p.Question()
	if err != nil || got.Type != q.Type || got.Class != q.Class || !sameName(got.Name, q.Name) {
		return answer{}, errMismatch
	}
	if h.Truncated {
		return answer{}, errTruncated
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return answer{}, fmt.Errorf("upstream answered %v", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return answer{}, err
	}

	a := answer{code: h.RCode}
	found := false // a record of the asked type
	size := 0      // records and strings, see maxRecords
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return answer{}, err
		}
		if h.Class != dnsmessage.ClassINET || h.Type != q.Type && h.Type != dnsmessage.TypeCNAME {
			if err := p.SkipAnswer(); err != nil {
				return answer{}, err
			}
			continue
		}
		// This fails for a label with a dot in it, see findSOA. So a query
		// for the SOA record itself fails for such a zone.
		r, err := p.Answer()
		if err != nil {
			return answer{}, err
		}
		size++
		if txt, ok := r.Body.(*dnsmessage.TXTResource); ok {
			size += len(txt.TXT)
		}
		if size > maxRecords {
			return answer{}, fmt.Errorf("more than %d records and strings", maxRecords)
		}
		a.records = append(a.records, r)
		found = found || h.Type == q.Type
	}
	if !found {
		a.authorities = findSOA(&p)
	}
	return a, nil
}

// findSOA returns the zone's SOA record, which tells a client how long to
// remember that there is no answer (RFC 2308). It returns nothing when the
// record cannot be read: dnsmessage refuses a label with a dot in it, and the
// administrator's address may hold one, such as john.doe@example.com. The
// client then asks again sooner, and the answer itself stays right.
func findSOA(p *dnsmessage.Parser) []dnsmessage.Resource {
	for {
		h, err := p.AuthorityHeader()
		if err != nil {
			return nil
		}
		if h.Type == dnsmessage.TypeSOA && h.Class == dnsmessage.ClassINET {
			r, err := p.Authority()
			if err != nil {
				return nil
			}
			return []dnsmessage.Resource{r}
		}
		if err := p.SkipAuthority(); err != nil {
			return nil
		}
	}
}

// reply is what goes back to the guest, next to its own question.
type reply struct {
	answer
	blocked bool // say why there is no answer
}

// buildReply writes the reply to q in at most limit bytes. A reply that does
// not fit goes out with no records and the TC bit, and the guest asks again
// over TCP.
func buildReply(q query, r reply, limit int) ([]byte, error) {
	m := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 q.id,
			Response:           true,
			RecursionDesired:   q.recursionDesired,
			RecursionAvailable: true,
			RCode:              r.code & 0xf, // EDNS0 holds the rest
		},
		Answers:     r.records,
		Authorities: r.authorities,
	}
	if q.question != nil {
		m.Questions = []dnsmessage.Question{*q.question}
	}
	if q.edns {
		opt := edns0(r.code)
		if r.blocked {
			opt.Body = &dnsmessage.OPTResource{Options: []dnsmessage.Option{
				{Code: optionReason, Data: []byte{0, reasonBlocked}},
			}}
		}
		m.Additionals = []dnsmessage.Resource{opt}
	}
	out, err := m.Pack()
	if err != nil || len(out) <= limit {
		return out, err
	}
	m.Truncated = true
	m.Answers, m.Authorities = nil, nil
	return m.Pack()
}

// edns0 returns the record that announces our own UDP size. It also holds the
// upper bits of code.
func edns0(code dnsmessage.RCode) dnsmessage.Resource {
	h := dnsmessage.ResourceHeader{
		Name:  dnsmessage.MustNewName("."),
		Type:  dnsmessage.TypeOPT,
		Class: maxUDP,
		TTL:   uint32(code) >> 4 << 24,
	}
	return dnsmessage.Resource{Header: h, Body: &dnsmessage.OPTResource{}}
}

// sameName compares two names. Upper and lower case are the same (RFC 4343).
func sameName(a, b dnsmessage.Name) bool {
	if a.Length != b.Length {
		return false
	}
	for i := range a.Length {
		if lower(a.Data[i]) != lower(b.Data[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
