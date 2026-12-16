package hardening

// run holds the code of each proof in Proofs, by name. Each function tries
// the dangerous thing and returns an error when it did not fail the
// expected way. Empty until #87.
var run = map[string]func() error{}
