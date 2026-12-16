package hardening

// run holds the code of each proof in Proofs, by name, and where it runs.
// x86-64 only: some tries are system call numbers and assembly.
var run = map[string]try{}
