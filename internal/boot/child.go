package boot

import "syscall"

// A ChildEnd is how a child of PID 1 ended. No build tag, so the code that
// judges an end is tested on the Mac too.
type ChildEnd struct {
	Status   syscall.WaitStatus
	Out      []byte // what the child wrote to its stdout, at most maxChildOut
	TimedOut bool   // Run killed the child after its timeout
}

// maxChildOut is the most output of a child that Run keeps.
const maxChildOut = 64 << 10
