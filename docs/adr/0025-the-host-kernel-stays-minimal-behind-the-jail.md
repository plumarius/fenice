# The Host kernel stays minimal even behind the jail

Every VM runs under the jailer (ADR 0002, ADR 0015): seccomp, namespaces,
cgroups and a chroot limit which syscalls Firecracker can make. One could
ask whether that makes a minimal Host kernel unneeded. It does not. The
jail limits what the Firecracker process can ask for, but it does not
remove kernel code, and a guest reaches much Host kernel code with no new
syscall from Firecracker:

- KVM handles every VM exit (MMIO, CPUID, MSR access, interrupts) in the
  Host kernel. The guest drives it directly.
- Every packet from the guest's `tap0` goes through the Host network
  stack: routing, netfilter, conntrack and NAT in the root namespace
  (ADR 0013), and every protocol parser and conntrack helper that is
  built in.
- The syscalls Firecracker must keep, such as `ioctl` on `/dev/kvm` and
  `read` and `write` on the TAP and disk files, still reach deep kernel
  code. A seccomp filter checks the syscall number and a few arguments,
  not the code path behind them.

So the jail and the kernel config are two separate layers, and neither
replaces the other:

```
guest       -> KVM exits          jail: no help   minimal kernel: helps
guest       -> tap0 -> netfilter  jail: no help   minimal kernel: helps
Firecracker -> syscalls           jail: helps     minimal kernel: helps
code that escaped the jail        jail: no help   minimal kernel: helps
```

## Decision

- **Every Host kernel option needs a reason.** An option fenice does not
  need stays off, also when the jail would block the syscall that reaches
  it. "The jail blocks it" is not a reason to turn an option on.
- **The code a guest reaches with no syscall gets the closest review:**
  the KVM options (`os/kernel/kvm.config`) and the netfilter, conntrack
  and protocol options (`os/kernel/net.config`). Example: SCTP tracking
  and the SIP conntrack helper are off (`os/kernel/rules.txt`), because a
  guest could send crafted SCTP or SIP packets to that code whatever the
  jail allows.
- **Options that help after an escape stay off too**, such as
  `CONFIG_IO_URING`, `CONFIG_USER_NS`, `CONFIG_BPF_SYSCALL` and
  `CONFIG_MODULES`: they are common tools for turning a small bug into
  root.
- **The guest kernel is not a security layer.** The guest is untrusted
  anyway, so a small guest kernel is for boot time and size, not for the
  Host's safety.

## Considered options

- **Rely on the jail, and use a general kernel with modules.** Less work
  on kernel configs and fewer surprises when a Board needs a driver. But
  it leaves all the code above reachable from the guest, and an escape
  from the jail would find every tool it needs.
- **Rely on the minimal kernel, and run Firecracker with a loose jail.**
  The kernel would have less code, but a Firecracker bug would give the
  attacker every syscall that code allows, and other VMs' files and
  processes too. ADR 0015 keeps the jail strict.

## Consequences

- A change that turns a Host kernel option on must say why fenice needs
  it in `os/kernel/rules.txt` or in its fragment, and, if the option is
  hardening, follow ADR 0011.
- Each option turned off for security has a **Proof** under ADR 0011, or
  an exception with a reason where no proof is possible. The proof shows
  that the dangerous thing fails on the running kernel, for example
  `finit_module -> ENOSYS` for `CONFIG_MODULES`.
- A Linux CVE in code that is turned off is "not affected" with no
  further analysis. A CVE in KVM or in an enabled netfilter or protocol
  option is treated as reachable from a guest, whatever the jail allows.
- A Board that needs a new driver adds it in its own kernel fragment
  (ADR 0009), not in the shared configs.
