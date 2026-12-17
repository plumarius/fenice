# Unique state for snapshot forks

Date: 2026-12-16, updated 2026-12-17 for ADR 0013 (filters, NAT and
conntrack in the root namespace), ADR 0014 (conntrack entries go with a
VM), ADR 0015 (how `feniced` runs the jailer) and
`docs/research/lab-verification.md`. Issues #125 (decisions 1, 2, 5 and 7,
and facts for 3 and 6), #81 and #126. PLAN.md must have 12, section 3, decisions 9, 11 and 17,
and section 9 (milestone 3c). THREAT_MODEL.md sections 1, 2, 5 and 6.

## Question

`fenice fork target@clean --count 8` starts 8 VMs from one memory snapshot.
At the moment of the restore, all 8 hold the same bytes in RAM: the same
kernel random number generator state, the same keys, the same identifiers
and the same open connections. #81 avoids this by restoring each snapshot
only once. Fork and reset restore one snapshot many times. So:

1. Does Firecracker 1.18 have a VM generation ID (VMGenID)? How is it set
   up, does a restore change it, and is it on by default?
2. What does the guest kernel do with a new generation ID, and what does
   user space see? Which programs keep their own random state in memory?
3. What else must change per copy (SSH host key, MAC address, IP address,
   machine ID, hostname, open TCP connections, the clock), and can the Host
   change it before the resume, or must the guest change it after?
4. What do Firecracker's documents say about restoring one snapshot many
   times, and how does E2B do it?
5. A proposal for #125 decisions 1, 2 and 5, with tests that show the
   dangerous thing fails.

Firecracker facts were checked in the v1.18.0 tag (commit `eaf83bb7`). The
guest kernel is the 6.18 LTS that fenice builds from Firecracker's CI config
(PLAN.md section 7), not Debian's kernel. Kernel facts were checked in Linux
6.18.67. Debian 13 itself ships 6.12 (`linux 6.12.117-1` in trixie); I did
not check 6.12. User-space facts were checked in the versions Debian 13
ships, as listed by sources.debian.org on 2026-12-16: glibc 2.41, OpenSSL
3.5.9, systemd 257.13, OpenSSH 10.0p1 and chrony 4.6.1. Go was checked at
go1.27.0, because Go programs carry their own runtime. E2B was checked in
`e2b-dev/infra` at `d99bd4e`. Nothing was measured.

## Result

- **VMGenID is always there in Firecracker 1.18, and every restore changes
  it.** There is no setting to turn it off. On each snapshot load,
  Firecracker makes a new random 16-byte ID, writes it into guest memory and
  sends the guest an interrupt before the vCPUs run. The original VM that
  keeps running after `PUT /snapshot/create` keeps its old ID.
- **The guest kernel reseeds its random number generator from it.** Our
  guest config has `CONFIG_VMGENID=y`. On a new ID, Linux 6.18 mixes the ID
  into the input pool and forces a reseed. The reseed also pulls fresh
  RDSEED or RDRAND output from the CPU. After that, `/dev/urandom`,
  `getrandom(2)` and glibc's vDSO `getrandom` give different bytes in every
  fork. The kernel logs `crng reseeded due to virtual machine fork`.
- **There is a short window.** The reseed runs in an ACPI workqueue, not in
  the interrupt itself. A process that runs before the work item gets the
  snapshot's random bytes, the same in every fork. Firecracker's own
  document says so.
- **User space gets no signal in 6.18.** The vmgenid driver sends no uevent.
  The VMClock `vm_generation_counter` needs Linux 7.0. Only the kernel log
  line tells user space that a fork happened.
- **Programs that keep random state in memory repeat it.** A running
  OpenSSL 3.5 process keeps its DRBG until 2^16 calls or 7 minutes of wall
  clock pass. Go's `math/rand/v2` and map seeds never reseed. chrony keeps a
  256-byte buffer. Programs that call `getrandom` for each use are safe
  after the reseed: glibc `arc4random`, Go `crypto/rand`, new `sshd-session`
  processes, and every process started after the fork.
- **Some state can never be made unique by the guest kernel:** the KASLR
  layout, the TCP sequence number secret, `boot_id`, the MAC address and
  open connections. The plan must accept these or work around them.
- **The Host can do little before the resume.** It controls the network
  around the fork, the clock at load time, and the disk copy. It must not
  write into a fork's disk, because the guest's page cache in the memory
  file expects the disk exactly as it was. Host keys and the hostname must
  change inside the guest after the resume. fenice has no guest agent
  (decision 17), so the Mac does it over SSH, as for all other setup.
- **Open connections are the most dangerous item.** Two forks that send on
  the same TLS or SSH connection use the same key with the same nonce
  sequence. The Host must drop them. Linux picks up a mid-stream TCP
  connection by default (`nf_conntrack_tcp_loose=1`). ADR 0013 keeps all
  conntrack in the root namespace, so the setting
  `nf_conntrack_tcp_loose=0` and a `ct state invalid drop` rule belong
  there, where they apply to every VM (section 3).
- **E2B** gives every sandbox the same guest address in its own network
  namespace and NATs it to a unique Host address. After a resume, its guest
  agent sets the clock and thaws the workload, which it froze before the
  pause. No reseed or host key code was found in `e2b-dev/infra`.

Proposal, in short (section 5):

- **Decision 1:** rely on VMGenID for the kernel. A snapshot made for
  forking is taken at a quiet point: no workload running, no credentials,
  no open UDP flows. After each fork, the Mac runs one step over SSH: check
  the reseed line, make a new SSH host key, set the hostname. Accept that
  the machine ID, `boot_id`, the MAC and the kernel layout stay the same.
- **Decision 2:** each fork is a new VM with its own short id, network
  namespace and `/30` (ADR 0013). Inside its namespace the guest keeps the
  snapshot's address. A stateless rewrite in the VM namespace, with no
  conntrack, maps it to the fork's own address, so the root namespace sees
  only the fork's address and ADR 0013's rules apply unchanged. Copies
  cannot share one `/30`. Run in a lab (section 3, "Lab run").
- **Decision 5:** a reflink copy of the disk, taken while the VM is paused
  for the snapshot. Each fork and each reset gets a new reflink of that
  copy. The memory file stays read-only and is shared by all forks of the
  snapshot. Because each jail is a 16 MiB tmpfs (ADR 0015), `feniced`
  creates the snapshot files on the data partition and bind-mounts them
  into the jail before `PUT /snapshot/create`.

## 1. VMGenID in Firecracker 1.18

### It is always there

The device lives in `src/vmm/src/devices/acpi/vmgenid.rs`. On x86_64 it is
an ACPI device `_SB_.VGEN` with `_HID` `VMGENCTR` and an `ADDR` package that
holds the guest address of the 16 bytes (lines 152 to 170). On aarch64 it is
a device tree node with `compatible = "microsoft,vmgenid"`
(`arch/aarch64/fdt.rs` lines 291 to 299).

`builder.rs` line 326 attaches it on every boot, with no condition. The
comment in `device_manager/acpi.rs` lines 24 and 25 says: "Although both
VMGenID and VMClock devices are always present". `snapshot-support.md`
lines 611 and 612 say: "Firecracker will always enable the device". There
is no API field to turn it off.

### A restore changes the ID

The ID is made by `make_genid()`, which fills 16 bytes from `aws_lc_rs`
(lines 92 to 97). The snapshot saves only the GSI and the guest address,
not the ID (`VMGenIDState`, lines 127 to 133). So `restore()` calls
`from_parts()`, which calls `make_genid()` again (lines 57 to 73 and 147 to
149). Every load gets a new random ID.

The order on load is in `device_manager/persist.rs` lines 199 to 213:

```
VmGenId::restore(...)        new random ID
activate_vmgenid(vm)         register the IRQ, write the 16 bytes into guest memory
do_post_restore_vmgenid()    trigger the interrupt
```

`builder.rs` lines 527 to 529 explain why devices are restored after the
KVM state: otherwise the injected interrupt "will be overwritten". The
interrupt goes to the ACPI Generic Event Device (`ACPI0013`), whose `_EVT`
method does `Notify (\_SB_.VGEN, 0x80)` (`device_manager/acpi.rs` lines 109
to 140).

The memory file is mapped `MAP_PRIVATE` (`snapshot-support.md` lines 78 to
86). So the new ID goes into the fork's private copy of that page, not into
the shared memory file.

### What does not change the ID

The ID changes only in `VmGenId::new()` (boot) and `restore()` (load).
`PUT /snapshot/create` does not touch it. So the original VM, if it resumes
in the same Firecracker process after the snapshot, keeps its ID and its
random state. Its forks each get a new one. This is Firecracker's
"Example 2" (`snapshot-support.md` lines 568 to 579).

## 2. The guest side in Linux 6.18

### The driver and the reseed

`drivers/virt/vmgenid.c` matches `VMGENCTR` and `VM_GEN_COUNTER` (lines 164
to 168). At probe it maps the 16 bytes and mixes them in with
`add_device_randomness()` (lines 38 to 43). On a notification,
`vmgenid_notify()` copies the new ID, compares it to the old one, and calls
`add_vmfork_randomness()` only if it changed (lines 26 to 36).

`drivers/char/random.c` lines 983 to 991:

```c
void __cold add_vmfork_randomness(const void *unique_vm_id, size_t len)
{
	add_device_randomness(unique_vm_id, len);
	if (crng_ready()) {
		crng_reseed(NULL);
		pr_notice("crng reseeded due to virtual machine fork\n");
	}
	blocking_notifier_call_chain(&vmfork_chain, 0, NULL);
}
```

What the reseed does:

- `crng_reseed()` calls `extract_entropy()`, which fills 32 bytes from
  `arch_get_random_seed_longs()` (RDSEED), then `arch_get_random_longs()`
  (RDRAND), then the cycle counter (lines 663 to 690). So each fork's new key
  also holds fresh CPU randomness, not only the ID. The ID is "unique, not
  secret" (line 979), so this matters.
- It writes a new key and a new generation number into `base_crng`
  (lines 266 to 272). Each per-CPU generator compares its generation with
  the base one on its next use and takes a new key (lines 370 to 376).
- It also bumps the vDSO generation (line 286). glibc 2.41 uses the vDSO
  `getrandom` (glibc `NEWS` lines 137 to 139), and the vDSO code throws away
  its per-thread state when the generation changes (`lib/vdso/getrandom.c`
  lines 139 to 154). So a process that was already running also gets fresh
  bytes from `getrandom()` after the reseed.

Our guest config sets `CONFIG_VMGENID=y` (line 2512),
`CONFIG_VDSO_GETRANDOM=y` (line 3463), `CONFIG_HW_RANDOM_VIRTIO=y` (line
2168) and `CONFIG_ACPI=y` (line 543). The Kconfig help says "Prefer Y to M
so that this protection is activated very early" (`drivers/virt/Kconfig`
lines 16 to 24).

The only user of the fork notifier chain in 6.18 is WireGuard
(`drivers/net/wireguard/device.c` line 445), which our guest config leaves
out (line 1991).

### The race window

The reseed does not run in the interrupt. The path is: the GED interrupt,
then its `_EVT` method, then `Notify`, which ACPICA queues with
`acpi_os_execute(OSL_NOTIFY_HANDLER, ...)` (`drivers/acpi/acpica/evmisc.c`
line 139). That puts it on the `kacpi_notify` workqueue
(`drivers/acpi/osl.c` lines 1134 and 1135). Until that work item runs,
every runnable process in every fork reads from the snapshot's generator.

The 6.18 output path does not mix in RDRAND for each read. RDSEED and
RDRAND are used only in `extract_entropy()` and at early boot (lines 674,
679, 868 and 874). So in the window, two forks produce the same bytes.
Firecracker's `random-for-clones.md` lines 127 to 130 say the same: "This
leaves a race window between resuming vCPUs and Linux CSPRNG getting
successfully re-seeded."

Firecracker's text in lines 51 to 85 of the same document, that each read
mixes in CPU randomness, is based on a BSI study of older kernels. It does
not match the 6.18 code (my reading).

### What user space sees

- **No uevent.** `vmgenid.c` in 6.18.67 has no `kobject_uevent` call and no
  sysfs attribute.
- **No VMClock generation counter.** Firecracker bumps
  `vm_generation_counter` on every restore (`devices/acpi/vmclock.rs` lines
  121 to 147). But the guest support "was merged in Linux kernel v7.0"
  (`snapshot-support.md` lines 652 to 665). In 6.18.67,
  `drivers/ptp/ptp_vmclock.c` and `include/uapi/linux/vmclock-abi.h` do
  not contain `vm_generation_counter`.
- **One kernel log line**: `crng reseeded due to virtual machine fork`.
  This is the only thing a guest program or the Mac can check.
- **`/proc/sys/kernel/random/boot_id` stays the same.** It is made once and
  writes fail with `EPERM` (`random.c` lines 1621 and 1628 to 1650).
  Firecracker suggests a bind mount over it if that matters
  (`random-for-clones.md` lines 150 to 155).
- `/proc/sys/kernel/random/uuid` is new on each read, so it is fine.

### Kernel state that a reseed does not change

These are made once at boot and stay the same in every fork:

- The TCP sequence number and port offset secret `net_secret`, set once with
  `net_get_random_once()` (`net/core/secure_seq.c` lines 22, 26 to 28 and
  67 to 70). Forks have the same inner address (section 3), so the same
  connection 4-tuple gives the same initial sequence number in two forks.
- The KASLR layout and the stack canaries of tasks that already exist. This
  follows from the memory image being identical. A kernel address leak in
  one fork is valid in all of them.

### User-space programs

| Program (Debian 13 version) | Random state | After a fork |
|---|---|---|
| glibc 2.41 `getrandom()`, `arc4random()` | vDSO state per thread, checked against the kernel generation; `arc4random_buf` calls `getrandom` each time (`stdlib/arc4random.c` line 45) | Fresh after the reseed |
| OpenSSL 3.5.9 | Primary and secondary DRBG in process memory. Reseed after 2^8 (primary) or 2^16 (secondary) calls, or after 1 hour or 7 minutes of wall clock (`crypto/rand/rand_local.h` lines 23 to 26). It checks the process ID for `fork(2)` but has no VM fork check (`providers/implementations/rands/drbg.c` lines 662 to 680). `RAND_bytes` passes no extra input (`crypto/rand/rand_lib.c` line 506) | **Repeats** in a process that was running at snapshot time, until one of the limits is hit |
| Go 1.27 `crypto/rand` | None outside FIPS mode: `drbg.Read` calls `sysrand.Read` (`crypto/internal/fips140/drbg/rand.go` lines 43 to 45), which uses vDSO `getrandom` (`internal/syscall/unix/getrandom.go` lines 25 to 32) | Fresh after the reseed |
| Go 1.27 runtime, `math/rand/v2` top-level functions, map seeds | A ChaCha8 state per thread, seeded at start and never from the OS again (`runtime/rand.go` lines 156 to 198; `math/rand/v2/rand.go` lines 267 to 278) | **Repeats** |
| OpenSSH 10.0p1 `sshd` | The listener loads the host keys at start and passes them to each `sshd-session` (`sshd.c` lines 655 to 700). Each connection execs a new `sshd-session` (lines 1769 to 1774 and 1906) | New connections get fresh session keys. The host key is the same in all forks. Sessions that were open at snapshot time keep the same keys |
| chrony 4.6.1 | On Linux it does not use `arc4random` (`configure` line 430) and keeps a 256-byte `getrandom` buffer (`util.c` lines 1523 to 1547) | **Repeats** up to 256 bytes. With only the PHC reference clock, chrony sends no packets, so this matters little |
| systemd 257.13 | `/var/lib/systemd/random-seed` is used at boot only; it mixes in the machine ID against "golden images" (`src/random-seed/random-seed.c` lines 124 to 142). Hash table seeds and invocation IDs are in memory | The seed file matters only at the next boot. In-memory seeds repeat, which systemd's `docs/RANDOM_SEEDS.md` (lines 111 to 133) treats as collision hardening, not key material |

The rule from this table: a process that calls the kernel for each use is
safe after the reseed. A process that keeps its own generator is not, and
nothing tells it about the fork. Firecracker says the same: such state
"**will** still be replicated" and "Users need to implement mechanisms for
ensuring de-duplication" (`snapshot-support.md` lines 616 to 621).

## 3. What else must change per copy

| Item | Same in every fork? | Who can change it | How |
|---|---|---|---|
| Kernel random generator | No, after the reseed | Host, automatically | VMGenID on each load |
| SSH host key | Yes, on disk and in `sshd`'s memory | Guest, after resume | New key, then `systemctl reload ssh` (SIGHUP makes `sshd` re-exec and reload keys, `sshd.c` lines 514 to 525) |
| MAC address | Yes | Nobody needs to | Saved in the device state (`devices/virtio/net/persist.rs` lines 28 and 101). `network_overrides` changes only `host_dev_name` (`vmm_config/snapshot.rs` lines 64 to 69). Each fork has its own namespace and TAP, so two forks never share a link |
| Guest IP address | Yes, set at boot by `ip=` (decision 11) | Host, before resume | Keep it. A stateless rewrite in the fork's VM namespace gives the fork its own address (section 3) |
| Machine ID | Yes | Guest only, and only fully after a reboot | systemd caches it per process (`sd-id128.c` lines 127 to 140). Accept it |
| Hostname | Yes | Guest, after resume | `hostnamectl hostname target-3` |
| `boot_id` | Yes | Guest only, with a bind mount | Accept it |
| TCP and UDP flows open at snapshot | Yes, with the same keys | Host | Drop them (below) |
| Clock | Behind by the time since the snapshot | Host at load, then guest | `clock_realtime: true`, then chrony |
| Disk | Must match the memory file | Host, before resume | A reflink copy per fork; never written by the Host |

### Why the Host must not write into a fork's disk

Firecracker needs the disk files "set up and accessible" at the same paths
(`snapshot-support.md` lines 480 to 485). The guest kernel in the memory
file holds the ext4 state and the page cache of that disk. If the Host
changes a file on the disk before the resume, the guest does not know it.
It may serve the old file from its cache or overwrite the change. So the
pre-boot setup of milestone 4 (host key and machine ID written with
`debugfs`) cannot be used for forks. This is my reasoning, not a quote
from Firecracker. There is a second, security reason: a fork's disk was
written by a guest, and the Host must never parse a file system a guest
wrote (THREAT_MODEL.md section 1, #257).

ADR 0015 makes the paths easy: every jail sees its disk at the same path
inside its own jail root, so a fork's reflink copy is bind-mounted at the
path the snapshot recorded.

### Network

Two forks cannot share one `/30`. They have the same address and the same
TAP name, and Firecracker's own guide puts each clone in its own network
namespace for this reason (`network-for-clones.md` lines 13 to 20 and 32 to
62). The guest's address is in its memory, set by `ip=` at boot. The Host
cannot reach the fork to change it before it has an address of its own.

So the Host keeps the inner address and translates it to the fork's own
address. Firecracker's guide does this with a stateful `iptables` NAT in
each clone's namespace (lines 106 to 122 and 203 to 224), and E2B does the
same (section 4).

fenice cannot copy that. ADR 0013 allows no `ct` and no NAT rule in a VM
namespace, so that namespace registers no conntrack hooks; its rules test
checks that `nf_conntrack_count` there stays 0. And the NAT cannot move to
the root namespace: every fork has the same inner address, so the root
cannot route to them by it.

What fits ADR 0013 is a **stateless rewrite** in the fork's VM namespace,
on the link to the root (`up0`). It rewrites the address in each packet and
keeps no state. Example, for a snapshot VM at `10.200.3.2` and a fork with
short id 9, which the Mac reaches at `10.200.9.2`:

```
table ip fenice_fork {
    chain pre {
        type filter hook prerouting priority raw;
        iifname "up0" ip daddr 10.200.9.2 ip daddr set 10.200.3.2
    }
    chain post {
        type filter hook postrouting priority raw;
        oifname "up0" ip saddr 10.200.3.2 ip saddr set 10.200.9.2
    }
}
```

The fork's namespace is laid out as for any VM with short id 9 (`vf-9`,
`up0`, route `10.200.9.0/30` in the root), except that `tap0` keeps the
snapshot's gateway `10.200.3.1/30`, because the guest's route and ARP cache
in the memory file point at it. dnsmasq listens on that inner gateway
address; DNS from the guest to it never crosses `up0`, so it is not
rewritten.

What this gives:

- The root namespace sees only `10.200.9.2`. ADR 0013's anti-spoof
  element (`vm_src`), the per-VM chain, the `ct count` cap and the
  connection log all work on the fork's own address. The log names the
  fork with no extra work.
- ADR 0014's conntrack deletion runs on the fork's own address when the
  fork is deleted.
- No second conntrack entry per connection: there is no conntrack in the
  VM namespace.

This was run on 2026-12-17 ("Lab run" below): two forks with the same
inner address talk TCP and UDP to the outside at the same time, the Mac
side reaches each fork at its own address, the checksums are correct, and
the VM namespaces keep 0 conntrack entries.

### Lab run of the rewrite

Run on 2026-12-17 in a throwaway OrbStack machine (Debian 13, arm64,
OrbStack kernel 7.2, nftables 1.1.3), with network namespaces only: no
KVM and no Firecracker. Six namespaces stand for the parts: `root` (the
Host's root namespace, with ADR 0013's kind of `forward` chain,
`ct state invalid counter drop`, `nf_conntrack_tcp_loose=0` and a
masquerade to the uplink), `v9` and `v10` (two forks' VM namespaces, each
with the rewrite of the example above and no other rule), `g9` and `g10`
(two guests, both `10.200.3.2/30` via `10.200.3.1`), and `peer` (the
internet and the Mac, with a route to `10.200.0.0/16`). Every link is a
veth pair. The test ran once with checksum offload on and once with
`ethtool -K <dev> tx off rx off` on every link, so that every checksum is
computed and checked in software.

| Check | Offload on | Offload off |
|---|---|---|
| 200,000 random bytes over TCP from each fork to `peer`; `peer` gets all 400,000 | Pass | Pass |
| UDP from each fork reaches `peer` | Pass | Pass |
| `peer` (the Mac side) connects to TCP 22 at `10.200.9.2` and `10.200.10.2`, and each fork gets its own line | Pass | Pass |
| The root's conntrack table has `src=10.200.9.2` and `src=10.200.10.2`, and no `10.200.3.2` | Pass | Pass |
| `nf_conntrack_count` in `v9` and `v10` stays 0 | Pass | Pass |
| An open TCP connection, then `conntrack -F` in the root (as for a fork), then more data: nothing reaches `peer`, and the `ct state invalid` counter rises (0 -> 5) | Pass | Pass |
| `tcpdump -vv` at `peer`: TCP and UDP checksums | 37 "incorrect" | 35 "(correct)", 0 incorrect |

The "incorrect" checksums with offload on are tcpdump's usual view of
packets whose checksum the sender left to offload: a control TCP stream
from the `root` namespace itself, with no rewrite, also showed 6 of 6
"incorrect", and all the data arrived intact. With offload off every
checksum is right, so the rewrite fixes the IP and the TCP and UDP
checksums.

A second control shows that the setting matters: with
`nf_conntrack_tcp_loose=1`, the same mid-stream segment after the flush
reached `peer` (12 bytes).

The rewrite for each VM namespace, as run:

```
table ip fenice_fork {
  chain pre  { type filter hook prerouting priority raw;
               iifname "up0" ip daddr 10.200.9.2 ip daddr set 10.200.3.2; }
  chain post { type filter hook postrouting priority raw;
               oifname "up0" ip saddr 10.200.3.2 ip saddr set 10.200.9.2; }
}
```

Not covered by this run: a Firecracker TAP instead of a veth (both reach
the same netfilter hooks, but the TAP's offload settings differ), the real
ADR 0013 ruleset with its anti-spoof chain at priority -450, and the effect
of `nf_conntrack_tcp_loose=0` on normal VMs.

### Open connections

A TCP connection that was open at snapshot time exists in every fork. TLS
1.3 builds each record's nonce from a fixed IV and the record sequence
number (RFC 8446 section 5.3). SSH does the same with its packet counter.
Two forks that each send the next record use the same key and the same
nonce for different data. With AES-GCM or ChaCha20-Poly1305 that leaks the
XOR of the two plaintexts and can let an observer forge messages. The AWS
paper names TCP and TLS sessions among the state that must not be
duplicated (Brooker et al., section 1.1).

Firecracker says connections may not survive a restore
(`snapshot-support.md` lines 56 to 61), but nothing stops the packets.
With the rewrite, a fork's old connection leaves with the fork's new
address. The peer then answers with a reset, but the ciphertext has
already crossed the internet. Linux conntrack accepts a mid-stream TCP
segment as a new connection by default (`nf_conntrack_tcp_loose`, default
on, `Documentation/networking/nf_conntrack-sysctl.rst` lines 115 to 120).
The setting is per network namespace (`nf_conntrack_proto_tcp.c` lines 907
and 1640). With it off, a non-SYN segment gets no conntrack entry (lines 907
to 909), so `ct state invalid drop` drops it (my reading).

Under ADR 0013 the only conntrack is in the root namespace, so both go
there: `nf_conntrack_tcp_loose=0` in the root, and `ct state invalid drop`
in the root's `forward` chain before the per-VM chains. That changes every
VM, not only forks: a TCP connection whose conntrack entry is gone (after
a conntrack flush, or after ADR 0014's deletion) can no longer be picked
up again; the guest must open a new one. The ADR for #125 must accept that
for all VMs, or find another way to stop a fork's old segments.

UDP has no such state. A QUIC or WireGuard flow from the snapshot looks new
in every fork. So the Host must refuse a fork snapshot while the VM has UDP
flows open, other than DNS to its gateway. The Host can see them in the
root namespace's conntrack table, by the VM's source address (ADR 0013).

### The clock

By default kvmclock continues from the moment of the snapshot
(`snapshot-support.md` lines 515 to 524). A fork made a day after the
snapshot starts a day in the past. `clock_realtime: true` in
`PUT /snapshot/load` makes Firecracker pass `KVM_CLOCK_REALTIME` to
`KVM_SET_CLOCK` (`arch/x86_64/vm.rs` lines 140 to 155). Since 1.16 this is
opt-in, and it moves the monotonic clock as well (`CHANGELOG.md` lines 247
to 252). For a fork that jump is wanted: old timers fire, and old TCP
connections time out. It also makes OpenSSL's 7-minute reseed rule fire on
the next call, if the snapshot is older than that.

After the load, chrony with the KVM PTP clock keeps the time right. One
caveat from the lab (`lab-verification.md` section 11): in a nested VM
`/dev/ptp0` was missing, and with a PHC as its only source
`chrony.service` failed. What chrony does then is still open in #224; the
fork clock depends on it.
`refclock PHC /dev/ptp0 poll 3 dpoll -2 offset 0` (Firecracker `FAQ.md`
line 168) and `makestep 1 -1` (chrony.conf `makestep`, `doc/chrony.conf.adoc`
lines 1323 to 1335). The guest config has `CONFIG_PTP_1588_CLOCK_KVM=y`
(line 2212).

## 4. What Firecracker and E2B say and do

### Firecracker

- `snapshot-support.md` lines 541 to 549: restoring one state more than once
  is "insecure" without "a strong mechanism that enables users to guarantee
  that unique things stay unique". Example 3 (lines 581 to 595) is exactly
  `fenice fork`.
- Lines 597 to 621: VMGenID fixes the kernel generator only. Identifiers,
  cached random numbers and tokens "will still be replicated".
- `random-for-clones.md` lines 157 to 185: delete
  `/var/lib/systemd/random-seed`, bind mount over `boot_id` if needed, use a
  CPU with RDRAND, use `virtio-rng`, and to close the race, reseed by hand
  with the `RNDADDENTROPY` and `RNDRESEEDCRNG` ioctls before the workload
  runs. Lines 132 to 139 still say "the latest Linux kernel that Firecracker
  supports is 6.1", which is out of date: 1.18 ships 6.18 CI configs.
- `network-for-clones.md`: one namespace per clone, the same guest address,
  NAT per namespace, and `ip neigh flush` in the guest (lines 134 to 144).
  It warns: "we don't claim this is a performant or secure setup" (lines 6
  to 9).
- Lines 681 to 689 of `snapshot-support.md`: a snapshot taken in early boot
  can crash the guest when the VMGenID interrupt arrives.

### E2B (`e2b-dev/infra` at `d99bd4e`)

- **Network:** every sandbox has the same guest-side addresses
  (`169.254.0.21` and the TAP at `169.254.0.22/30`) and the same MAC
  `02:FC:00:00:00:05` (`packages/orchestrator/pkg/sandbox/network/slot.go`
  lines 32 to 44 and 274 to 275). Each slot has a unique Host address,
  joined by SNAT and DNAT in the slot's namespace (`network.go` lines 280
  and 285).
- **Clock:** the orchestrator can set `clock_realtime` on load
  (`pkg/sandbox/fc/client.go` lines 116 to 127). After the resume, the
  orchestrator calls the guest agent's `/init`, which steps the clock
  (`packages/envd/internal/api/init.go` lines 447 to 451).
- **Workload freeze:** the guest agent freezes the workload's cgroups before
  the pause, and `/init` thaws them after the resume (`init.go` lines 305 to
  316; `packages/envd/main.go` lines 239 to 241). I did not find a comment
  that ties this to random state. It does mean the workload cannot run in
  the reseed window.
- **Random state and host keys:** no VMGenID, reseed or key code was found.
  E2B's guest kernel config is in another repository, which I did not read.

## 5. Proposal for #125

### Decision 1: unique state per copy

1. **The kernel:** rely on VMGenID. It needs nothing from fenice except
   `CONFIG_VMGENID=y`, which the guest config has. Add a check to the guest
   kernel config test so it stays.
2. **A snapshot made for forking is taken at a quiet point.** The agent's
   workload starts after the fork, not before. The snapshot holds no
   credentials (#125 decision 6). This covers the reseed window and the
   programs that keep their own random state (OpenSSL, the Go runtime,
   chrony). It is a rule for the user, not something fenice can enforce.
3. **`fenice snapshot` refuses** when the VM has open UDP flows other than
   DNS to its gateway, read from the root's conntrack table by the VM's
   address. Open TCP connections are allowed, because the root drops their
   segments as `ct state invalid` (decision 2).
4. **`fenice fork` loads with `clock_realtime: true`**, and the base image
   has chrony with the PHC reference and `makestep 1 -1`.
5. **After each load, the Mac runs one step over SSH**, before the CLI
   reports the fork as ready. This fits decision 17 (no guest agent) and
   PLAN.md section 3 (setup over SSH from the Mac). The Mac first connects
   with the snapshot's pinned host key:

   ```
   dmesg | grep -q 'crng reseeded due to virtual machine fork'
   rm /etc/ssh/ssh_host_*
   ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
   systemctl reload ssh
   hostnamectl hostname target-3
   cat /etc/ssh/ssh_host_ed25519_key.pub
   ```

   The Mac pins the printed key for `target-3` and drops the snapshot's key
   for it. The new key is made in the guest after the reseed, so the private
   key never leaves the fork.
   This answers #125 decision 7: a fork gets its new host key inside the
   guest, after the reseed, and the Host never runs its pre-boot step on a
   fork's disk.
6. **Accepted as the same in every fork:** the machine ID, `boot_id`, the
   MAC address, the kernel layout and `net_secret`. List them in the ADR.
   Delete `/var/lib/systemd/random-seed` over SSH before the snapshot, as
   Firecracker advises, so it never seeds a later reboot of many forks.

### Decision 2: network per copy

Each fork is a new VM with its own short id, uid (ADR 0015), network
namespace, TAP and `/30`, from the same pool as other VMs. Inside the
namespace the guest keeps the snapshot's address, and `tap0` keeps the
snapshot's gateway. A stateless rewrite on `up0` maps the inner address to
the fork's own address (example in section 3); the VM namespace still has
no conntrack, as ADR 0013 requires. In the root namespace:

```
sysctl -w net.netfilter.nf_conntrack_tcp_loose=0
# in table inet fenice, chain forward, before the per-VM chains:
ct state invalid drop
```

Both apply to every VM (section 3). Forks cannot reach each other or the
original VM: they are in different namespaces, and the existing rules drop
all VM-to-VM traffic. "Copies share one `/30`" is not possible, as section
3 explains. The rewrite was run in a lab (section 3, "Lab run").

### Decision 5: disk

- `fenice snapshot`: pause, `PUT /snapshot/create` (which drains and
  `fsync`s the disks, `snapshot-support.md` lines 279 to 284), then a
  reflink copy of the disk into the snapshot folder while the VM is still
  paused. The copy and the two snapshot files are read-only from then on.
- Where Firecracker writes the snapshot: it creates both files itself
  (`persist.rs` line 192, `OpenOptions::new().create(true)`), at paths
  inside its jail. Under ADR 0015 the jail is a 16 MiB tmpfs, and the
  jailer's `fsize` limit is the size of the largest disk. A memory file as
  large as the guest's RAM fits neither. So `feniced` creates the two
  files on the data partition, owned by the VM's uid, bind-mounts them into
  the jail, and passes those paths; and `fsize` must be at least the
  larger of the largest disk and the guest's memory size. Not yet run.
- `fenice fork` and `fenice reset`: a new reflink of the snapshot's disk
  into the fork's jail, at the same path as before. The Host never writes
  into it before the resume (section 3).
- The memory file "**must** be considered immutable" while any VM uses it
  (`snapshot-support.md` lines 496 to 500), and Firecracker designed it to be
  shared (lines 78 to 86). So all forks of one snapshot map one file. The
  snapshot is deleted only when no fork and no reset target needs it. This
  is different from #81, where the file is deleted after the one resume.
- Sharing the file means that forks share physical pages until they write
  to them. Firecracker opens the memory file read-only on load
  (`persist.rs` line 606, `File::open`), so one root-owned file, mode
  0644, bind-mounted read-only into each fork's jail, works with one uid
  per fork; no fork can reach another fork's jail. That is the same kind
  of sharing that KSM gives, which the
  density research rejects for side channels. Here it is limited to the
  forks of one snapshot. A reflink copy of the memory file per fork avoids
  it, but then the forks do not share page cache, so each fork costs its full
  memory. The ADR must choose; I lean to sharing, with the cost listed in
  THREAT_MODEL.md section 1.

### Facts for decisions 3 and 6

- If the original VM keeps running after `fenice snapshot`, it keeps its
  old VMGenID and its old random state. That is still unique, because it is
  the only copy without a reseed. But it is a second code path. Restarting
  the original from the snapshot like any fork gives one path for all
  copies.
- The memory file holds every secret in guest RAM, and now every fork reads
  it. A snapshot made for forking must hold no credentials (decision 6).

### Tests

Each test shows that the dangerous thing fails. They run in the Proxmox test
VM, as #126 says.

1. **Two forks read different bytes right after the resume.** A small
   program is started before the snapshot and waits on stdin. After the
   fork, the Mac sends a newline to each copy. Each prints 16 bytes from
   `getrandom()`, through glibc's vDSO path. The first call, before the
   snapshot, makes glibc keep vDSO state in the process. The two outputs
   must differ.

   ```c
   #include <stdio.h>
   #include <sys/random.h>
   int main(void) {
       unsigned char b[16];
       getrandom(b, sizeof b, 0);   /* before the snapshot */
       getchar();                   /* wait for the fork */
       getrandom(b, sizeof b, 0);   /* after the fork */
       for (int i = 0; i < 16; i++) printf("%02x", b[i]);
       printf("\n");
       return 0;
   }
   ```

   The same check with `head -c 32 /dev/urandom | xxd -p` in a new process.
2. **Each fork has the reseed line.** `dmesg | grep 'crng reseeded due to
   virtual machine fork'` succeeds in every fork. A fork without it fails
   `fenice fork`.
3. **Two forks have different SSH host keys.** `ssh-keyscan -t ed25519` of
   `target-1` and `target-2` differ, and neither equals the snapshot's key.
4. **Two forks make different TLS keys.**
   `openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 | openssl pkey -pubout`
   in each fork gives different public keys.
5. **An old TCP connection does not leave the Host.** Before the snapshot,
   the guest opens a TCP connection to a listener on the test VM's network
   and keeps it open. After the fork, both forks write to it. The listener
   receives nothing from either fork, and the counter of
   `ct state invalid drop` in the root's `forward` chain goes up.
6. **The rewrite keeps the VM namespace stateless.** In a fork's VM
   namespace `nf_conntrack_count` stays 0 while the fork opens 100
   connections (ADR 0013's test), and a TCP and a UDP exchange through the
   rewrite reach the listener with valid checksums.
7. **A snapshot with an open UDP flow is refused.** With
   `nc -u <host> 9999` running in the guest, `fenice snapshot` fails with a
   clear message.
8. **A fork cannot reach another fork or the original.** From `target-1`,
   connections to `target-2`'s address and to the inner address fail (#126
   already lists this).
9. **The fork's clock is right.** Right after the resume of a snapshot that
   is one hour old, `date +%s` in the fork is within 1 second of the Host's
   time.

One more check records a limit instead of guarding it: a process that keeps
OpenSSL's DRBG and runs at snapshot time prints the same `RAND_bytes`
output in two forks. If that check ever starts to fail, the rule in
decision 1 item 2 can be relaxed.

## Claims not verified

- That RDSEED reaches the guest without a CPU template. Firecracker's
  templates mention it, but I did not check the default CPUID path. Check
  with `grep -c rdseed /proc/cpuinfo` in a guest. Without RDSEED and RDRAND,
  the reseed uses the cycle counter and the VMGenID only.
- That `feniced` can pre-create the snapshot files on the data partition
  and bind-mount them into the jail, and that Firecracker writes into them
  (section 5, decision 5).
- How long the reseed window is. Not measured.
- That Debian's 6.12 kernel behaves the same. Only 6.18.67 was read.
- How E2B's guest kernel handles VMGenID, and whether E2B does anything for
  host keys or user-space random state. Not found in `e2b-dev/infra`.
- That `systemctl reload ssh` on Debian 13 sends SIGHUP to `sshd`. I read
  OpenSSH's SIGHUP handler, not Debian's unit file.

## Follow-up issues

1. `Fork network: stateless address rewrite in the fork's VM namespace,
   and nf_conntrack_tcp_loose=0 with ct state invalid drop in the root`
   (a lab run first, then the ADR for #125).
2. `fenice snapshot: refuse while the VM has open UDP flows`.
3. `fenice fork: the post-fork step over SSH (reseed check, host key, hostname)`.
4. Add `CONFIG_VDSO_GETRANDOM=y` to the guest rules of #223
   (`CONFIG_VMGENID=y` is already there).
5. `THREAT_MODEL.md: shared snapshot memory between forks, and state that stays the same in every fork`.
6. Update #81: "restore exactly once" applies to suspend; fork and reset keep
   the snapshot files until no VM needs them.
7. `fenice snapshot: write the snapshot files to the data partition through
   bind mounts, and raise fsize to the guest memory size` (ADR 0015).

## Sources

Firecracker v1.18.0 (commit `eaf83bb7`):

- `src/vmm/src/devices/acpi/vmgenid.rs`, lines 36 to 39, 57 to 73, 92 to 109, 127 to 170: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/acpi/vmgenid.rs
- `src/vmm/src/device_manager/acpi.rs`, lines 24 to 25, 109 to 140: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/device_manager/acpi.rs#L24
- `src/vmm/src/device_manager/persist.rs`, lines 199 to 213: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/device_manager/persist.rs#L199-L213
- `src/vmm/src/builder.rs`, lines 326 and 527 to 529: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/builder.rs#L326
- `src/vmm/src/arch/aarch64/fdt.rs`, lines 291 to 299: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/aarch64/fdt.rs#L291-L299
- `src/vmm/src/devices/acpi/vmclock.rs`, lines 121 to 147: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/acpi/vmclock.rs#L121-L147
- `src/vmm/src/devices/virtio/net/persist.rs`, lines 28 and 101: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/virtio/net/persist.rs
- `src/vmm/src/vmm_config/snapshot.rs`, lines 64 to 69 and 122 to 125: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/vmm_config/snapshot.rs#L64-L69
- `src/vmm/src/arch/x86_64/vm.rs`, lines 140 to 155: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/vm.rs#L140-L155
- `docs/snapshotting/snapshot-support.md`, lines 56 to 61, 78 to 86, 279 to 284, 480 to 485, 496 to 500, 515 to 524, 541 to 621, 652 to 665, 681 to 689: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md
- `docs/snapshotting/random-for-clones.md`, lines 51 to 85, 127 to 185: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/random-for-clones.md
- `docs/snapshotting/network-for-clones.md`, lines 6 to 9, 13 to 62, 106 to 144, 203 to 224: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/network-for-clones.md
- `FAQ.md`, line 168: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/FAQ.md#L168
- `CHANGELOG.md`, lines 247 to 252: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L247-L252
- `resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config`, lines 543, 1991, 2168, 2212 to 2213, 2512, 3463: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config

Linux 6.18.67:

- `drivers/virt/vmgenid.c`, lines 26 to 43, 164 to 168: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/virt/vmgenid.c?h=v6.18.67
- `drivers/virt/Kconfig`, lines 16 to 24: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/virt/Kconfig?h=v6.18.67#n16
- `drivers/char/random.c`, lines 247 to 289, 370 to 376, 663 to 690, 868 to 874, 979 to 1006, 1621 to 1650: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/char/random.c?h=v6.18.67#n983
- `lib/vdso/getrandom.c`, lines 134 to 154: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/lib/vdso/getrandom.c?h=v6.18.67#n134
- `drivers/acpi/acpica/evmisc.c`, line 139: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/acpi/acpica/evmisc.c?h=v6.18.67#n139
- `drivers/acpi/osl.c`, lines 1134 to 1135: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/acpi/osl.c?h=v6.18.67#n1134
- `drivers/ptp/ptp_vmclock.c` and `include/uapi/linux/vmclock-abi.h` (no `vm_generation_counter`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/ptp/ptp_vmclock.c?h=v6.18.67
- `drivers/net/wireguard/device.c`, line 445: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/net/wireguard/device.c?h=v6.18.67#n445
- `net/core/secure_seq.c`, lines 22 to 28, 67 to 70: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/core/secure_seq.c?h=v6.18.67#n22
- `net/netfilter/nf_conntrack_proto_tcp.c`, lines 907 to 909, 1640: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nf_conntrack_proto_tcp.c?h=v6.18.67#n907
- `Documentation/networking/nf_conntrack-sysctl.rst`, lines 115 to 120: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/networking/nf_conntrack-sysctl.rst?h=v6.18.67#n115

User space:

- Debian 13 package versions: https://sources.debian.org/api/src/glibc/ (and the same for `openssl`, `systemd`, `openssh`, `chrony`, `linux`), read 2026-12-16
- glibc 2.41, `stdlib/arc4random.c` line 45 and `NEWS` lines 137 to 139: https://sourceware.org/git/?p=glibc.git;a=blob;f=stdlib/arc4random.c;hb=glibc-2.41
- OpenSSL 3.5.9, `crypto/rand/rand_local.h` lines 23 to 26: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rand/rand_local.h#L23-L26
- OpenSSL 3.5.9, `providers/implementations/rands/drbg.c` lines 662 to 680: https://github.com/openssl/openssl/blob/openssl-3.5.9/providers/implementations/rands/drbg.c#L662-L680
- OpenSSL 3.5.9, `crypto/rand/rand_lib.c` line 506: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rand/rand_lib.c#L506
- Go 1.27.0, `src/runtime/rand.go` lines 156 to 198: https://github.com/golang/go/blob/go1.27.0/src/runtime/rand.go#L156-L198
- Go 1.27.0, `src/math/rand/v2/rand.go` lines 267 to 278: https://github.com/golang/go/blob/go1.27.0/src/math/rand/v2/rand.go#L267-L278
- Go 1.27.0, `src/crypto/internal/fips140/drbg/rand.go` lines 43 to 45: https://github.com/golang/go/blob/go1.27.0/src/crypto/internal/fips140/drbg/rand.go#L43-L45
- Go 1.27.0, `src/internal/syscall/unix/getrandom.go` lines 25 to 32: https://github.com/golang/go/blob/go1.27.0/src/internal/syscall/unix/getrandom.go#L25-L32
- OpenSSH 10.0p1, `sshd.c` lines 514 to 525, 655 to 700, 1769 to 1774, 1906: https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd.c
- chrony 4.6.1, `util.c` lines 1523 to 1561: https://gitlab.com/chrony/chrony/-/blob/4.6.1/util.c#L1523
- chrony 4.6.1, `configure` line 430: https://gitlab.com/chrony/chrony/-/blob/4.6.1/configure#L430
- chrony 4.6.1, `doc/chrony.conf.adoc` lines 1323 to 1335: https://gitlab.com/chrony/chrony/-/blob/4.6.1/doc/chrony.conf.adoc#L1323
- systemd v257.13, `src/random-seed/random-seed.c` lines 124 to 142: https://github.com/systemd/systemd/blob/v257.13/src/random-seed/random-seed.c#L124-L142
- systemd v257.13, `src/libsystemd/sd-id128/sd-id128.c` lines 127 to 140: https://github.com/systemd/systemd/blob/v257.13/src/libsystemd/sd-id128/sd-id128.c#L127-L140
- systemd v257.13, `docs/RANDOM_SEEDS.md` lines 111 to 133: https://github.com/systemd/systemd/blob/v257.13/docs/RANDOM_SEEDS.md
- RFC 8446, section 5.3 (per-record nonce): https://www.rfc-editor.org/rfc/rfc8446#section-5.3

E2B (`e2b-dev/infra` at `d99bd4e`):

- `packages/orchestrator/pkg/sandbox/network/slot.go`, lines 32 to 44 and 274 to 275: https://github.com/e2b-dev/infra/blob/d99bd4ed307e002c960d935778957426ac90f25f/packages/orchestrator/pkg/sandbox/network/slot.go#L32-L44
- `packages/orchestrator/pkg/sandbox/network/network.go`, lines 280 and 285: https://github.com/e2b-dev/infra/blob/d99bd4ed307e002c960d935778957426ac90f25f/packages/orchestrator/pkg/sandbox/network/network.go#L280-L285
- `packages/orchestrator/pkg/sandbox/fc/client.go`, lines 116 to 127: https://github.com/e2b-dev/infra/blob/d99bd4ed307e002c960d935778957426ac90f25f/packages/orchestrator/pkg/sandbox/fc/client.go#L116-L127
- `packages/envd/internal/api/init.go`, lines 305 to 316 and 447 to 451: https://github.com/e2b-dev/infra/blob/d99bd4ed307e002c960d935778957426ac90f25f/packages/envd/internal/api/init.go#L305-L316
- `packages/envd/main.go`, lines 239 to 241: https://github.com/e2b-dev/infra/blob/d99bd4ed307e002c960d935778957426ac90f25f/packages/envd/main.go#L239-L241

Paper:

- Brooker, Catangiu, Danilov, Graf and others, "Restoring Uniqueness in MicroVM Snapshots", arXiv 2102.12892, section 1.1: https://arxiv.org/abs/2102.12892
