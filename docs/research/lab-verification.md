# Lab verification of the jailer and guest notes

Date: 2026-12-17. This note runs the claims of `jailer.md`, ADR 0015 and
`guest-kernel-and-base-image.md` on a throwaway lab VM, and records the
command, the output and a verdict for each. Those notes were written from
the code only. Where a run shows a note is wrong, the note is fixed in the
same change, and this note says so. ADR 0015 is not changed here; the
needed changes are listed at the end.

## Summary

| # | Claim | Verdict |
|---|---|---|
| 1 | A second start in a used jail fails; ADR 0015's cleanup makes a new start work; each step accepts "already gone" | Confirmed, with one correction: while the old Firecracker still runs, the error is `ETXTBSY` on the binary copy, not `EEXIST` |
| 2 | The ADR 0015 layout works end to end; the pid from the start is Firecracker's pid; a guest boots | Confirmed (Host kernels 6.8 and 6.18.67) |
| 3 | Tap attach as the VM's uid: own uid, other uid, no owner | Own uid works, other uid `EPERM`. No owner: **depends on the kernel**: works on 6.8, `EPERM` on 6.18.67 |
| 4 | Seccomp and credential posture of every thread | Confirmed. The task list also holds a KVM thread, `kvm-nx-lpage-recovery`, which #237 must expect |
| 5 | A seccomp violation ends Firecracker with exit code 148 | Confirmed |
| 6 | `kvm-pit/<pid>`: appears at `InstanceStart`, can be moved, survives `cgroup.kill`, `rmdir` gives `EBUSY` until the VM is gone; `kvm-pit/1` with `--new-pid-ns` | Confirmed. Only `cgroup.procs` works for the move; `cgroup.threads` gives `EOPNOTSUPP` |
| 7 | Core scheduling cookie for all threads and for `kvm-pit` | Confirmed in a nested guest with SMT. Without SMT every call gives `ENODEV` |
| 8 | The jailer's binary is a copy, through `copy_file_range` | Confirmed a copy (new inode). `copy_file_range` gives `EXDEV`, and Rust falls back to `sendfile` |
| 9 | Guest kernel config: 13 changed lines, every rule holds, `MITIGATION_*` set | **Partly wrong**: two lines of the fragment and one rule do not hold; the count of changed lines depends on the compiler |
| 10 | Base image with `mmdebstrap` and `mke2fs -d` as a normal user | Works, with three recipe fixes; the package list misses `udev` |
| 11 | Boot with the note's command line; Firecracker appends `root=` and `pci=off`; hostname, `eth0`, DNS, sshd | Confirmed, but `i8042.nopnp` breaks `SendCtrlAltDel`, and without `udev` the boot finishes only after a 90 s timeout |
| 12 | Pre-boot `debugfs` and `resize2fs` as a uid with no capabilities | Confirmed. Two corrections to the batch: `/root/.ssh` already exists, and `debugfs -f` exits 0 even when a command fails |
| 13 | The image build on the arm64 build machine, and its reproducibility | Works without qemu (OrbStack's Rosetta runs amd64); byte-for-byte reproducible once the SSH host keys are deleted; `mke2fs` uses `SOURCE_DATE_EPOCH` |

## Lab setup

- A Proxmox VM: Ubuntu 24.04.5, x86_64, 2 vCPUs (Intel i7-9850H, no SMT
  visible to the VM), 3 GB, nested KVM (`kvm_intel nested=Y`).
- Host kernels: Ubuntu `6.8.0-155-generic` first, then the Ubuntu mainline
  build `6.18.67-061867-generic` from kernel.ubuntu.com (its `CHECKSUMS`
  file matched both `.deb` files). Each section says which kernel it ran
  on. The mainline package's postinst failed (`run-parts: missing
  operand`); `update-initramfs -c` and `update-grub` by hand fixed that.
- Firecracker v1.18.0, the release `firecracker-v1.18.0-x86_64.tgz`,
  SHA-256 `1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd`
  (equal to the release's `.sha256.txt`). `sha256sum -c SHA256SUMS` inside
  it: every file OK. `firecracker-v1.18.0-x86_64` is `b33f46cd...`,
  `jailer-v1.18.0-x86_64` is `ddadbaa1...`, both static-pie. The release's
  `seccomp-filter-v1.18.0-x86_64.json` has the same SHA-256 (`e165d4a3...`)
  as `resources/seccomp/x86_64-unknown-linux-musl.json` at the `v1.18.0`
  tag (`eaf83bb7`). Installed as `/usr/bin/firecracker` and
  `/usr/bin/jailer`.
- Linux 6.18.67 source: `linux-6.18.67.tar.xz` from cdn.kernel.org, SHA-256
  `5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c`,
  equal to `os/patches/linux/6.18.67/linux.hash`.
- Tools: gcc 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.2, native x86_64),
  mmdebstrap 1.4.3, e2fsprogs 1.47.2 built from source (tarball SHA-256
  `08242e64...`, equal to kernel.org's `sha256sums.asc`), strace 6.8,
  gdb 15.1, QEMU 8.2.2, systemd 255 in the lab.
- The guest disk was built from Debian snapshot `20261215T000000Z`
  (section 10).

The scripts below were used for every jailer run. `fj.sh` does the steps
of ADR 0015 for the VM with short id `n`; `fc.sh` calls the API.

```
#!/bin/bash
# fj.sh setup|start|clean N  (as root)
set -u
cmd=$1; n=$2; shift 2
id=vm-$n; uid=$((100000+n)); jail=/run/fenice/jail/firecracker/$id
cg=/sys/fs/cgroup/fenice/vms/$id; disk=/var/lib/lab/vms/$n/rootfs.ext4
KERNEL=${KERNEL:-/var/lib/lab/vmlinux}
case $cmd in
setup)
  mkdir -p -m 0700 /run/fenice/jail/firecracker; mkdir -p /sys/fs/cgroup/fenice/vms
  mkdir -m 0700 $jail
  mount -t tmpfs -o size=16m,nr_inodes=256,mode=0700,nosuid jail-$id $jail
  mkdir -m 0700 $jail/root
  touch $jail/root/vmlinux $jail/root/rootfs.ext4
  mount --bind $KERNEL $jail/root/vmlinux
  mount -o remount,bind,ro,nosuid,nodev,noexec $jail/root/vmlinux
  chown $uid:$uid $disk && chmod 0600 $disk
  mount --bind $disk $jail/root/rootfs.ext4
  ip netns list | grep -qw $id || ip netns add $id
  ip -n $id link show tap0 >/dev/null 2>&1 || ip -n $id tuntap add dev tap0 mode tap user $uid group $uid
  ;;
start)   # prints the jailer's pid; a parent shell waits and saves the exit status
  rm -f /run/lab-$id.pid /run/lab-$id.exit
  setsid bash -c 'jailer "$@" </dev/null >/var/log/lab-'$id'.log 2>&1 & p=$!; echo $p > /run/lab-'$id'.pid; wait $p; echo $? > /run/lab-'$id'.exit' _ \
    --id $id --exec-file /usr/bin/firecracker --uid $uid --gid $uid \
    --chroot-base-dir /run/fenice/jail --netns /run/netns/$id \
    --cgroup-version 2 --parent-cgroup fenice/vms \
    --cgroup cpuset.cpus=0-1 --cgroup memory.max=805306368 --cgroup pids.max=64 \
    --resource-limit fsize=$(stat -c %s $disk) "$@" \
    -- --api-sock /run/firecracker.socket </dev/null >/dev/null 2>&1 &
  until [ -s /run/lab-$id.pid ]; do sleep 0.05; done; cat /run/lab-$id.pid
  ;;
clean)   # ADR 0015 order
  if echo 1 > $cg/cgroup.kill 2>/dev/null; then
    until grep -q "populated 0" $cg/cgroup.events; do sleep 0.05; done; echo "kill: ok"
  else echo "kill: $?"; fi
  umount -l $jail 2>&1 && echo "umount: ok"
  rmdir $jail 2>&1 && echo "rmdir jail: ok"
  rmdir $cg 2>&1 && echo "rmdir cgroup: ok"
  ;;
esac
```

```
#!/bin/bash
# fc.sh N METHOD PATH [JSON]
sock=/run/fenice/jail/firecracker/vm-$1/root/run/firecracker.socket
curl -s -w ' HTTP %{http_code}\n' --unix-socket $sock -X "$2" "http://localhost$3" ${4:+-H 'Content-Type: application/json' -d "$4"}
```

```
#!/bin/bash
# boot.sh N: configure, start, and time InstanceStart -> SSH banner
n=$1; id=vm-$n; ip=10.200.$n.2; gw=10.200.$n.1
ARGS=${ARGS:-"console=ttyS0 quiet reboot=k panic=1 i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd swiotlb=noforce net.ifnames=0 ip=$ip::$gw:255.255.255.252:fowl:eth0:off:$gw"}
ip -n $id addr replace $gw/30 dev tap0; ip -n $id link set tap0 up; ip -n $id link set lo up
fc.sh $n PUT /boot-source "{\"kernel_image_path\":\"/vmlinux\",\"boot_args\":\"$ARGS\"}"
fc.sh $n PUT /drives/rootfs '{"drive_id":"rootfs","path_on_host":"/rootfs.ext4","is_root_device":true,"is_read_only":false}'
fc.sh $n PUT /machine-config '{"vcpu_count":2,"mem_size_mib":1024}'
fc.sh $n PUT /network-interfaces/eth0 '{"iface_id":"eth0","host_dev_name":"tap0","guest_mac":"06:00:0a:c8:03:02"}'
t0=$(date +%s.%N)
fc.sh $n PUT /actions '{"action_type":"InstanceStart"}'
for i in $(seq 1 600); do
  b=$(ip netns exec $id timeout 0.5 bash -c "exec 3<>/dev/tcp/$ip/22 && head -c 40 <&3" 2>/dev/null) && [ -n "$b" ] && break
  sleep 0.05
done
echo "banner: $b"; echo "InstanceStart -> banner: $(echo "$(date +%s.%N) - $t0" | bc) s"
```

## 1. A second start, and the cleanup

Host kernel 6.8, then repeated on 6.18.67 with the same output.

```
# fj.sh setup 3; P=$(fj.sh start 3)            first start: works
# P2=$(fj.sh start 3); cat /var/log/lab-vm-3.log   second start, Firecracker still running
Failed to open /run/fenice/jail/firecracker/vm-3/root/firecracker: Text file busy (os error 26)
# echo 1 > /sys/fs/cgroup/fenice/vms/vm-3/cgroup.kill    Firecracker gone, jail left
# P3=$(fj.sh start 3); cat /var/log/lab-vm-3.log
Failed to create /dev/net/tun via mknod inside the jail: File exists (os error 17)
# fj.sh clean 3
kill: ok
umount: ok
rmdir jail: ok
rmdir cgroup: ok
# fj.sh setup 3; fj.sh start 3; fc.sh 3 GET /
{"id":"vm-3","state":"Not started","vmm_version":"1.18.0","app_name":"Firecracker"} HTTP 200
```

Each step again, with everything already gone (a short Python script that
calls `umount2(path, MNT_DETACH)`, `rmdir` and the write of `cgroup.kill`
directly; 6.18.67):

```
umount2 /run/x (a folder, not a mount point)   -1 Invalid argument
umount2 /run/nonexistent                       -1 No such file or directory
rmdir /run/nonexistent                         No such file or directory
rmdir /sys/fs/cgroup/nonexistent               No such file or directory
write .../nonexistent/cgroup.kill              No such file or directory
```

**Verdict: confirmed, with a correction.** A used jail cannot be started
again, and the cleanup makes a new start work. But the error depends on
the state: while the old Firecracker still runs, the jailer fails first at
step 8, because its copy of the binary is being executed (`ETXTBSY`). Only
when it is dead does the start reach `mknod` and fail with `EEXIST`. The pid
file comes after `mknod`, so it is never reached. "Already gone" means
`ENOENT` for every step, plus `EINVAL` from `umount2` when the jail folder
still exists but is no longer a mount point (a crash between steps 2 and
3). `feniced` must accept both. Fixed in `jailer.md` section 1.3.

Could differ on 6.18: no; the run on 6.18.67 gave the same errors.

## 2. The ADR 0015 layout, end to end

Host kernel 6.8; repeated on 6.18.67 with the same result.

```
# fj.sh setup 3; P=$(fj.sh start 3)
pid=62481 comm=firecracker cgroup.procs=62481 firecracker.pid=62481
# findmnt -R /run/fenice/jail/firecracker/vm-3 -o TARGET,FSTYPE,OPTIONS
/run/fenice/jail/firecracker/vm-3                    tmpfs rw,nosuid,relatime,size=16384k,nr_inodes=256,mode=700,inode64
|-/run/fenice/jail/firecracker/vm-3/root/vmlinux     ext4  ro,nosuid,nodev,noexec,relatime,...
'-/run/fenice/jail/firecracker/vm-3/root/rootfs.ext4 ext4  rw,relatime,...
# cat /sys/fs/cgroup/fenice/vms/vm-3/{cpuset.cpus,memory.max,pids.max}
0-1
805306368
64
# grep -E "Max file size|Max open files" /proc/$P/limits
Max file size             12884901888          12884901888          bytes
Max open files            2048                 2048                 files
# ls -l .../vm-3/root .../vm-3/root/dev .../vm-3/root/dev/net     (shell umask 022)
-rwxr-xr-x 100003 100003 firecracker
-rw-r--r-- root   root   firecracker.pid
-rw------- 100003 100003 rootfs.ext4
-rw-r--r-- root   root   vmlinux
drwx------ 100003 100003 dev, run
crw------- 100003 100003 10,232 kvm; 1,9 urandom; 10,257 userfaultfd; 10,200 net/tun
# boot.sh 3
banner: SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4
InstanceStart -> banner: 2.745187309 s
```

The parent of `$P` is the `bash` that started the jailer, and that `bash`
got Firecracker's exit status (148 in section 5, 0 after Ctrl-Alt-Del in
section 11).

**Verdict: confirmed.** The bind mounts made before the start reach the
jail, the kernel is read-only, the cgroup and rlimits are set, and the pid
from starting the jailer is Firecracker's pid (`comm`, `cgroup.procs` and
`firecracker.pid` all agree). `/dev/userfaultfd` appears because the lab
kernels have `CONFIG_USERFAULTFD`; fenice's Host does not.

Could differ on 6.18: no; the same run on 6.18.67 booted the guest in
2.56 s.

## 3. Attaching to a tap, by owner

Firecracker opens the tap at `PUT /network-interfaces`
(`src/vmm/src/devices/virtio/net/device.rs` line 363), before any guest
runs, so no boot is needed. Firecracker runs as uid 100003 with
`CapEff: 0`, in netns `vm-3`.

```
# ip -n vm-3 tuntap add dev tapnone  mode tap
# ip -n vm-3 tuntap add dev tapother mode tap user 100004 group 100004
# ip -n vm-3 tuntap add dev tapgrp   mode tap group 100003
# ip -n vm-3 tuntap add dev tapuser  mode tap user 100003
# for t in tap0 tapnone tapother tapgrp tapuser; do fc.sh 3 PUT /network-interfaces/$t "{\"iface_id\":\"$t\",\"host_dev_name\":\"$t\"}"; done
```

| Tap | 6.8.0-155 | 6.18.67 |
|---|---|---|
| `tap0`, user and group 100003 | 204 | 204 |
| no user, no group | **204** | **400 `Operation not permitted (os error 1)`** |
| user and group 100004 | 400 `EPERM` | 400 `EPERM` |
| group 100003 only | 204 | 204 |
| user 100003 only | (not run) | 204 |

Linux 6.18.67 `drivers/net/tun.c` lines 525 to 538:

```
	/* If both uid and gid are set, *both* must match */
	if ((uid_valid(tun->owner) || gid_valid(tun->group)) &&
	    (!uid_valid(tun->owner) || uid_eq(cred->euid, tun->owner)) &&
	    (!gid_valid(tun->group) || in_egroup_p(tun->group)))
		return true;

	return ns_capable(net->user_ns, CAP_NET_ADMIN);
```

**Verdict: the open question is answered, and the answer depends on the
kernel.** On 6.18.67, a tap with neither owner nor group needs
`CAP_NET_ADMIN`, as `jailer.md` read from the code. On the 6.8 kernel, any
uid may attach to such a tap. That older rule is what lets Firecracker's
own tests pass with a tap made without `user`. A tap owned by another uid
gives `EPERM` on both. ADR 0015's decision (the tap belongs to the VM's uid
and gid) is right and is now also required for Firecracker to work at all.
Fixed in `jailer.md` sections 2.4 and 10.

## 4. Seccomp and credentials of every thread

Host kernel 6.8; the same on 6.18.67.

```
# before InstanceStart
firecracker: NoNewPrivs: 0 Seccomp: 0 Seccomp_filters: 0
fc_api: NoNewPrivs: 1 Seccomp: 2 Seccomp_filters: 1
# after InstanceStart, every entry of /proc/$P/task
62481 firecracker:     NoNewPrivs: 1 Seccomp: 2 Seccomp_filters: 1
62484 fc_api:          NoNewPrivs: 1 Seccomp: 2 Seccomp_filters: 1
62519 fc_vcpu 0:       NoNewPrivs: 1 Seccomp: 2 Seccomp_filters: 1
62520 fc_vcpu 1:       NoNewPrivs: 1 Seccomp: 2 Seccomp_filters: 1
62521 kvm-nx-lpage-re: NoNewPrivs: 1 Seccomp: 2 Seccomp_filters: 1
# for t in /proc/$P/task/*; do grep -E "^(Uid|Gid|Groups|Cap...):" $t/status; done | sort | uniq -c
5 Uid: 100003 100003 100003 100003|Gid: 100003 100003 100003 100003|Groups: |CapInh: 0000000000000000|CapPrm: 0000000000000000|CapEff: 0000000000000000|CapBnd: 000001ffffffffff|CapAmb: 0000000000000000|
# cat /proc/sys/kernel/cap_last_cap
40
```

**Verdict: confirmed, with an addition.** Before `InstanceStart` only the
main thread has no filter; after it every thread has one. `CapBnd` is full
(bits 0 to 40), the other four sets are 0, all uids and gids are 100003,
and `Groups` is empty. The addition: `/proc/<pid>/task` also lists
`kvm-nx-lpage-recovery`, a KVM thread that runs in Firecracker's thread
group (a `vhost_task`). It is not a Firecracker thread, but it inherits the
main thread's filter, so it passes the checks. #237 must not expect exactly
"main, `fc_api`, one per vCPU". The `kvm-pit` kernel thread is not in the
task list (section 6). Added to `jailer.md` section 9 (#237).

Could differ on 6.18: no; the same five entries appeared on 6.18.67.

## 5. A seccomp violation ends Firecracker with 148

The helper, Firecracker's `tests/host_tools/test_syscalls.c` from
`v1.18.0`, built with `gcc -static`, under the filters of the release's
`seccompiler-bin`:

```
$ seccompiler-bin --input-file seccomp.json --target-arch x86_64 --output-file out.bpf --split-output
$ ls -l          api.bpf 848, vcpu.bpf 880, vmm.bpf 1552 bytes
$ ./test_syscalls /dev/null 39       -> exit 0     (no filter)
$ ./test_syscalls vmm.bpf 186        -> exit 0     (gettid, control)
$ ./test_syscalls vmm.bpf 318 0 0 0  -> exit 0     (getrandom, control)
$ ./test_syscalls vmm.bpf 39         -> exit 159   Bad system call (getpid)
$ ./test_syscalls vmm.bpf 59         -> exit 159   (execve)
$ ./test_syscalls vmm.bpf 200 0 9    -> exit 159   (tkill SIGKILL)
$ ./test_syscalls vmm.bpf 200 0 6    -> exit 0     (tkill SIGABRT)
$ ./test_syscalls vmm.bpf 41 2 1 0   -> exit 159   (socket AF_INET)
$ ./test_syscalls vmm.bpf 41 1 524289 0 -> exit 0  (socket AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC)
$ ./test_syscalls vcpu.bpf 41 1 524289 0 -> exit 159
$ ./test_syscalls api.bpf 16 0 44672 -> exit 159   (ioctl KVM_RUN)
$ ./test_syscalls vmm.bpf 319 0 0    -> exit 159   (memfd_create flags 0)
$ ./test_syscalls vmm.bpf 319 0 3    -> exit 0     (MFD_CLOEXEC|MFD_ALLOW_SEALING)
```

A plain process under the filter dies by `SIGSYS` (shell status 159). To
see Firecracker's own handler, gdb made the main thread of a running,
booted Firecracker (in `epoll_pwait`, syscall 281) run `getpid` (39) at its
`syscall` instruction:

```
# gdb -p $P -batch -ex 'x/2bx $pc-2' -ex 'set $orig_rax=-1' -ex 'set $rax=39' -ex 'set $pc=$pc-2' -ex detach
0x72d11254f6ff:	0x0f	0x05
# cat /run/lab-vm-3.exit
148
# tail -2 /var/log/lab-vm-3.log
[vm-3:main] Shutting down VM after intercepting signal 31, code 1.
[vm-3:main] Shutting down VM after intercepting a bad syscall (39).
```

In the code: `src/vmm/src/lib.rs` lines 186 to 209 define `BadSyscall =
148`; `signal_handler.rs` handles `SIGSYS`, logs the syscall number when
`si_code` is `SYS_SECCOMP`, and exits with that code (any other `SIGSYS`
gives 2).

**Verdict: confirmed.** The parent that started the jailer sees exit
status 148, not a death by signal 31. The helper's 159 matches
`jailer.md` section 4.3.

Could differ on 6.18: no. Seccomp's `SECCOMP_RET_TRAP` and the handler do
not depend on the version; this ran on 6.8.

## 6. The `kvm-pit` thread

Host kernel 6.8; every step repeated on 6.18.67 with the same result.

```
# ps -eo comm | grep -c kvm-pit           before InstanceStart
0
# ps -eLo pid,tid,comm,cgroup | grep kvm-pit       after
  62517   62517 kvm-pit/62481   -           (62481 is Firecracker's pid; cgroup 0::/)
# echo 62517 > /sys/fs/cgroup/fenice/vms/vm-3/cgroup.threads
echo: write error: Operation not supported
# echo 62517 > /sys/fs/cgroup/fenice/vms/vm-3/cgroup.procs; cat /proc/62517/cgroup
0::/fenice/vms/vm-3
# echo 1 > .../vm-3/cgroup.kill, then rmdir in a loop, 10 ms apart
try 1: procs=[62517 ] populated 1 pit-alive=y  Device or resource busy
try 2: procs=[]       populated 1 pit-alive=n  Device or resource busy
try 3: rmdir ok
```

One throwaway run with `--new-pid-ns` (6.8 and 6.18.67):

```
jailer=69428 jailer-exit=0 firecracker=69429 firecracker.pid=69429 NSpid=69429 1
# after InstanceStart
  69456 kvm-pit/1
# kill -TERM 69429; sleep 0.5; ps -p 69429
SIGTERM-ignored-still-alive
```

**Verdict: confirmed.** The thread is named after Firecracker's pid,
appears at `InstanceStart`, and is not killed by `cgroup.kill`. Two
details: only `cgroup.procs` can move it (a kernel thread is its own
thread group, and `cgroup.threads` moves only between cgroups of one
threaded domain); and `rmdir` gives `EBUSY` only while `cgroup.events`
still says `populated 1`, which lasts until the thread is gone (about
20 ms here). So "wait for `populated 0`" already covers `kvm-pit`, and the
`rmdir` retry is a safety net. With `--new-pid-ns` the thread is
`kvm-pit/1` and a `SIGTERM` from the Host is ignored. Fixed in `jailer.md`
section 9 (#164).

## 7. Core scheduling

The lab VM has no SMT (`Thread(s) per core: 1`,
`/sys/devices/system/cpu/smt/control` is `notsupported`), and the
kernel refuses every `PR_SCHED_CORE` call then (`kernel/sched/core_sched.c`
line 139, `if (!static_branch_likely(&sched_smt_present)) return
-ENODEV`):

```
$ sudo coresched create $$
CREATE: No such device
```

So the test ran one level down: QEMU in the lab VM with `-smp
2,sockets=1,cores=1,threads=2 -cpu host`, the 6.18.67 mainline kernel, the
Debian disk of section 10 plus the KVM modules, Firecracker and the guest
`vmlinux`, and this script as `init`. Firecracker ran as root without the
jailer; the guest had 1 vCPU and no disk (`panic=0` keeps the VM alive
after the root mount fails).

```
#!/bin/sh
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev; mount -t tmpfs tmp /run
for m in irqbypass kvm kvm-intel; do /usr/local/bin/insmod1 /opt/$m.ko; done   # insmod1: one finit_module call
firecracker --api-sock /run/fc.sock >/run/fc.log 2>&1 &
P=$!; sleep 0.5
api() { curl -s --unix-socket /run/fc.sock -X PUT "http://x$1" -H 'Content-Type: application/json' -d "$2"; }
api /boot-source '{"kernel_image_path":"/opt/vmlinux","boot_args":"console=ttyS0 quiet panic=0"}'
api /machine-config '{"vcpu_count":1,"mem_size_mib":128}'
api /actions '{"action_type":"InstanceStart"}'
sleep 1
T=$(for d in /proc/[0-9]*; do [ "$(cat $d/comm)" = "kvm-pit/$P" ] && basename $d; done)
for t in $(ls /proc/$P/task) $T; do coresched get $t; done
coresched create $P; for t in $(ls /proc/$P/task) $T; do coresched get $t; done
coresched share $P $T; coresched get $P; coresched get $T
echo o > /proc/sysrq-trigger; sleep 30
```

`coresched` is a small C program:

```
// coresched create PID | get TID | share FROM_PID TO_TID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
enum { GET = 0, CREATE = 1, SHARE_TO = 2, SHARE_FROM = 3 };
enum { SCOPE_THREAD = 0, SCOPE_THREAD_GROUP = 1 };
static void chk(int r, const char *what) { if (r) { printf("%s: %s\n", what, strerror(errno)); exit(1); } }
int main(int argc, char **argv) {
    int a = atoi(argv[2]);
    if (!strcmp(argv[1], "create"))
        chk(prctl(PR_SCHED_CORE, CREATE, a, SCOPE_THREAD_GROUP, 0), "CREATE");
    else if (!strcmp(argv[1], "get")) {
        unsigned long long c = 0;
        chk(prctl(PR_SCHED_CORE, GET, a, SCOPE_THREAD, &c), "GET");
        printf("%d cookie=%#llx\n", a, c);
    } else if (!strcmp(argv[1], "share")) {
        chk(prctl(PR_SCHED_CORE, SHARE_FROM, a, SCOPE_THREAD, 0), "SHARE_FROM");
        chk(prctl(PR_SCHED_CORE, SHARE_TO, atoi(argv[3]), SCOPE_THREAD, 0), "SHARE_TO");
    }
    return 0;
}
```

Output (threads 95 main, 97 `fc_api`, 102 `fc_vcpu 0`, 103
`kvm-nx-lpage-recovery`; 101 is `kvm-pit/95`):

```
smt active: 1, kernel 6.18.67-061867-generic
== before            102, 103, 95, 97, 101: cookie=0
CREATE 95 SCOPE_THREAD_GROUP: ok
== after CREATE      102, 103, 95, 97: cookie=0xa03915b0;  101: cookie=0
SHARE_FROM 95, SHARE_TO 101: ok
== after SHARE       95: cookie=0xa03915b0;  101: cookie=0xa03915b0
```

**Verdict: confirmed on 6.18.67 with SMT.** `CREATE` with the thread group
scope gives every thread of Firecracker (and the `kvm-nx-lpage-recovery`
thread) one cookie; the `kvm-pit` thread gets the same cookie only through
`SHARE_FROM` then `SHARE_TO`. Not tried: the calls from a non-root
`feniced` thread, and the call on a jailed Firecracker (the kernel checks
only `ptrace_may_access`). New: on a Host without SMT, or with SMT turned
off (`nosmt`), every call gives `ENODEV`. #237's cookie check and ADR 0010
must treat that as "core scheduling not needed", not as a failure.

## 8. The jailer's copy of the binary

Host kernel 6.8, and again on 6.18.67. First with the binary on ext4, then
with it on a tmpfs (fenice's layout: the root is a tmpfs, the jail is
another tmpfs).

```
# strace -f -e trace=copy_file_range,sendfile jailer --id vm-4 --exec-file /run/fcbin/firecracker ...
copy_file_range(3, NULL, 4, NULL, 1073741824, 0) = -1 EXDEV (Invalid cross-device link)
sendfile(4, 3, NULL, 2147479552)  = 3921872
sendfile(4, 3, NULL, 2147479552)  = 0
# stat -c "%n inode=%i dev=%d" /run/fcbin/firecracker .../vm-4/root/firecracker
/run/fcbin/firecracker inode=2 dev=47
/run/fenice/jail/firecracker/vm-4/root/firecracker inode=5 dev=48
```

From ext4 (`/usr/bin/firecracker`, inode 44978, dev 2049) the result was
the same: `EXDEV`, then `sendfile`, and the copy is inode 5 on the jail's
tmpfs.

**Verdict: confirmed, with a detail.** The copy is a new inode on another
file system. Rust's `std::io::copy` does try `copy_file_range` first, as
`jailer.md` section 2.3 says, but between two different file systems the
kernel returns `EXDEV` and Rust falls back to `sendfile`. The XFS reflink
case of section 2.3 was not tested (no XFS in the lab). Added to
`jailer.md` section 2.3.

## 9. The guest kernel config and build

On the lab VM (Host kernel 6.8), with the native gcc 13.3.0:

```
$ tar xJf linux-6.18.67.tar.xz && cd linux-6.18.67
$ cp microvm-kernel-ci-x86_64-6.18.config .config && make olddefconfig
$ # lines of the base config (CONFIG_ and "is not set") missing from the result:
$ comm -23 <(grep -E '^(CONFIG_|# CONFIG_.* is not set)' base | sort) <(grep -E '^(CONFIG_|# CONFIG_.* is not set)' .config | sort) | wc -l
22
$ ... | grep -v '^#'
CONFIG_AS_VERSION=24100
CONFIG_CC_VERSION_TEXT="gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-5)"
CONFIG_CRYPTO_FIPS140_EXTMOD=y
CONFIG_CRYPTO_FIPS140_HMAC_KEY="Sphinx of black quartz, judge my vow"
CONFIG_CRYPTO_FIPS=y
CONFIG_CRYPTO_FIPS_NAME="Amazon Linux 2023 Kernel Cryptographic API"
CONFIG_CRYPTO_JITTERENTROPY_MEMSIZE_2=y
CONFIG_GCC_VERSION=110500
CONFIG_LD_VERSION=24100
CONFIG_MICROVM=y
CONFIG_PAHOLE_VERSION=129
CONFIG_SYSGENID=y
```

Added by `olddefconfig`: `CC_HAS_ASSUME`, `ACPI_PLATFORM_PROFILE`, three
`CC_HAS_AUTO_VAR_INIT_*` lines, and two `is not set` lines. No
`GCC_PLUGINS` (the lab has no gcc plugin headers) and `CC_HAS_MARCH_NATIVE`
stays.

Then with the note's `fenice.config`:

```
$ cp microvm-kernel-ci-x86_64-6.18.config .config
$ scripts/kconfig/merge_config.sh -m .config fenice.config && make olddefconfig
$ # each fragment line and each rules.txt line, checked with grep -x:
MISSING: CONFIG_BRIDGE_VLAN_FILTERING=y          (fragment)
MISSING: CONFIG_SERIO_I8042=y                    (rules.txt)
$ grep -nE 'VLAN_8021Q|^# CONFIG_SERIO is' microvm-kernel-ci-x86_64-6.18.config
1487:# CONFIG_VLAN_8021Q is not set
2088:# CONFIG_SERIO is not set
$ grep -A3 'config BRIDGE_VLAN_FILTERING' net/bridge/Kconfig
	bool "VLAN filtering"
	depends on BRIDGE
	depends on VLAN_8021Q
$ grep -A3 '^config CRYPTO_FIPS$' crypto/Kconfig
	bool "FIPS 200 compliance"
	depends on (CRYPTO_ANSI_CPRNG || CRYPTO_DRBG) && CRYPTO_SELFTESTS
	depends on (MODULE_SIG || !MODULES)
```

The fragment that was built adds these lines to the note's fragment:

```
# BRIDGE_VLAN_FILTERING depends on VLAN_8021Q.
CONFIG_VLAN_8021Q=y
# SendCtrlAltDel needs the i8042 keyboard (from Firecracker's ci.config).
CONFIG_SERIO=y
CONFIG_SERIO_I8042=y
CONFIG_SERIO_LIBPS2=y
CONFIG_INPUT_KEYBOARD=y
CONFIG_KEYBOARD_ATKBD=y
```

With it, every fragment line and every rule holds, and:

```
$ grep -E 'MITIGATION_(RETHUNK|SRSO|UNRET_ENTRY|ITS)|HAVE_CALL_THUNKS' .config
CONFIG_HAVE_CALL_THUNKS=y
CONFIG_MITIGATION_RETHUNK=y
CONFIG_MITIGATION_UNRET_ENTRY=y
CONFIG_MITIGATION_SRSO=y
CONFIG_MITIGATION_ITS=y
$ grep -E 'CRYPTO_FIPS=|CRYPTO_FIPS_NAME' .config
CONFIG_CRYPTO_FIPS=y
CONFIG_CRYPTO_FIPS_NAME="Amazon Linux 2023 Kernel Cryptographic API"
$ /usr/bin/time -v make -j2 vmlinux
	Elapsed (wall clock) time (h:mm:ss or m:ss): 21:00.77
	Exit status: 0
$ ls -l vmlinux; size vmlinux
27846416 vmlinux
   text	   data	    bss	    dec
16823953	4433568	2920448	24177969
$ strip vmlinux    -> 24541464 bytes
```

**Verdict: partly wrong.**

- The count of changed lines depends on the compiler. With gcc 13.3 it is
  12 set lines (7 options and 5 version lines), not 13 (the note's gcc
  15.3 also dropped `CC_HAS_MARCH_NATIVE`). The conclusion stands: the
  Firecracker file cannot be a fragment for `check-kernel-config`.
- `CRYPTO_FIPS`, `CRYPTO_FIPS_NAME` and `CRYPTO_JITTERENTROPY_MEMSIZE_2`
  are upstream options, not Amazon Linux ones. They drop only because the
  base config has `MODULES=y` without `MODULE_SIG`. With fenice's
  `# CONFIG_MODULES is not set` they come back, with the Amazon name
  string. FIPS mode still needs `fips=1` on the command line, so this is
  harmless, but the note's table was wrong. `CRYPTO_FIPS140_*`, `MICROVM`
  and `SYSGENID` are the Amazon Linux only options.
- `CONFIG_BRIDGE_VLAN_FILTERING=y` silently drops: it needs
  `CONFIG_VLAN_8021Q=y`, which the base config has off.
- The rule `CONFIG_SERIO_I8042=y` fails: the base config has `# CONFIG_SERIO
  is not set`. The keyboard lines come only from Firecracker's `ci.config`,
  which the note does not use. Without them there is no `SendCtrlAltDel`.
- The `MITIGATION_*` lines are all set with a native x86_64 gcc, as the
  note expects.

Fixed in `guest-kernel-and-base-image.md` (Result 1, Recommendations,
section 1.3, section 10). Build size and time are new numbers for #223:
`vmlinux` is 27.8 MB (24.5 MB stripped), and it took 21 minutes on two
nested vCPUs.

Could differ on 6.18: this is the 6.18.67 source; the compiler is the only
input that differs from fenice's (Buildroot gcc 15.3).

## 10. The Base image

As a normal user on the lab VM (Ubuntu 24.04).

```
#!/bin/sh
# customize.sh ROOT  (installed as /usr/local/bin/customize.sh)
set -e
r=$1
rm -f "$r/etc/apt/sources.list.d/"*.list "$r/etc/apt/sources.list.d/"*.sources
cat > "$r/etc/apt/sources.list" <<'X'
deb http://deb.debian.org/debian trixie main
deb http://deb.debian.org/debian trixie-updates main
deb http://security.debian.org/debian-security trixie-security main
X
rm -f "$r"/etc/ssh/ssh_host_*
ln -sf /dev/null "$r/etc/systemd/system/sshd-keygen.service"
mkdir -p "$r/etc/ssh/sshd_config.d"
printf 'HostKey /etc/ssh/ssh_host_ed25519_key\nPasswordAuthentication no\n' > "$r/etc/ssh/sshd_config.d/fenice.conf"
printf 'refclock PHC /dev/ptp0 poll 3 dpoll -2 offset 0\nmakestep 1 -1\n' > "$r/etc/chrony/chrony.conf"
```

```
export SOURCE_DATE_EPOCH=1797292800
snap=20261215T000000Z
mmdebstrap --mode=unshare --variant=minbase \
  --keyring=/usr/share/keyrings/debian-archive-keyring.gpg \
  --include=systemd-sysv,openssh-server,ca-certificates,curl,tmux,unattended-upgrades,iproute2,chrony \
  --aptopt='Acquire::Check-Valid-Until "false"' \
  --customize-hook='rm "$1/etc/hostname"' \
  --customize-hook='ln -sf /proc/net/pnp "$1/etc/resolv.conf"' \
  --customize-hook='/usr/local/bin/customize.sh "$1"' \
  trixie base.tar \
  "deb http://snapshot.debian.org/archive/debian/$snap trixie main" \
  "deb http://snapshot.debian.org/archive/debian/$snap trixie-updates main" \
  "deb http://snapshot.debian.org/archive/debian-security/$snap trixie-security main"
I: success in 57.4345 seconds

truncate -s 2G base.ext4
LC_ALL=C.UTF-8 mke2fs -q -t ext4 -b 4096 -J size=64 -m 0 \
  -U 2c5c0d0e-0000-4000-8000-000000000001 \
  -E lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,hash_seed=2c5c0d0e-0000-4000-8000-000000000002 \
  -d base.tar base.ext4
```

What it took to get there:

1. Ubuntu 24.04 turns off unprivileged user namespaces through AppArmor
   (`kernel.apparmor_restrict_unprivileged_userns = 1`; `unshare --user`
   fails). The lab set it to 0. Debian 13 does not have this switch.
2. Without `--keyring`, mmdebstrap on Ubuntu uses Ubuntu's apt keys, and
   `apt-get update` fails with `NO_PUBKEY 6ED0E7B82643E131 ...`. Ubuntu's
   `debian-archive-keyring` 2023.4ubuntu1 has no trixie key, but the
   bookworm keys (`6ED0E7B82643E131`, security `BDE6D2B9216EC7A8`) also
   sign the trixie Release files of this snapshot, so it works. On a Debian
   13 build machine none of this is needed.
3. A `--customize-hook` runs as the mapped root, a subuid, which cannot
   enter a 0750 home folder (`Permission denied`). The script must live in
   a path any uid can read.
4. Ubuntu 24.04 has e2fsprogs 1.47.0, whose `mke2fs -d` takes only a
   folder; tarball input came in 1.47.1. So e2fsprogs 1.47.2 was built from
   source.
5. `mke2fs -d base.tar` fails under the C locale: `__populate_fs_from_tar:
   ... cannot read archive header: "Pathname can't be converted from UTF-8
   to current locale."`. The tarball has non-ASCII file names (for example
   `/etc/ssl/certs/NetLock_Arany_=Class_Gold=_Főtanúsítvány.pem`
   from `ca-certificates`). With `LC_ALL=C.UTF-8` it works. A build with
   `--disable-nls` never calls `setlocale` and fails in every locale.

mmdebstrap 1.4.3 is not too old for trixie. Results:

```
base.tar: 227581440 bytes; 159 packages; Installed-Size sum 208384 KiB
base.ext4: 2 GiB apparent, 303 MiB allocated; e2fsck: 10815/131072 files, 86124/524288 blocks
Filesystem UUID:          2c5c0d0e-0000-4000-8000-000000000001
Directory Hash Seed:      2c5c0d0e-0000-4000-8000-000000000002
Filesystem features:      has_journal ext_attr resize_inode dir_index orphan_file filetype extent 64bit flex_bg metadata_csum_seed sparse_super large_file huge_file dir_nlink extra_isize metadata_csum
Total journal size:       64M
16 of 16 groups ITABLE_ZEROED
/etc/hostname: File not found by ext2_lookup
/etc/resolv.conf: symlink -> /proc/net/pnp
/etc/machine-id: 0 bytes
/etc/ssh: no ssh_host_* files
openssh-server 1:10.0p1-7+deb13u4, systemd 257.13-1~deb13u1, chrony 4.6.1-3+deb13u2,
curl 8.14.1-2+deb13u7, tmux 3.5a-3, unattended-upgrades 2.12, ca-certificates 20250419+deb13u1
```

The image has **no `udev`**: `minbase` does not include it, and
mmdebstrap does not install Recommends. Section 11 shows what that costs.
With `udev` added to `--include`, the result is 161 packages, an
Installed-Size of 218764 KiB, a 251737600-byte tarball and 326 MiB
allocated.

**Verdict: works, with fixes to the recipe.** Add `udev` to the package
list, run `mke2fs` with a UTF-8 locale, and keep hook scripts readable by
any uid. Not tested: two builds compared byte for byte, and whether mke2fs
1.47.2 takes file times from `SOURCE_DATE_EPOCH` (files made by mmdebstrap
show the clamped date 15-Dec-2026). Not tested either: an arm64 build
machine with qemu-user; this ran on x86_64. Fixed in
`guest-kernel-and-base-image.md` (Recommendations and section 3.3).

## 11. Booting the guest

Through the layout of section 2, with the guest kernel of section 9 and the
disk of section 10 after the pre-boot step of section 12. The command line
was the note's line. The tap's Host side, `10.200.3.1/30`, is in netns
`vm-3`, and the lab reaches the guest with `ip netns exec vm-3 ssh`.

Inside the guest:

```
$ cat /proc/cmdline
console=ttyS0 quiet reboot=k panic=1 i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd swiotlb=noforce net.ifnames=0 ip=10.200.3.2::10.200.3.1:255.255.255.252:fowl:eth0:off:10.200.3.1 pci=off root=/dev/vda rw virtio_mmio.device=4K@0xc0001000:5 virtio_mmio.device=4K@0xc0002000:6
$ hostname; ls /etc/hostname
fowl
ls: cannot access '/etc/hostname': No such file or directory
$ ip -br link | grep eth; ip -br addr show eth0
eth0             UP             06:00:0a:c8:03:02 <BROADCAST,MULTICAST,UP,LOWER_UP>
eth0             UP             10.200.3.2/30 fe80::400:aff:fec8:302/64
$ ls -l /etc/resolv.conf; cat /etc/resolv.conf
lrwxrwxrwx 1 root root 13 Dec 15 00:00 /etc/resolv.conf -> /proc/net/pnp
#MANUAL
nameserver 10.200.3.1
$ systemctl is-active ssh.service; ls /etc/ssh | grep host
active
ssh_host_ed25519_key
ssh_host_ed25519_key.pub
# on the lab: the guest's key is the one the pre-boot step wrote
256 SHA256:uQ5LSiLU3v0LWbbHdjeK64N9uYULaJuZoQvZqz0nYBE vm3-host (ED25519)
256 SHA256:uQ5LSiLU3v0LWbbHdjeK64N9uYULaJuZoQvZqz0nYBE 10.200.3.2 (ED25519)
```

Timing, image **without** `udev` (Host 6.8):

```
InstanceStart -> banner: 2.740505079 s
$ systemctl list-jobs
84  getty.target               start waiting
86  dev-ttyS0.device           start running
85  serial-getty@ttyS0.service start waiting
$ journalctl -b | grep dev-ttyS0
09:48:50 systemd[1]: Expecting device dev-ttyS0.device - /dev/ttyS0...
09:50:20 systemd[1]: Timed out waiting for device dev-ttyS0.device - /dev/ttyS0.
$ systemd-analyze        (after the timeout)
Startup finished in 555ms (kernel) + 1min 30.553s (userspace) = 1min 31.109s
```

Timing, image **with** `udev` (Host 6.8; on Host 6.18.67 the numbers were
2.56 s, and 472 ms + 1.892 s = 2.364 s):

```
InstanceStart -> banner: 2.745187309 s
$ systemd-analyze
Startup finished in 539ms (kernel) + 1.928s (userspace) = 2.468s
graphical.target reached after 1.925s in userspace.
$ systemd-analyze critical-chain ssh.service
ssh.service +290ms
'-basic.target @1.626s
  '-sockets.target @1.626s
    '-systemd-hostnamed.socket @1.626s
      '-sysinit.target @1.622s
        '-systemd-binfmt.service @764ms +858ms
          '-proc-sys-fs-binfmt_misc.mount @1.582s +37ms
            '-systemd-journald.socket @502ms
              '- -.mount @343ms
$ systemd-analyze blame | head -6
858ms systemd-binfmt.service
635ms dev-vda.device
290ms ssh.service
192ms ldconfig.service
166ms chrony.service
146ms systemd-udevd.service
$ systemctl --failed --no-legend
chrony.service loaded failed failed chrony, an NTP client/server
$ journalctl -b -u chrony.service
chronyd[210]: Could not open /dev/ptp0 : No such file or directory
chronyd[210]: Fatal error : Could not open PHC
```

Without `net.ifnames=0` (image with `udev`), `eth0` keeps its name too:

```
$ grep -c ifnames /proc/cmdline; ip -br link | grep eth
0
eth0             UP             06:00:0a:c8:03:02 ...
$ udevadm info /sys/class/net/eth0 | grep -E 'ID_NET_NAME|ID_PATH'
E: ID_NET_NAME_MAC=enx06000ac80302
E: ID_PATH=platform-LNRO0005:01
E: ID_NET_NAME=eth0
```

Ctrl-Alt-Del, Host 6.18.67, the guest kernel with the keyboard lines of
section 9:

```
# with the note's line (i8042.nopnp), guest dmesg:
i8042: PNP detection disabled
i8042 i8042: probe with driver i8042 failed with error -22
# fc.sh 3 PUT /actions '{"action_type":"SendCtrlAltDel"}'  -> 204; the VM still runs after 31 s
# the same line without i8042.nopnp:
i8042: PNP: PS/2 Controller [PNP0303:PS2] at 0x60,0x64 irq 29
serio: i8042 KBD port at 0x60,0x64 irq 29
input: AT Raw Set 2 keyboard as /devices/platform/i8042/serio0/input/input0
# fc.sh 3 PUT /actions '{"action_type":"SendCtrlAltDel"}'
exit=0 after .746753019 s
[    4.324651] reboot: Restarting system
[vm-3:main] Firecracker exiting successfully. exit_code=0
```

The guest's interrupts show why: there are no legacy IRQ numbers (the
serial port's GSI 4 is Linux IRQ 28), so the i8042 driver can use the
keyboard IRQ only when ACPI PNP describes the controller. Firecracker
dropped `i8042.nopnp` from its own default line for this reason (v1.18.0
`CHANGELOG.md` lines 521 to 524, #5074; `boot_source.rs` lines 19 and 20).

**Verdict: the note's claims hold, and four things are new.**

- Confirmed: Firecracker appends `pci=off` and `root=/dev/vda rw` (and one
  `virtio_mmio.device=` per device, although the 6.18 config does not read
  them); the hostname from `ip=` stays; `eth0` keeps its name;
  `/etc/resolv.conf -> /proc/net/pnp` gives the DNS server; sshd runs with
  the one Ed25519 key that the pre-boot step wrote.
- Wrong: `i8042.nopnp` in the note's line breaks `SendCtrlAltDel`. Leave it
  out. Fixed in `guest-kernel-and-base-image.md` (Recommendations, section
  4, #163).
- New: without `udev`, `serial-getty@ttyS0` waits 90 s for
  `dev-ttyS0.device`, and the boot is "finished" only after that. SSH is
  not delayed (it is up at about 1.9 s), but #162's `systemd-analyze` needs
  a finished boot. Add `udev`.
- New: `systemd-binfmt.service` (858 ms) is on the critical chain of
  `ssh.service`, as E2B's comment said. It is the largest single item;
  masking it is a candidate for #173 and #162.
- New: `net.ifnames=0` is not needed: udev offers only a MAC-based name for
  the ACPI platform device, and Debian's default policy does not use MAC
  names. It does no harm.
- Lab only: chrony fails because `/dev/ptp0` is missing. `ptp_kvm` needs
  KVM's clock pairing hypercall, which works only when the Host's
  clocksource is the TSC; the lab VM's own clocksource is `kvm-clock`
  (nested). On fenice's bare-metal Host it should work; not tested. Even
  so, a chrony config with only a PHC source makes `chrony.service` fail
  whenever the PHC is missing. #224 should decide whether that is wanted.

Time from `InstanceStart` to the SSH banner: 2.55 s to 2.75 s over nine
boots, on nested KVM. Bare metal should be faster; #162 measures that.

## 12. The pre-boot step as an unprivileged uid

Host kernel 6.8. A fresh sparse copy of `base.ext4` (the image without
`udev`), owned by 100003, and these input files in a folder owned by
100003, mode 0700. The batch is the note's batch from section 5.3.

```
# AS="setpriv --reuid=100003 --regid=100003 --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs"
# $AS grep -E '^(Uid|Groups|CapEff|CapPrm|CapBnd|NoNewPrivs)' /proc/self/status
Uid:	100003	100003	100003	100003
Groups:
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
NoNewPrivs:	1
# time RESIZE2FS_FORCE_ITABLE_INIT=1 $AS resize2fs rootfs.ext4 12G
Resizing the filesystem on rootfs.ext4 to 3145728 (4k) blocks.
The filesystem on rootfs.ext4 is now 3145728 (4k) blocks long.
real	0m0.322s
# $AS debugfs -w -f preboot.cmd rootfs.ext4
Allocated inode: 176
Allocated inode: 10816
Allocated inode: 10817
ext2fs_mkdir: Ext2 directory already exists while creating directory ".ssh"
Allocated inode: 10818
# ls -ls rootfs.ext4
407688 -rw------- 1 100003 100003 12884901888 rootfs.ext4
# dumpe2fs rootfs.ext4 | grep -E '^Block count|Total journal size'; groups zeroed
Block count:              3145728
Total journal size:       64M
groups: 96 zeroed: 96
# debugfs -R 'ls -l /etc/ssh' / -R 'ls -l /root/.ssh' / -R 'stat /etc/machine-id'
  10816  100600 (1)      0      0     399 ssh_host_ed25519_key
  10817  100644 (1)      0      0      90 ssh_host_ed25519_key.pub
    670   40700 (2)      0      0    4096 .        (/root/.ssh, from the image)
  10818  100600 (1)      0      0      92 authorized_keys
Inode: 176   Type: regular    Mode:  0444   User: 0   Group: 0   Size: 33
# e2fsck -fn rootfs.ext4
rootfs.ext4: 10818/786432 files (0.1% non-contiguous), 128276/3145728 blocks
```

And a batch with two failing commands:

```
$ printf 'mkdir /root/.ssh\nwrite /nonexistent /x\n' > bad.cmd
$ debugfs -w -f bad.cmd t.ext4; echo $?
0
```

The guest then used all three: `/etc/machine-id` read
`0123456789abcdef0123456789abcdef`, sshd offered the written key
(section 11), and the lab's key logged in as root (`Accepted publickey for
root ... ED25519 SHA256:e9WN2L2M...`).

**Verdict: confirmed, with two corrections to the batch.** Both tools work
as a uid with no capabilities and `no_new_privs`. `resize2fs` grows the
regular file itself (no `truncate` needed), keeps the 64 MiB journal, and
with `RESIZE2FS_FORCE_ITABLE_INIT=1` every one of the 96 groups is marked
zeroed. Written files belong to root in the guest. The corrections:
`/root/.ssh` already exists in the `minbase` image (mode 0700), so `mkdir
/root/.ssh` prints an error; and `debugfs -f` exits 0 even when commands in
the batch fail, so `feniced` must check the result itself (for example with
`debugfs -R stat` of each written path, or `e2fsck -fn`). Fixed in
`guest-kernel-and-base-image.md` section 5.3.

Could differ on 6.18: no; these are user-space tools working on a file.

## 13. The image build on the arm64 build machine

Run in a throwaway OrbStack machine with the same distro as `fenice-build`
(Debian 13.8, arm64, OrbStack kernel 7.2), as the normal user, then
deleted. `fenice-build` itself was not changed.

Setup: `mmdebstrap` 1.5.7, `uidmap`, `e2fsprogs` 1.47.2, `arch-test`, and
`usermod --add-subuids 100000-165535 --add-subgids 100000-165535`.
`arch-test amd64` printed `amd64: ok` before any qemu package was
installed: OrbStack registers Rosetta as the x86_64 binfmt handler with
the F flag (a running amd64 process maps `/mnt/rv/[rosetta]`). Installing
`qemu-user-static` registered nothing, because `systemd-binfmt.service`
is masked there. binfmt_misc looks shared by every OrbStack machine, so
`scripts/build-machine` must not install `qemu-user-static` or
`binfmt-support`: a restart of `systemd-binfmt` or an `update-binfmts`
run could replace Rosetta's entry for all of them.

The build (the note's recipe, `--architectures=amd64`, snapshot
`20261215T000000Z`, `SOURCE_DATE_EPOCH=1797292800`, plus a hook that
deletes the SSH host keys):

```
mmdebstrap --mode=unshare --variant=minbase --architectures=amd64 \
  --include=systemd-sysv,openssh-server,ca-certificates,curl,tmux,unattended-upgrades,iproute2,chrony \
  --aptopt='Acquire::Check-Valid-Until "false"' \
  --customize-hook='rm "$1/etc/hostname"' \
  --customize-hook='ln -sf /proc/net/pnp "$1/etc/resolv.conf"' \
  --customize-hook='rm -f "$1"/etc/ssh/ssh_host_*' \
  trixie base.tar <the three snapshot sources>
```

Results:

- Four runs took 82, 82, 81 and 84 s. The tarball is 228 MB.
- Without the host-key hook, two tarballs differ only in the six
  `/etc/ssh/ssh_host_*` files, which openssh-server's postinst makes.
  With the hook, both have sha256 `004cec58...`.
- `mke2fs -d` (the note's options) from either tarball gives the same
  image, sha256 `c4ff36d7...`, in about 1 s. Without `SOURCE_DATE_EPOCH`
  the superblock times and inode crtimes differ.
- `dumpe2fs -h` shows "Filesystem created" and "Last write time" equal to
  `SOURCE_DATE_EPOCH`; `debugfs stat` shows crtime equal to it, mtime from
  the tar entry, atime and ctime 0.
- `RESIZE2FS_FORCE_ITABLE_INIT=1 resize2fs vm.ext4 12G` as the normal user:
  the journal stays 64M, 96 of 96 groups are `ITABLE_ZEROED`, `e2fsck -fn`
  is clean. On this regular file the result was the same without the
  variable.
- `debugfs -w -f` as the normal user wrote the machine-id and
  `authorized_keys`, read back unchanged. As in section 12, `mkdir
  /root/.ssh` fails (it exists) and the batch still exits 0.
- `mke2fs`, `resize2fs` and `debugfs` are in `/usr/sbin`, which is not on a
  normal user's `PATH`.

Verdict: works. No x86_64 CI runner is needed for the image build.

## Not tested

- Item 7 on the lab's own kernel (no SMT); it ran in a nested QEMU guest
  instead, with Firecracker as root and without the jailer.
- Anything on fenice's real Host (6.18.67 built by Buildroot, bare metal,
  SMT, no `CONFIG_USERFAULTFD`): the PTP clock, the boot time, and the core
  scheduling calls from `feniced`.
- The XFS reflink copy of `jailer.md` section 2.3.
- The guest kernel built with fenice's cross gcc 15.3, and the build of the
  note's fragment unchanged (it would lack the keyboard, see section 9).
- Docker in the guest.
