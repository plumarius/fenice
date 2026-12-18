# Guest software compatibility: what others test, and a plan for fenice

Date: 2026-12-18. Research for the worry that a guest cannot run software
that clients need, and that a later change breaks software that works
today. It touches PLAN.md (section 7: the guest kernel ships with the Host
image; milestones 2, 5, 7 and 12), `guest/kernel/fenice.config`,
`guest/kernel/rules.txt`, `tests/guest-image/`, #84 (Host hardening must not
limit guests), #322 (Docker in the guest), #308 (`dev.sh`), #399
(`fenice doctor`) and #418 (Linux tests in a VM).

This note does not repeat earlier notes. `guest-kernel-and-base-image.md`
section 1.5 and `guest-config-drive-and-docker.md` section 1.1 already
audit Docker's options (Moby's `check-config.sh`, `NF_TABLES_IPV6`,
`IP_NF_RAW`, `ipv6.disable=1`). `nested-virtualization.md` covers KVM in a
guest. `speed-and-efficiency.md` covers entropy and the clock. Where this
note relies on them, it says so.

## Question

1. What do others do to test that guests run real software, and to avoid
   regressions? Firecracker, Kata Containers, gVisor, E2B, Fly.io, Cloud
   Hypervisor, LinuxKit, Debian autopkgtest, LTP, kselftest, KernelCI and
   systemd.
2. What exactly do they test, and how: on which hardware, how often, with
   which pass rule?
3. Which known failure classes do Firecracker guests have with real
   software? With issue numbers.
4. Which tools diff kernel configs, check a config against a list, or show
   which syscalls and kernel features a program needs?
5. Which gaps does fenice's guest kernel config have today, and what does
   each gap break?
6. What should fenice do, ranked by value against cost?

## How each claim is known

- **[code]**: read in the source.
  - fenice `main` at `e80a6ea`: `guest/kernel/microvm-kernel-ci-x86_64-6.18.config`
    (Firecracker's file, added in #330), `guest/kernel/fenice.config`,
    `guest/kernel/rules.txt`, `guest/rootfs/debian/build` and
    `customize.sh`, `tests/guest-image/run.sh`, `scripts/check-kernel-config`,
    `scripts/resolve-kernel-config`, `scripts/kernel-metrics`.
  - The `_vendor` clones, default branch: Firecracker `52eb633`
    (2026-12-16; fenice pins v1.18.0, so test files are "main"), gVisor
    `2321cd5`, Kata Containers `0ae0cfe`, Cloud Hypervisor `0bd08ee`, E2B
    infra `91cbe2d`, Linux `v6.18.67`.
  - Downloaded as text into the scratch folder and read, never run: Moby
    `contrib/check-config.sh` at `7a73069d`, k3s
    `contrib/util/check-config.sh` at `66879188`, LXC
    `src/lxc/cmd/lxc-checkconfig.in` at `43dd7c03`, systemd `README` at
    tag `v257`, systemd `test/integration-tests/README.md` at `f0d8b4f0`,
    LinuxKit `test/pkg/kernel-config` and `test/pkg/ltp` at `54450051`,
    LTP `include/tst_test.h` and `lib/tst_kconfig.c` at tag `20260930`,
    KernelCI `config/jobs.yaml` at `756be997`, autopkgtest man pages and
    `doc/README.package-tests.rst` (salsa, `master`), Debian's systemd and
    docker `debian/tests/control` (salsa), strace `doc/strace.1.in`
    (`master`), glibc `NEWS` (`master`), rr `README.md` at `bf37051d`.
- **[issues]**: Firecracker GitHub issues and PRs, read with `gh`.
- **[docs]**: Claude Code's sandbox pages (code.claude.com), Fly.io docs.
- **[run]**: the comparisons below are `grep` over the config files. The
  guest config was not resolved again: `fenice.config` sets only the i8042
  lines and `# CONFIG_MODULES is not set`, and the base config has no `=m`
  line (`grep -c '=m$'` gives 0), so turning modules off moves no option
  from `m` to `n`. One read-only command ran on Proxmox:
  `qm config 102` and `/proc/cpuinfo` (the test VM is `cpu: host`, an
  Intel i7-9850H).
- Nothing was booted. Every "breaks" claim below is from a checker list or
  a doc, not from a run in a fenice guest. Section 6 is how to turn them
  into runs.

## Result

1. **Nobody runs a big "does software X work" suite on Firecracker.**
   Firecracker's own CI tests devices, CPUID and MSRs on 13 kinds of
   `.metal` hosts, but its "popular containers" job only boots six distro
   images and runs `cat /etc/issue`
   (`tools/test-popular-containers/test-docker-rootfs.py`). Its guest
   configs are "tuned to be secure" and for density, not for every
   workload (`resources/guest_configs/DISCLAIMER.md`). Users who need more
   change the config; E2B, an agent sandbox on Firecracker, did exactly
   that (point 3).
2. **gVisor is the one that runs language test suites (Go, Java, Node.js,
   PHP, Python) in CI, with a checked-in list of known failures per
   runtime** (`test/runtimes/README.md`, `test/runtimes/exclude/*.csv`,
   `.buildkite/pipeline.yaml` lines 699 to 746). gVisor needs that because
   it reimplements Linux system calls. A fenice guest runs a real Linux
   kernel, so syscall behavior is Linux's own. fenice's risk is different:
   options that are off, devices Firecracker does not emulate, and CPU
   features. The tests should target those three.
3. **E2B, compared with Firecracker's 6.1 CI config, turns on about 150
   options** (section 2.4): everything Docker and Kubernetes need in
   netfilter (`IP_VS`, `IP_SET`, `xt_comment`, `xt_statistic`,
   `xt_multiport`, `NF_TABLES_INET`, `NFT_MASQ`), `MACVLAN`, `IPVLAN`,
   `VLAN_8021Q`, `DUMMY`, `WIREGUARD`, `NFSD`, the eBPF tracing set
   (`DEBUG_INFO_BTF`, `FTRACE`, `UPROBES`, `BPF_EVENTS`), `IKCONFIG_PROC`,
   `INPUT_UINPUT` and `CRYPTO_USER_API_HASH`. fenice's guest has none of
   these today. That list is the best evidence of what agent workloads ask
   for.
4. **fenice's guest kernel already has the big ones**: user namespaces,
   FUSE, overlayfs, io_uring, the `bpf()` syscall, seccomp filters,
   Landlock, all cgroup v2 controllers, 32-bit binaries, `binfmt_misc`,
   CRIU support, userfaultfd. The gaps are in netfilter for Docker and
   Kubernetes, extra network devices, tracing, some filesystems and
   device mapper, `/proc/config.gz`, and modules (section 5). Separately,
   Firecracker hides the PMU from every guest, so `perf stat -e cycles` and
   `rr` cannot work, whatever the config.
5. **A regression can come from four places, and each needs its own
   check**: a new copy of Firecracker's config file (it changes when
   Amazon Linux changes, for example #6164 turned on Landlock in
   2026-09), fenice's own fragment, the Base image or `dev.sh`, and a new
   Board with a different CPU (a binary built with `-march=native` on one
   Board can get `SIGILL` on another after a restore). The guest kernel
   ships inside the Host image (PLAN.md section 7), so a Host update can
   change what guests run.

The plan (section 6) has 9 steps. The first three cost hours and need no VM:
rules with a named reason for each needed option, a list of options that
are on (checked in, so a PR diff shows any option that turns off), and the
Moby, k3s and systemd lists turned into rules. Then comes a probe script
that runs in a real guest on test VM 102, with "expected to fail" lines.
After that come a workload suite after `dev.sh`, a per-Board CPU record, a
report path for clients, and an LTP subset. Running whole language test
suites, as gVisor does, comes last.

## 1. What others do

### 1.1 Firecracker

How it tests (main at `52eb633`):

- **Hardware matrix.** Every PR runs on `m5n`, `m6i`, `m7i`, `m8i` (Intel
  Cascade Lake to Granite Rapids), `m6a`, `m7a` (AMD Milan, Genoa) and four
  Graviton generations, each with host kernels 5.10, 6.1 and 6.18
  (`.buildkite/common.py` lines 18 to 38). `SPECIFICATION.md` says these
  tests "run for each PR and main branch merge".
- **What the guest sees.** `test_cpu_features_host_vs_guest.py` compares
  `/proc/cpuinfo` flags in the host and the guest, with a list of flags
  allowed to differ per CPU model (for example `vmx`, `pdcm`, `intel_pt`
  are host only). `test_cpu_features_x86_64.py` checks CPUID, MSRs, CPU
  templates, AMX on Sapphire Rapids (line 1446), and that `WAITPKG` gives
  `#UD` (line 1474). `test_no_guest_pmu` (line 1492) checks that
  `/sys/bus/event_source/devices/cpu` does not exist: no hardware PMU in
  the guest is a promise.
- **Host changes.** `cpu-template-helper fingerprint dump` and
  `fingerprint compare` record what the guest CPU looks like and compare it
  after a Firecracker bump, a kernel bump or a microcode update
  (`docs/cpu_templates/cpu-template-helper.md` lines 97 to 183). CI runs the
  fingerprint test in `.buildkite/pipeline_cpu_template.py`.
- **Devices**, one test file each: `test_balloon.py`, `test_rng.py`,
  `test_kvm_ptp.py`, `test_vmclock.py`, `test_vsock.py`, `test_pci.py`,
  `test_device_passthrough.py` (VFIO, developer preview, needs
  `--enable-pci`; `docs/device-passthrough.md`), snapshots across kernels.
- **Real software.** Only `pipeline_docker_popular.py`: it builds root
  filesystems from `amazonlinux:2023`, `alpine`, `ubuntu:22.04` to
  `ubuntu:latest` (`tools/test-popular-containers/build_rootfs.sh`), boots
  each, and runs `cat /etc/issue`. That is a boot test, not a workload test.
- **Kernel policy.** Guest kernels 5.10, 6.1 and 6.18 are "periodically
  validated"; other configs "might work" (`docs/kernel-policy.md`). The
  configs are for Amazon Linux's microVM kernel tree, and upstream builds
  are not guaranteed.

### 1.2 gVisor

- **Language runtimes.** `make go1.22-runtime-tests`, `java21`,
  `nodejs22.2.0`, `php8.5.11`, `python3.12.3` run each runtime's own test
  suite inside the sandbox (`test/runtimes/README.md`). Java takes "1+
  hours with 16 cores". CI runs them with parallelism 2 to 40
  (`.buildkite/pipeline.yaml` lines 699 to 746).
- **Known failures are data.** Each runtime has a CSV of excluded tests
  with a bug id or a reason: 9 lines for Go, 129 for Java, 17 for Node.js
  (`test/runtimes/exclude/`). For example `syscall,b/118781998,` in
  `go1.22.csv` and `v8-updates/test-linux-perf.js,,Broken test` in
  `nodejs22.2.0.csv`.
- **Syscall tests run on Linux too.** The 348 test files in
  `test/syscalls/linux` have a `native` target that runs on the host
  kernel, so each test is first proven right on Linux
  (`test/syscalls/README.md` lines 3 to 45).
- **Other suites in CI**: Docker on cgroup v1 and v2, containerd 2.0 to
  2.4, Podman, Moby's own tests, iptables and nftables tests, bwrap tests,
  a Kubernetes smoke test (`.buildkite/pipeline.yaml` lines 459 to 758).
- **Applications.** `test/compatibility/` has Gitea, Kafka, Keycloak,
  MariaDB, Mosquitto, Nextcloud, PostgreSQL, RabbitMQ, Redis, Valkey and
  WordPress, each run natively and under gVisor. They are "not a part of
  our CI/CD pipeline" (`test/compatibility/README.md`).
- **Docs.** `g3doc/user_guide/compatibility.md` says "The only real way to
  know if it will work is to try", asks users to file a bug with the full
  command, and explains why the syscall list is a poor measure: programs
  probe and fall back (for example from io_uring).

### 1.3 Kata Containers

- Tests are Kubernetes `bats` files, 103 files in
  `tests/integration/kubernetes/`: volumes, `inotify`, OOM, CPU and memory
  limits, `ip6tables`, seccomp, sysctls, privileged pods, and NVIDIA GPU
  tests.
- With Firecracker, 8 of these are skipped with a link to
  `fc_limitations` (`tests_common.sh` line 28, Kata documentation issue
  351): volumes, secrets, config maps and `k8s-inotify.bats`. The reason is
  that Firecracker has no shared filesystem device (Firecracker #1180 asked
  for host filesystem sharing and was closed without it).
- `docs/hypervisors.md` lines 19 to 24: Firecracker has no GPU, no TDX and
  no SEV-SNP in Kata.

### 1.4 E2B

- Kernels are built from Amazon Linux microVM tags with E2B's own full
  configs (`firecracker/fc-kernels/README.md`;
  `kernel_versions.txt` lists 6.1.102 to 6.1.192).
- The smoke test builds an Ubuntu image with E2B's provisioning packages
  and starts sandboxes on each Firecracker version
  (`packages/orchestrator/cmd/smoketest/base_image_test.go`).
- The config diff is in section 2.4. It is the most useful E2B finding:
  what a company running agent sandboxes on Firecracker had to add.

### 1.5 Others, briefly

- **Cloud Hypervisor**: 344 `fn test_` in
  `cloud-hypervisor/tests/integration.rs`, booting Ubuntu cloud images.
  They test devices and VMM features (VFIO, NVIDIA cards, nested
  virtualization on and off, watchdog, live migration), not applications.
- **Fly.io**: runs images in Firecracker VMs with its own kernel and init.
  No kernel config or compatibility test is public. Docker inside a
  Machine is possible ("Docker-in-Docker" community thread), and
  `fly machine run --kernel-arg` exists.
- **LinuxKit** (Docker Desktop's base): `test/pkg/kernel-config/check-kernel-config.sh`
  greps the config for required lines (`CONFIG_SECCOMP=y`,
  `CONFIG_BPF_JIT_ALWAYS_ON=y` and more) and fails on each missing one.
  `test/pkg/ltp/check.sh` runs LTP and passes when the failure count is at
  most a stored baseline (`/etc/ltp/baseline`).
- **LTP**: `runtest/` has about 65 suites, for example `syscalls` (1,959 lines),
  `containers`, `cve`, `fs`, `mm`, `net.*`. A test can list
  `needs_kconfigs`; when an option is missing the test ends with `TCONF`
  (not supported), not `TFAIL` (`include/tst_test.h` lines 520 to 631).
  LTP reads the config from `KCONFIG_PATH`, `/proc/config.gz` or
  `/boot/config-<release>` (`lib/tst_kconfig.c` lines 35 to 62).
- **KernelCI**: runs LTP suites on many boards. `ltp-syscalls` has a
  115-minute suite timeout (`config/jobs.yaml` lines 2949 to 2955). That is
  the cost of the full syscall suite.
- **kselftest**: each test folder can hold a `config` file with the options
  it needs; 63 folders have one in 6.18.67, for example
  `tools/testing/selftests/bpf/config`. The docs ask test authors to add
  them (`Documentation/dev-tools/kselftest.rst` lines 299 to 302).
- **Debian autopkgtest (DEP-8)**: packages ship tests in
  `debian/tests/control`. A test that needs a real kernel says
  `Restrictions: isolation-machine` (`doc/README.package-tests.rst` lines
  278 to 311). `autopkgtest-virt-ssh` runs tests on any machine reachable
  by SSH; `autopkgtest-virt-null` runs them on the current system. Two
  examples: Debian's `docker.io` has `basic-smoke` (`needs-root,
  needs-internet, isolation-machine`), and systemd has `boot-smoke`,
  `storage`, `networkd-test.py` and `upstream`.
- **systemd**: its integration tests run in VMs built with `mkosi`
  (`test/integration-tests/README.md`). Its `README` lists the kernel
  options it needs (lines 55 to 178 at `v257`).
- **Codespaces, Gitpod, OrbStack, Lima**: I did not find a public
  compatibility test suite or kernel config check from them. Not
  researched further.

## 2. What they test, and how

### 2.1 The kinds of tests

| Kind | Who | What it catches | Cost |
|---|---|---|---|
| Config lists (grep the `.config`) | Moby, k3s, LXC, LinuxKit, systemd README, kselftest `config` files | An option that is off | Seconds, no VM |
| Guest-sees-host CPU checks | Firecracker | A CPU flag that disappears | Minutes, needs KVM on each CPU model |
| Device tests | Firecracker, Cloud Hypervisor | A device that stops working | Minutes |
| Boot a distro and log in | Firecracker popular containers | Boot breaks | Minutes |
| Syscall conformance | gVisor (also native), LTP | Wrong syscall behavior | Hours for the full set |
| Language runtime test suites | gVisor | Runtime libraries broken | 1+ hours each |
| Applications (DB, web apps) | gVisor (not in CI), Kata k8s tests | Real software broken | Minutes each |
| Package tests | Debian autopkgtest | A package broken on this system | Minutes each |

### 2.2 Pass rules

Nobody expects every test to pass. They all keep a list of known
failures, and fail the run only when the list changes:

- gVisor: an exclude CSV per runtime, each line with a bug id or reason.
- LinuxKit: LTP fails only when failures go above a stored count.
- LTP: `TCONF` for a missing option is separate from `TFAIL`.
- Kata: `skip "test not working see: ${fc_limitations}"` per hypervisor.

A count is weak (one fixed and one new failure cancel out). A list of
test names, as in gVisor, is stronger.

### 2.3 How often

- Per PR: Firecracker's device and CPU tests, gVisor's runtime and Docker
  tests, config checks.
- Not per PR: gVisor's application tests ("not a part of our CI/CD
  pipeline"), Firecracker's popular containers job (its own pipeline),
  KernelCI's LTP (per kernel tree push).

### 2.4 What E2B added to Firecracker's config

`comm` of the `=y` lines of E2B's `configs/x86_64/6.1.192.config` against
Firecracker's `microvm-kernel-ci-x86_64-6.1.config` (main), grouped:

| Group | Options E2B has on and Firecracker has off |
|---|---|
| Docker and Kubernetes netfilter | `IP_VS` and 15 `IP_VS_*`, `IP_SET` and 9 `IP_SET_*`, `NETFILTER_XT_MATCH_COMMENT`, `_MULTIPORT`, `_STATISTIC`, `_IPVS`, `_RECENT`, `_LIMIT`, `_PHYSDEV`, `NETFILTER_XT_SET`, `IP_NF_RAW`, `NF_TABLES_INET`, `NF_TABLES_IPV6`, `NFT_MASQ`, `NFT_REDIR`, `NFT_REJECT`, `NFT_FIB_*`, `NFT_NUMGEN`, `NFT_HASH`, `NFT_LIMIT`, `NFT_LOG`, `NFT_QUEUE`, NFQUEUE and NFLOG |
| Network devices | `MACVLAN`, `IPVLAN`, `VLAN_8021Q`, `DUMMY`, `WIREGUARD`, `NET_SCH_INGRESS`, `NET_CLS_BPF`, `NET_ACT_MIRRED` |
| Tracing and eBPF tools | `DEBUG_INFO_BTF`, `FTRACE`, `FUNCTION_TRACER`, `DYNAMIC_FTRACE`, `UPROBES`, `UPROBE_EVENTS`, `BPF_EVENTS`, `TRACEPOINTS`, `SCHEDSTATS` |
| Other | `IKCONFIG_PROC`, `INPUT_UINPUT`, `CRYPTO_USER_API_HASH`, `NFSD`, `NFS_V3`, `MSDOS_PARTITION`, `DEVMEM` |

E2B also turns off PCI, NVDIMM, DAX and `CHECKPOINT_RESTORE`, which
Firecracker has on. The git history of E2B's configs is not in the shallow
clone, so the reason for each option is not known.

## 3. Known failure classes with Firecracker guests

| Class | Example | Source |
|---|---|---|
| Missing kernel options | Docker did not start: "Error creating default bridge network: package not installed". Answer: use the CI config | #3476 (2023), #4791 |
| Address space of the guest config | `go test -race` on aarch64: "ThreadSanitizer: unsupported VMA range Found 39 - Supported 48". Answer: change your own config | #3514; `resources/guest_configs/DISCLAIMER.md` |
| Kernel command line | Go init hung or panicked with ACPI on; `noapic` was the cause | #4688 |
| Clock after snapshot | Processes stuck after resume: TSC deadline MSR restored before the TSC | #4099, fixed in #4666 |
| CPU state after snapshot | AMX tile data zeroed after restore (`IA32_XFD` not saved) | #6302 |
| No PMU | `perf` hardware events, `rr` | `test_no_guest_pmu`; `cpuid-normalization.md` "Disable performance monitoring" (leaf 0xa); rr `README.md` line 24 needs virtualized counters |
| Hidden CPU features | `WAITPKG` gives `#UD`; `vmx` hidden | `test_cpu_features_x86_64.py` line 1474; `test_cpu_features_host_vs_guest.py` |
| No shared folders | Host filesystem sharing not offered | #1180, #889; Kata `fc_limitations` |
| No GPU | "no known path to supporting GPUs" (2019); VFIO passthrough now in developer preview | #849, #1179, #5679; `docs/device-passthrough.md` |
| No TPM | TPM support still an open request | #3629 |
| Large guests | Boot hangs with 16 or more vCPUs on dual-socket NUMA hosts | #5744 (open) |
| Docker networking | Swarm overlay network failed; answered as a guest userspace problem | #1271 |

fenice already handles several of these: no CPU template (so few hidden
features), PTP clock with chrony (#224), the entropy device (#173), VMGenID
for forks. #84 already plans the `perf` and `io_uring` checks.

What does not limit guest software: the jailer's seccomp filter and the
Host kernel options. They limit the Firecracker process, not the guest's
system calls (#84 says the same).

## 4. Tools

### 4.1 Check a config against a list

- Moby `contrib/check-config.sh [config]`: "Generally Necessary" (lines
  213 to 227) and optional features (lines 251 to 410) for Docker.
- k3s `contrib/util/check-config.sh`: required flags (lines 461 to 471)
  add `NETFILTER_XT_MATCH_COMMENT`, `_MULTIPORT` and `_STATISTIC` to
  Docker's; optional (lines 498 to 514) adds `IP_SET` and `IP_VS`.
- LXC `lxc-checkconfig`: reads `CONFIG=` or `/proc/config.gz`
  (`lxc-checkconfig.in` line 8), and checks namespaces, cgroups, veth,
  macvlan, vlan, `xt_CHECKSUM`, `xt_comment`, FUSE (for lxcfs).
- systemd `README` lines 55 to 178: required options and "optional but
  strongly recommended" ones, each with the feature it enables.
- kselftest `tools/testing/selftests/*/config`, LTP `needs_kconfigs`.
- fenice's own `scripts/check-kernel-config --rules RULES CONFIG FRAGMENT...`
  already does the grep part, with a precise rule syntax.

These scripts are only lists with a `grep` around them. fenice should not
run them from the internet in CI. It should copy their lists, with the
source and commit, into `rules.txt` lines (section 6.3).

### 4.2 Diff two configs

- Linux `scripts/diffconfig old new` prints only changed options: `-X` for
  removed, `+X` for added, `X y -> n` for changed (header of the script).
- fenice's `scripts/kernel-metrics` already counts options that are on for
  the Host. The same pattern, a checked-in file whose diff shows the
  change, fits the guest (section 6.2).

### 4.3 Find what a program needs

- `strace -f -Z -o trace.txt CMD` prints only failed system calls
  (`--failed-only`, strace man page). Missing kernel features show up as
  `ENOSYS`, `EOPNOTSUPP`, `EAFNOSUPPORT`, `EPROTONOSUPPORT`, `ENODEV` or
  `ENOENT` on `/dev` and `/proc` paths. Example:

  ```
  $ strace -f -Z -o /tmp/t ip6tables -L
  $ grep -E 'ENOSYS|EOPNOTSUPP|EAFNOSUPPORT|EPROTONOSUPPORT|ENODEV' /tmp/t
  ```
- `strace -f -c CMD` (`--summary-only`) lists every syscall a run used,
  with counts and errors.
- `/lib64/ld-linux-x86-64.so.2 --help` (glibc 2.33 and later, `NEWS`
  lines 2631 to 2636) prints which x86-64 levels the CPU supports, for
  example `x86-64-v3 (supported, searched)`. One line tells whether a
  `-march=x86-64-v3` binary can run.
- `grep -o -w 'avx512f\|avx2\|sha_ni' /proc/cpuinfo | sort -u` for single
  flags.
- `docker info` prints warnings for missing cgroup features; `systemctl
  --failed` and `journalctl -b -p warning` show units and services that
  noticed a missing feature.

## 5. fenice's guest today: what is there and what is missing

Checked against `guest/kernel/microvm-kernel-ci-x86_64-6.18.config` plus
`fenice.config` at `e80a6ea` (see "How each claim is known" for why the
resolved config is the same for these options).

### 5.1 On, and important for clients

| Option | Needed by |
|---|---|
| `USER_NS`, `SECCOMP_FILTER` | Claude Code's Linux sandbox (bubblewrap and a seccomp filter: code.claude.com `sandbox-setup.md` line 32), Chromium's sandbox, rootless Podman, `unshare` |
| `FUSE_FS` | `fuse-overlayfs`, `sshfs`, AppImage, lxcfs |
| `OVERLAY_FS`, `VETH`, `BRIDGE`, `BRIDGE_NETFILTER`, all cgroup v2 controllers, `CGROUP_BPF`, `POSIX_MQUEUE`, `KEYS` | Docker, Podman, containerd |
| `IO_URING` | Programs that use it; most fall back when it is missing |
| `BPF_SYSCALL` | systemd `IPAddressDeny=` and similar (README lines 111 to 125) |
| `SECURITY_LANDLOCK` | Landlock sandboxes in tools |
| `IA32_EMULATION`, `BINFMT_MISC` | 32-bit binaries; `qemu-user` for multi-arch Docker builds |
| `CHECKPOINT_RESTORE`, `USERFAULTFD`, `HUGETLBFS`, `TRANSPARENT_HUGEPAGE` | CRIU, databases, JVMs |
| `INOTIFY_USER`, `FANOTIFY`, `TUN`, `VXLAN`, `XFS_FS`, `SQUASHFS`, `NFS_FS`, `PSI` | Editors and file watchers, VPNs in user space, systemd-oomd |

### 5.2 Gaps, with what each one breaks

| Option(s), state | What it breaks | Source of the claim | Weight for fenice |
|---|---|---|---|
| `NF_TABLES_IPV6`, `NF_TABLES_INET` off; `NFT_MASQ`, `NFT_REDIR`, `NFT_REJECT`, `NFT_FIB_*`, `NF_TABLES_NETDEV` off | `ip6tables-nft`, `nft` `inet` tables, Docker's nftables backend, firewalld | `guest-config-drive-and-docker.md` 1.1; Moby lines 335 to 348 | High once Docker lands (#322) |
| `IP_NF_RAW`, `IP6_NF_RAW` off | Newer Docker ("Generally Necessary" on Moby `master`) | Moby lines 213 to 227; #322 | High with #322 |
| `IP_VS`, `NETFILTER_XT_MATCH_IPVS` off | Docker Swarm; kube-proxy IPVS mode | Moby, k3s lines 498 to 514; #322 | Low |
| `NETFILTER_XT_MATCH_COMMENT`, `_MULTIPORT`, `_STATISTIC` off; `IP_SET` off | k3s says "required"; so local Kubernetes (k3s, kind, minikube with the Docker driver) | k3s lines 461 to 471; E2B has them on | Medium: ask clients |
| `MACVLAN`, `IPVLAN`, `VLAN_8021Q`, `DUMMY` off | Docker `macvlan` and `ipvlan` networks; `ip link add type dummy` in network test suites | Moby lines 381 to 384; LXC; E2B | Low |
| `WIREGUARD` off | Kernel WireGuard (`wg-quick`) in a guest | E2B has it on | Low (the Host blocks the LAN anyway) |
| `NET_SCH_NETEM`, `NET_SCH_HTB`, `NET_SCH_INGRESS`, `NET_CLS_BPF` off | `tc` network emulation in test suites | config | Low |
| `NET_SCH_FQ_CODEL` off | systemd lists it as "strongly recommended" | systemd README lines 92 to 102 | Low; check the boot journal |
| `KPROBES`, `FTRACE` off; `UPROBES`, `BPF_EVENTS`, `DEBUG_INFO_BTF` absent | bpftrace, BCC tools, `perf probe`, CO-RE eBPF tools, systemd `RestrictFileSystems=` (needs `BPF_LSM` and BTF) | systemd README lines 144 to 149; E2B has them on | Medium for clients who debug performance |
| `BPF_JIT` off | eBPF programs run in the interpreter; systemd's README lists `BPF_JIT` for its BPF firewall | systemd README lines 111 to 125 | Low; test that `IPAddressDeny=` still works |
| No PMU (Firecracker CPUID leaf 0xa) | `perf stat -e cycles`, `rr`, profilers that use hardware counters | Firecracker `test_no_guest_pmu`; rr README line 24 | Known limit; document it |
| `IKCONFIG` off | Tools that read `/proc/config.gz`: LTP `needs_kconfigs`, `lxc-checkconfig`, Docker's `check-config.sh` inside the guest, and a client's bug report | LTP `tst_kconfig.c`; LXC line 8; Firecracker's own `ci.config` turns it on | Medium: cheap, helps every report |
| `MODULES` off | Anything that loads a module: DKMS, ZFS on Linux, out-of-tree drivers, `modprobe` in scripts (Docker only warns, per `guest-config-drive-and-docker.md` 1.1) | `fenice.config` | Known limit; document it |
| `BLK_DEV_DM` absent; `MD`, `BLK_DEV_NBD` off | `cryptsetup`, LVM, dm-verity (`systemd-dissect`), `mdadm`, `qemu-nbd` | config; systemd README lines 131 to 138 | Low |
| `VFAT_FS`, `ISO9660_FS`, `EXFAT_FS`, `BTRFS_FS`, `EROFS_FS`, `UDF_FS`, `NLS_*` off | `mount -o loop` of FAT, ISO or btrfs images (EFI and embedded work, Docker's btrfs driver) | config; Moby lines 393 to 396 | Low |
| `CRYPTO_USER_API_*` (AF_ALG) off | Programs that use the kernel crypto API from user space, for example `cryptsetup benchmark` | config; E2B turns on `CRYPTO_USER_API_HASH` | Low |
| `INPUT_UINPUT` off | Virtual input devices (desktop automation, some emulators) | E2B has it on | Low |
| `NFSD` off | An NFS server in the VM | config | Low |
| `SECURITY_APPARMOR` off | Docker and Podman run containers without AppArmor profiles | `guest-kernel-and-base-image.md` 1.5 | Not a compatibility problem |
| `RT_GROUP_SCHED` on | systemd recommends it off: it "makes RT scheduling unavailable for most userspace" | systemd README lines 151 to 157 | Low; matters for `SCHED_FIFO` users |
| `UEVENT_HELPER_PATH="/sbin/hotplug"`, `FW_LOADER_USER_HELPER=y` | systemd asks for both off; costs boot time (Firecracker #6052: about 4.6 ms) | systemd README lines 67 to 75 | Speed only |
| `RTC_CLASS` off | `hwclock`; `timedatectl` shows no RTC | config | None; chrony has `/dev/ptp0` |
| `KVM` (and `kvm_intel.nested=0` on the Host) | `/dev/kvm`: Android emulator, QEMU with KVM, Firecracker in a guest, minikube's KVM driver | `nested-virtualization.md`; decision 27 | Known limit |

### 5.3 Gaps outside the kernel config

- **Devices Firecracker does not have**: GPU, sound, USB, shared folders,
  TPM. VFIO passthrough is a developer preview and needs `--enable-pci`.
- **CPU**: the Dell Board (and test VM 102, `cpu: host`) is an i7-9850H.
  Its flags include `avx2`, `fma`, `bmi2`, `movbe`, so the guest is
  x86-64-v3. It has no `avx512f`, `sha_ni`, `vaes` or `gfni`. Software that
  needs AVX-512 cannot run on this Board in any VM. A later Board (AWS,
  Hetzner, ADR 0016) has a different CPU, and a disk restored there can
  hold binaries built for the old one.
- **Base image choices**:
  - `customize.sh` sets `net.ipv6.conf.all.disable_ipv6=1`, which also
    takes `::1` away from `lo` once it runs. Programs that bind or connect
    to `::1`, or that resolve `localhost` to `::1` first, may fail. This was
    not tried; section 6.4 tests it.
  - `/etc/resolv.conf` is a link to `/proc/net/pnp`, which nobody can
    write. Tools that rewrite `resolv.conf` (VPN clients, `resolvconf`)
    fail.
- **inotify watches**: the default limit is 1% of RAM divided by the cost
  of a watch, clamped to 8,192 to 1,048,576 (`fs/notify/inotify/inotify_user.c`
  lines 813 to 817 in 6.18.67). A small VM gets a small limit. Large
  `node_modules` trees with file watchers (webpack, Jest, VS Code server)
  hit "ENOSPC: System limit for number of file watchers reached". Kata
  also tests inotify (`k8s-inotify.bats`).

## 6. Plan for fenice, ranked

The rank is value against cost. Steps 1 to 3 need no VM and fit into
`make check` and CI today. Steps 4 and 5 need test VM 102. All steps keep
fenice's habit: every rule says what needs it.

### 6.1 Name the reason for every option a client needs (hours)

Add a section to `guest/kernel/rules.txt` for user-space software, one rule
per option, with the program that needs it. Today the file only has
"booting and fenice" rules. `check-kernel-config` already fails the build
when a rule breaks, so a new Firecracker config that turns off
`USER_NS` fails CI.

```
# --- Software clients run (docs/research/guest-software-compatibility.md 5.1)
# Claude Code's sandbox (bubblewrap), Chromium's sandbox, rootless Podman.
CONFIG_USER_NS=y
CONFIG_SECCOMP_FILTER=y
# fuse-overlayfs, sshfs, AppImage.
CONFIG_FUSE_FS=y
# Docker and Podman storage.
CONFIG_OVERLAY_FS=y
# 32-bit binaries; qemu-user for multi-arch Docker builds.
CONFIG_IA32_EMULATION=y
CONFIG_BINFMT_MISC=y
```

### 6.2 Make a removed option visible in the PR (hours)

Check in the list of guest options that are on, for example
`guest/kernel/options-on.txt`, written by `make guest-kernel-config` from
the resolved config, the way `os/kernel/metrics.txt` works for the Host.
CI regenerates it and fails when it differs from the checked-in copy. A PR
that copies a new Firecracker config then shows, in its own diff, lines
like:

```
-CONFIG_FUSE_FS=y
+CONFIG_SECURITY_LANDLOCK=y
```

A human reads the removed lines and decides. `scripts/diffconfig` from the
pinned kernel source can print the same thing in the PR description.

### 6.3 Turn the checker lists into rules (hours)

Copy, do not run: take Moby's "Generally Necessary" (once #322 decides
Docker), k3s's required list (if section 7 says yes), and systemd's
required list from the pinned commits above, and add each as rules with
the source in a comment:

```
# systemd v257 README lines 55 to 65: required.
CONFIG_DEVTMPFS=y
CONFIG_CGROUPS=y
CONFIG_INOTIFY_USER=y
CONFIG_SIGNALFD=y
CONFIG_TIMERFD=y
CONFIG_EPOLL=y
CONFIG_UNIX=y
CONFIG_SYSFS=y
CONFIG_PROC_FS=y
CONFIG_FHANDLE=y
```

Also turn on `CONFIG_IKCONFIG=y` and `CONFIG_IKCONFIG_PROC=y` in
`fenice.config` (Firecracker's own `ci.config` does). Then LTP, Docker's
checker and a client's bug report can read the real config inside the
guest.

### 6.4 A probe script in a real guest, with expected failures (a day)

`tests/guest-compat/probe.sh` runs over SSH in a fresh VM from the Base
image, on test VM 102. Each line is a name, a command, and `pass` or
`fail` with a reason. The run fails when a `pass` line fails, and also
when a `fail` line starts to pass (then the limit is gone, and the docs
are wrong). This is gVisor's exclude list and Kata's `skip`, made small.

```
# name          expect  command
userns          pass    unshare -Ur true
overlay         pass    mkdir -p /tmp/o/l /tmp/o/u /tmp/o/w /tmp/o/m && mount -t overlay o -o lowerdir=/tmp/o/l,upperdir=/tmp/o/u,workdir=/tmp/o/w /tmp/o/m
fuse-dev        pass    test -c /dev/fuse
nft-inet        pass    nft add table inet t && nft delete table inet t
loopback-v6     pass    ip -6 addr show dev lo | grep -q '::1'
inotify-watches pass    test "$(cat /proc/sys/fs/inotify/max_user_watches)" -ge 65536
x86-64-v3       pass    /lib64/ld-linux-x86-64.so.2 --help | grep -q 'x86-64-v3 (supported'
ptp-clock       pass    test -c /dev/ptp0
cgroup-ctrls    pass    grep -qw memory /sys/fs/cgroup/cgroup.controllers
units-ok        pass    test -z "$(systemctl --failed --plain --no-legend)"
pmu             fail    test -e /sys/bus/event_source/devices/cpu   # Firecracker hides the PMU
kvm             fail    test -e /dev/kvm                            # decision 27
modules         fail    modprobe dummy                              # no module loader
```

Some `pass` lines fail today (`nft-inet`, maybe `loopback-v6` and
`inotify-watches`). That is the point: the first run turns guesses from
section 5 into facts. Each one then becomes a fix or a `fail` line with a
reason. The probe needs only packages from the Base image plus a pinned
list from the Debian snapshot (`nftables`, `strace`). Run it on every
change to `guest/` and before each Host release, because the guest kernel
ships in the Host image.

### 6.5 A workload suite after `dev.sh` (days, milestone 5)

The compatibility contract: a checked-in list of software that must work,
each with one test that runs it for real. For example
`tests/guest-compat/workloads/`:

| Workload | Test |
|---|---|
| Claude Code sandbox | `bwrap --unshare-all --ro-bind / / true`, then Claude Code's `/sandbox` dependency check |
| git and gh | `git clone` of a public repository, `gh --version` |
| Node | `mise` installs Node; `npm ci` and `npm test` on a small pinned project; a server on `localhost` reached by `curl` |
| Python | `pip install` of a wheel with native code, `python -m pytest` on a small pinned project |
| Go | `go test -race ./...` on a small pinned module (the race detector caught a guest limit in Firecracker #3514) |
| Rust | `cargo build` and `cargo test` |
| PostgreSQL | `apt install postgresql`, start it, run one query |
| Headless browser | Playwright installs Chromium, opens a local page, saves a screenshot |
| File watchers | Start a watcher on a tree with 50,000 files |
| Docker (after #322) | `docker run hello-world`, `docker build`, `docker compose up`, `docker buildx` for `linux/arm64` (uses `binfmt_misc`) |

Rules for the list:

- Pinned versions and pinned test projects, so a failure means fenice
  changed, not the internet.
- Under 15 minutes on test VM 102, so it can run before each Host release
  and after each `dev.sh` change (#308 already wants `dev.sh` run twice in
  CI).
- A client asks for a new line by opening an issue; a line is added only
  with its test.

### 6.6 A CPU record per Board (hours)

For each Board, check in what a guest sees: `ld.so --help` hwcaps lines
and the sorted `/proc/cpuinfo` flags from a guest. Compare after a
Firecracker, Host kernel or microcode update, as Firecracker's
`cpu-template-helper fingerprint compare` does. When a backup is restored
onto a Board with a lower x86-64 level, `fenice restore` warns. The
"Software clients run" rules from 6.1 do not cover this, because CPU
features are not kernel options.

### 6.7 A path for "X does not run" (hours, with #399)

- An issue template asks for: the command, the error, `uname -r`, and the
  output of `fenice-compat-report`, a small script in the Base image that
  prints `/proc/config.gz` hash, CPU level, the failed units, and
  `strace -f -Z` lines with `ENOSYS`, `EOPNOTSUPP` or `ENODEV` for the
  failing command.
- Each report ends in one of two places: a rule and a workload test (6.1,
  6.5), or a line in a "known limits" doc with the reason (PMU, GPU,
  modules, KVM). Nothing stays only in the issue.

### 6.8 An LTP subset on guest kernel changes (a day to set up)

Build LTP `20260930` in a guest and run `containers`, `fs`,
`syscalls-ipc` and `cve`, with `KCONFIG_PATH` pointing at the config (or
`/proc/config.gz` after 6.3). Keep a list of failing test names, not a
count. Run it only when the guest kernel or its config changes. The full
`syscalls` suite takes up to two hours in KernelCI; run it once per
kernel version, not per PR. Value is moderate: fenice runs a stable
upstream kernel, so LTP mostly confirms that options are there, which
6.1 already checks.

### 6.9 Language runtime test suites (last)

gVisor runs them because it reimplements syscalls. fenice does not, so a
runtime's own test suite would mostly test the runtime. Consider only
Debian packages that already ship `isolation-machine` autopkgtests (for
example `docker.io`'s `basic-smoke`), run with `autopkgtest-virt-ssh`
against a guest, and only if 6.5 misses real failures.

### Summary of the ranking

| Rank | Step | Cost | Catches |
|---|---|---|---|
| 1 | 6.1 Rules with the program that needs each option | Hours | An option turned off by a config bump |
| 2 | 6.2 Checked-in list of options that are on | Hours | Every removed option, seen in the PR diff |
| 3 | 6.3 Checker lists as rules, `IKCONFIG_PROC` | Hours | Docker, k3s and systemd needs; in-guest checks |
| 4 | 6.4 Probe script with expected failures, test VM | A day | Devices, CPU level, image settings, limits |
| 5 | 6.5 Workload suite after `dev.sh` | Days | Real software; the contract |
| 6 | 6.6 CPU record per Board | Hours | New Board or microcode hides a CPU feature |
| 7 | 6.7 Report path and known-limits doc | Hours | What clients hit that tests missed |
| 8 | 6.8 LTP subset | A day | Kernel behavior on guest kernel bumps |
| 9 | 6.9 Runtime test suites, autopkgtest | Days | Little that 6.5 does not |

## 7. Open questions

Each question lists the choices, their pros and cons, and a proposed pick.
The maintainer has not decided any of them yet.

### 7.1 Do clients run local Kubernetes or Docker Swarm?

k3s needs `IP_SET`, `xt_comment`, `xt_multiport` and `xt_statistic`
(section 5.2). Swarm and kube-proxy IPVS mode also need `IP_VS`. All are
off today, so this fails:

```
$ k3s server
... failed to find iptables module xt_comment
```

- **Turn them on.**
  - Pro: k3s, kind and minikube work. Clients who test Kubernetes
    manifests need them.
  - Pro: they add little to the kernel size and nothing to boot time.
  - Con: more netfilter code in the guest kernel. Netfilter together with
    user namespaces is a common way for a user inside a VM to become root,
    for example CVE-2024-1086 in nf_tables
    (https://nvd.nist.gov/vuln/detail/CVE-2024-1086). The Host boundary does
    not change, because the guest is already assumed hostile. But an
    untrusted dependency could more easily become root in that one VM and
    read the client's tokens there.
  - Con: each option turned on is one more thing to keep working.
- **Leave them off.**
  - Pro: a smaller guest kernel.
  - Con: a client finds out only when k3s fails.

Proposed pick: turn on the k3s options together with the Docker options in
#322, which already bring in most of the same netfilter code. Leave
`IP_VS` off until a client asks for Swarm.

### 7.2 Tracing in the guest

bpftrace, BCC and `perf probe` need `KPROBES`, `FTRACE`, `UPROBES`,
`BPF_EVENTS` and `DEBUG_INFO_BTF`. Without them:

```
$ bpftrace -e 'kprobe:do_sys_openat2 { @[comm] = count(); }'
ERROR: kprobes not supported
```

- **Turn them on.**
  - Pro: clients can debug performance inside their VM. E2B turns them on
    (section 2.4).
  - Pro: the Host boundary does not change; the guest kernel is already
    assumed hostile.
  - Con: BTF makes the kernel a few MB bigger. The guest kernel ships in
    the Host EFI file, which runs from RAM, so the Host image grows too.
  - Con: BTF needs `pahole` at build time, one more tool to pin.
  - Con: more kernel interfaces for root inside the VM, so the same
    in-VM risk as in 7.1.
- **Leave them off.**
  - Pro: a smaller and simpler kernel.
  - Con: no eBPF tracing. Hardware counters (`perf stat -e cycles`) do not
    work in either case, because Firecracker has no PMU (section 5.2).

Proposed pick: leave them off and list them in the known-limits doc. Turn
them on when a client asks, after measuring the size cost.

### 7.3 Should `lo` keep `::1`?

`guest/rootfs/debian/customize.sh` writes `90-fenice-ipv6.conf` with
`net.ipv6.conf.all.disable_ipv6=1`. The VM network is IPv4 only, but `all`
also covers `lo`, so the guest probably loses `::1`. Not tested. A program
that binds or connects to `::1` would then fail:

```
$ python3 -m http.server --bind ::1
OSError: [Errno 99] Cannot assign requested address
```

Since Node 17, `localhost` can resolve to `::1` first (Node no longer
reorders DNS results to put IPv4 first), so a dev server and its client
can miss each other.

- **Keep `::1`**: write only `default` and the uplink interface, not `all`.
  - Pro: programs that expect `::1` work, as on any Linux desktop.
  - Con: the guest has an IPv6 loopback. It still has no IPv6 route out,
    so isolation does not change.
- **Keep `all`.**
  - Pro: no change; no IPv6 at all in the guest.
  - Con: some dev tools break with errors that are hard to understand.

Proposed pick: keep `::1`. First confirm the failure with the probe in
section 6.4.

### 7.4 Raise the inotify watch limit in the Base image?

The default limit grows with RAM (section 5.3), so a small VM gets a small
limit. Webpack, Jest and VS Code server on a large `node_modules` then
fail:

```
Error: ENOSPC: System limit for number of file watchers reached
```

- **Raise it**, for example `fs.inotify.max_user_watches=524288` in
  `/etc/sysctl.d/`.
  - Pro: file watchers work. Many dev setups raise it for this reason.
  - Con: each watch in use costs about 1 KB of kernel memory
    (`fs/notify/inotify/inotify_user.c`). That memory comes from the VM's
    own RAM cap, so it cannot hurt the Host or other VMs.
- **Leave the default.**
  - Pro: nothing to change.
  - Con: big projects in small VMs hit a confusing error.

Proposed pick: raise it. It is one line, with no effect outside the VM.

### 7.5 Where does the workload suite run after the Proxmox test VM is gone?

The Proxmox test VM goes away in milestone 8.

- **On a real fenice Host**, as #418 plans for `make check-linux`.
  - Pro: it tests the real Board, CPU and kernel.
  - Con: a test run uses the machine, and a bad build can stop the Host it
    tests.
- **Keep a Proxmox test VM.**
  - Pro: separate and easy to reset.
  - Con: nested virtualization, and a CPU that differs from real Boards.
- **A cloud bare-metal machine.**
  - Pro: it can cover a second CPU, for example one with AVX-512.
  - Con: it costs money and needs its own setup.

Proposed pick: run it on the real Host before each release, as #418 plans.
Add a cloud machine later, when there is a second Board to cover.

## Sources

Firecracker, `main` at `52eb633` (2026-12-16):
`.buildkite/common.py` lines 18 to 38; `.buildkite/pipeline_docker_popular.py`;
`.buildkite/pipeline_cpu_template.py`; `tools/test-popular-containers/build_rootfs.sh`,
`test-docker-rootfs.py`; `tests/integration_tests/functional/test_cpu_features_x86_64.py`
lines 1446, 1474, 1492; `test_cpu_features_host_vs_guest.py`;
`test_device_passthrough.py`; `docs/kernel-policy.md`;
`docs/cpu_templates/cpuid-normalization.md`;
`docs/cpu_templates/cpu-template-helper.md` lines 97 to 183;
`docs/device-passthrough.md`; `docs/snapshotting/snapshot-support.md`
lines 137 to 139; `FAQ.md` lines 151 to 192; `SPECIFICATION.md`;
`resources/guest_configs/ci.config`, `DISCLAIMER.md`,
`microvm-kernel-ci-x86_64-6.1.config`.
Issues and PRs: https://github.com/firecracker-microvm/firecracker/issues/
849, 889, 1179, 1180, 1271, 3476, 3514, 3629, 4099, 4666, 4688, 4791, 5438,
5679, 5744, 5997, 6052, 6164, 6302.

gVisor `2321cd5`: `test/runtimes/README.md`, `test/runtimes/exclude/*.csv`,
`test/syscalls/README.md`, `test/compatibility/README.md`,
`test/README.md`, `.buildkite/pipeline.yaml` lines 459 to 758,
`g3doc/user_guide/compatibility.md`.

Kata Containers `0ae0cfe`: `tests/integration/kubernetes/` (103 files),
`tests_common.sh` line 28, `k8s-inotify.bats`, `docs/hypervisors.md`
lines 19 to 24.

E2B infra `91cbe2d`: `firecracker/fc-kernels/README.md`,
`kernel_versions.txt`, `configs/x86_64/6.1.192.config`,
`packages/orchestrator/cmd/smoketest/base_image_test.go`.

Cloud Hypervisor `0bd08ee`: `cloud-hypervisor/tests/integration.rs`.

Linux `v6.18.67`: `scripts/diffconfig`, `scripts/kconfig/merge_config.sh`,
`fs/notify/inotify/inotify_user.c` lines 813 to 817,
`Documentation/dev-tools/kselftest.rst` lines 299 to 302,
`tools/testing/selftests/*/config`.

Checkers and specs:
- Moby `contrib/check-config.sh` at `7a73069d`: https://github.com/moby/moby/blob/7a73069dc2b1dace45588697a7c914d01e6d0f6b/contrib/check-config.sh
- k3s `contrib/util/check-config.sh` at `66879188`: https://github.com/k3s-io/k3s/blob/6687918864801a3f65a43fe919477d6a8419a884/contrib/util/check-config.sh
- LXC `src/lxc/cmd/lxc-checkconfig.in` at `43dd7c03`: https://github.com/lxc/lxc/blob/43dd7c03daf65dc3cad64c071aad6b8983f8f7b2/src/lxc/cmd/lxc-checkconfig.in
- systemd `README` at `v257`: https://github.com/systemd/systemd/blob/v257/README
- systemd integration tests: https://github.com/systemd/systemd/blob/f0d8b4f0851e93c4049797dda1937ee1fe9cce25/test/integration-tests/README.md
- LinuxKit at `54450051`: https://github.com/linuxkit/linuxkit/tree/544500516d62d21f98e74654c78cdb12524783fb/test/pkg/kernel-config and `.../test/pkg/ltp/check.sh`
- LTP `20260930`: https://github.com/linux-test-project/ltp/blob/20260930/include/tst_test.h, `lib/tst_kconfig.c`, `runtest/`
- KernelCI pipeline at `756be997`: https://github.com/kernelci/kernelci-pipeline/blob/756be9978638b0733715abab3f55108830b5a72c/config/jobs.yaml lines 2949 to 2963
- autopkgtest: https://salsa.debian.org/ci-team/autopkgtest/-/raw/master/doc/README.package-tests.rst, `virt/autopkgtest-virt-null.1`, `virt/autopkgtest-virt-ssh.1`
- Debian systemd tests: https://salsa.debian.org/systemd-team/systemd/-/raw/debian/master/debian/tests/control
- Debian docker tests: https://salsa.debian.org/docker-team/docker/-/raw/master/debian/tests/control
- strace man page: https://github.com/strace/strace/blob/master/doc/strace.1.in (`-Z`, `--summary-only`)
- glibc `NEWS`, version 2.33: https://sourceware.org/git/?p=glibc.git;a=blob;f=NEWS
- rr `README.md` line 24: https://github.com/rr-debugger/rr/blob/bf37051d8b5fb927e7be97d7be148bdc8349f820/README.md
- Claude Code sandbox: https://code.claude.com/docs/en/sandbox-setup.md, https://code.claude.com/docs/en/sandbox-troubleshooting.md
- Fly.io: https://fly.io/docs/blueprints/working-with-docker/, https://community.fly.io/t/docker-in-docker/14216, https://fly.io/docs/flyctl/machine-run/

fenice `main` at `e80a6ea`: `PLAN.md` sections 2, 7 and 9;
`guest/kernel/microvm-kernel-ci-x86_64-6.18.config`, `fenice.config`,
`rules.txt`; `guest/rootfs/debian/build` line 69, `customize.sh` lines 35
to 37 and 121 to 124; `tests/guest-image/run.sh`;
`scripts/check-kernel-config`; `scripts/resolve-kernel-config`;
`scripts/kernel-metrics`; issues #84, #308, #322, #399, #418;
`docs/research/guest-kernel-and-base-image.md` sections 1.5 and 1.6;
`docs/research/guest-config-drive-and-docker.md` section 1.1;
`docs/research/nested-virtualization.md`.
