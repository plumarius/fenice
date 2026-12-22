# The version and commit that the programs print (internal/version). A
# build of a commit that has a v* tag gets the tag without its "v", such as
# 0.4.0; any other build gets 0.0.0-dev. The version never counts commits
# since a tag, as git describe does: CI checks out one commit without its
# history, so the count would make the same commit build a different image
# there and on the build machine. COMMIT names the commit, with -dirty when
# a tracked file differs from it. It is always 7 characters: git rev-parse
# --short picks a length from the size of the repository, so CI's checkout
# of one commit could get a shorter one.
VERSION ?= $(or $(patsubst v%,%,$(shell git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null)),0.0.0-dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null | cut -c1-7)$(shell git status --porcelain --untracked-files=no 2>/dev/null | grep -q . && echo -dirty)
# The commit time in Unix seconds: the Host's clock floor (decision 25).
COMMIT_TIME ?= $(shell git log -1 --format=%ct 2>/dev/null)

PKG     := github.com/plumarius/fenice
LDFLAGS := -X $(PKG)/internal/version.Version=$(VERSION) -X $(PKG)/internal/version.Commit=$(COMMIT)
GOBUILD := go build -trimpath -ldflags '$(LDFLAGS)'

# buf, pinned in tools/buf/go.mod. Run it from the repository root: the
# -modfile paths here and in buf.gen.yaml are relative to it.
BUF     := go tool -modfile=tools/buf/go.mod buf

# golangci-lint, pinned in tools/golangci-lint/go.mod; CI runs make lint too.
# go tool -n builds it for the machine that runs it and prints its path, so
# GOOS and GOARCH below change only what it checks, not the binary.
LINT     = $(shell go tool -n -modfile=tools/golangci-lint/go.mod golangci-lint)

# govulncheck, pinned in tools/govulncheck/go.mod, built the same way as LINT.
VULNCHECK = $(shell go tool -n -modfile=tools/govulncheck/go.mod govulncheck)

# Decision 5 in PLAN.md: no cgo, for the builds and for every check.
export CGO_ENABLED := 0

.PHONY: cli agent check check-deps check-linux lint vulncheck generate os toolchain toolchain-hash kernel-config kernel-metrics kernel-metrics-compare guest-kernel-config test test-vm build-machine guest-image jail-tools

# Every shell script, for shellcheck. scripts/ also holds the git hooks.
SHELL_SCRIPTS := $(shell find scripts -type f) $(wildcard os/board/*/*.sh tests/*/run.sh) \
                 $(filter-out %/snapshot,$(wildcard guest/rootfs/debian/*)) \
                 tests/jail/vm.sh tests/jail/lib.sh tests/jail/host-test.sh tests/jail/net-test.sh tests/jail/probe-test.sh tests/jail/stage

# Host OS image. BOARD names a defconfig in os/configs (qemu-test ->
# qemu_test_defconfig). DEBUG=1 makes a debug build instead: the board's
# defconfig plus os/configs/debug.fragment, with a shell and a login prompt.
# A debug build has its own output folder and EFI file. Buildroot never
# removes files from output/target. So a shared folder would leave the shell
# in the next normal build. On a Mac the build runs in an OrbStack Linux machine
# (decision 28, docs/research/buildroot-arm64-host.md). Buildroot needs a
# case-sensitive filesystem, so its source, downloads and output live in the
# build machine's home, not here.
# Each worktree has its own output folders (output/<worktree folder>/<image>),
# so sessions in different worktrees can build at the same time. All of them
# share the downloads, one ccache and one toolchain (make toolchain).
BOARD             ?= qemu-test
BUILD_MACHINE     ?= fenice-build
BUILDROOT_VERSION := 2026.11
BUILDROOT_SHA256  := 55ca95e9c864403ebd87e346110a68d8c079644e9922cd886872674e4797d616
BR_CACHE          ?= $(HOME)/.cache/fenice
BR_SRC            := $(BR_CACHE)/buildroot-$(BUILDROOT_VERSION)
DEBUG             ?=
ifeq ($(DEBUG),1)
IMAGE             := $(BOARD)-debug
# A board can add its own debug lines in os/configs/<board>_debug.fragment,
# such as a getty on the screen for a board with no serial port.
CONFIGS            = $(DEFCONFIG) os/configs/toolchain.fragment os/configs/debug.fragment \
                     $(wildcard os/configs/$(subst -,_,$(BOARD))_debug.fragment)
else
IMAGE             := $(BOARD)
CONFIGS            = $(DEFCONFIG) os/configs/toolchain.fragment
endif
BR_OUT            := $(BR_CACHE)/output/$(notdir $(CURDIR))/$(IMAGE)
# The toolchain folder is named by a hash of the Buildroot release and
# os/configs/toolchain_defconfig, so a change to either builds a new one.
# Recursive (=), so the Mac, which runs none of this, needs no sha256sum.
# CI keeps the toolchains at a fixed path of its own (TOOLCHAIN_CACHE, in
# .github/workflows/image.yml), because BR_CACHE there depends on the disk.
TOOLCHAIN_CACHE   ?= $(BR_CACHE)/toolchain
TOOLCHAIN_HASH     = $(shell { echo $(BUILDROOT_SHA256); cat os/configs/toolchain_defconfig; } | sha256sum | cut -c1-16)
TOOLCHAIN_DIR      = $(TOOLCHAIN_CACHE)/$(TOOLCHAIN_HASH)
# One ccache for every output folder. CI keeps it at a fixed path of its own,
# as with the toolchain: the Actions cache restores only to the saved path.
CCACHE_STORE      ?= $(BR_CACHE)/ccache
BR_MAKE            = BR2_DL_DIR=$(BR_CACHE)/dl BR2_CCACHE_DIR=$(CCACHE_STORE) \
                     $(MAKE) -C $(BR_SRC) O=$(BR_OUT) BR2_EXTERNAL=$(CURDIR)/os \
                     FENICE_TOOLCHAIN=$(TOOLCHAIN_DIR)/host \
                     FENICE_VERSION=$(VERSION) FENICE_COMMIT=$(COMMIT) FENICE_COMMIT_TIME=$(COMMIT_TIME) \
                     SOURCE_DATE_EPOCH=$(COMMIT_TIME)
DEFCONFIG         := os/configs/$(subst -,_,$(BOARD))_defconfig
KERNEL_VERSION    := $(shell sed -n 's/^BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="\(.*\)"/\1/p' $(DEFCONFIG))
# The guest kernel (os/package/guest-kernel): Firecracker's CI config as the
# base config, fenice's fragment on top, and its own rules. It is built from
# the Host kernel's tarball, so KERNEL_VERSION is its version too.
GUEST_KERNEL      := guest/kernel
# The Debian 13 Base image (guest/rootfs/debian/build). Its output folder is
# per worktree, like BR_OUT.
GUEST_OUT         := $(BR_CACHE)/output/$(notdir $(CURDIR))/guest

# The boot test (tests/boot/run.sh) waits for every line of BOOT_EXPECT on
# the serial console, for BOOT_TIMEOUT seconds (120 when not set): the clock
# raised to the floor (QEMU starts it in 2000), and the health line. The
# cable starts unplugged and is plugged in when fenice-init waits for
# carrier (BOOT_PLUG_AFTER). The settings go through the environment, so
# quotes and spaces in them are safe.
define BOOT_EXPECT_HOST
fenice-init: clock=raised
fenice: HEALTHY root=tmpfs cgroup2=ok sysctl=ok hardening=ok uplink=eth0 ipv6=off clock=ok kvm=no hypervisor=yes ucode=none clocksource=
endef
# A debug build checks only the login prompt, and keeps the cable in.
ifeq ($(DEBUG),1)
BOOT_EXPECT ?= login:
BOOT_PLUG_AFTER ?=
endif
BOOT_EXPECT ?= $(BOOT_EXPECT_HOST)
# After the health line, a normal build's first boot presses the ACPI power
# button: the tiny power button driver sends signal 38 to fenice-init, which
# shuts down and powers off (#465, #468). A debug build is left running.
define BOOT_POWERDOWN_HOST
fenice-init: shutdown: signal 38, power off
reboot: Power down
endef
ifneq ($(DEBUG),1)
BOOT_POWERDOWN ?= $(BOOT_POWERDOWN_HOST)
endif
BOOT_PLUG_AFTER ?= fenice-init: uplink: waiting for carrier
export BOOT_EXPECT BOOT_TIMEOUT BOOT_PLUG_AFTER BOOT_POWERDOWN

# The boot budgets (#156): the first health line must be HEALTHY with an
# uptime (up=) of at most this many seconds (scripts/check-boot-budget). Each
# is the slowest of 5 boots plus a margin; the runs are written here, so a
# new budget can be compared with them. In QEMU about 2.5 s of each boot is
# the test itself: the cable is plugged in on its 1 s poll, then DHCP.
# QEMU (TCG, OrbStack on the Mac), 2026-12-16: 5.17 4.98 4.45 4.96 4.86 s,
# and a later run 5.60 s. TCG speed follows the load on the Mac, so this
# margin is larger; the test VM budget is the tight one.
BOOT_BUDGET ?= 8
# Proxmox test VM, 2026-12-16: 2.87 2.01 1.89 1.99 2.87 s
TEST_VM_BUDGET ?= 4

cli:
	GOOS=darwin GOARCH=arm64 $(GOBUILD) -o bin/fenice-darwin-arm64 ./cmd/fenice
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/fenice-linux-amd64 ./cmd/fenice

agent:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/feniced-linux-amd64 ./cmd/feniced

# The tools of tests/jail/stage that the Host tests use: fcapi, the
# Firecracker API client; nftgen, the nftables text of internal/network;
# tapframe, the stand-in for a hostile guest's frames; netprobe, the guest
# agent and probes of net-test.sh; sshprobe, which times TCP port 22
# accept and the SSH banner read; posture, which checks a jailed
# Firecracker from the Host and tries its seccomp filters; and escapeprobe,
# which runs in the jail in place of Firecracker and tries to get out.
jail-tools:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/fcapi-linux-amd64 ./tests/jail/fcapi
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/nftgen-linux-amd64 ./tests/jail/nftgen
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/tapframe-linux-amd64 ./tests/jail/tapframe
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/netprobe-linux-amd64 ./tests/jail/netprobe
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/sshprobe-linux-amd64 ./tests/jail/sshprobe
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/posture-linux-amd64 ./tests/jail/posture
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/escapeprobe-linux-amd64 ./tests/jail/escapeprobe

generate:
	$(BUF) generate

check:
	scripts/shellcheck -x $(SHELL_SCRIPTS)
	tests/commits/run.sh
	tests/kernel-config/run.sh
	tests/kernel-metrics/run.sh
	tests/rootfs/run.sh
	tests/build-id/run.sh
	tests/boot-budget/run.sh
	tests/guest-image/run.sh
	tests/jail/run.sh
	$(BUF) lint
	$(BUF) format -d --exit-code
	$(MAKE) generate
	@test -z "$$(git status --porcelain -- internal/api/gen | tee /dev/stderr)" || \
		{ echo "generated code is out of date: run make generate and commit the result" >&2; exit 1; }
	GOOS=linux GOARCH=amd64 go build ./...
	GOOS=darwin GOARCH=arm64 go build -o /dev/null ./cmd/fenice
	GOOS=linux GOARCH=amd64 go vet ./...
	go vet ./...
	go test ./...
	$(MAKE) lint

# Linux and amd64 only, like CI: the Host runs on it, and with GOOS=darwin
# the code that only Linux files use looks unused. No Go file is macOS only.
lint:
	GOOS=linux GOARCH=amd64 $(LINT) run ./...

# Known vulnerabilities that the code can reach, in the dependencies and in
# the standard library of the Go that runs it. Linux and amd64 for the same
# reason as lint: with GOOS=darwin the Linux-only files are not analyzed.
# The text output is the gate: with -json or -format, govulncheck exits 0
# whatever it finds. It reads the database at vuln.go.dev, so, like
# check-deps, it is not part of make check; the govulncheck job of CI runs it.
vulncheck:
	GOOS=linux GOARCH=amd64 $(VULNCHECK) ./...

# Compares the dependency pins (Firecracker, the kernel, Buildroot, the Go
# tool modules, the Debian snapshot) with upstream (tools/checkdeps, #479).
# It reads the network, so it is not part of make check; a weekly workflow
# runs it (#480).
check-deps:
	go run ./tools/checkdeps

# The Go tests on a Linux VM with a stock Ubuntu kernel, also the ones that
# need root, as CI runs them (scripts/check-linux). Runs on the Mac, and
# needs linux_test_host and linux_test_key in the Site config. Not part of
# make check: it needs the VM.
check-linux:
	scripts/check-linux

build-machine:
	scripts/build-machine $(BUILD_MACHINE)

ifeq ($(shell uname -s),Darwin)
# On the Mac, run the same target in the Linux build machine (scripts/build-machine).
os toolchain kernel-config kernel-metrics kernel-metrics-compare guest-kernel-config guest-image test:
	orb -m $(BUILD_MACHINE) env BOOT_EXPECT="$$BOOT_EXPECT" BOOT_TIMEOUT="$$BOOT_TIMEOUT" \
		BOOT_PLUG_AFTER="$$BOOT_PLUG_AFTER" BOOT_POWERDOWN="$$BOOT_POWERDOWN" \
		make -C $(CURDIR) $@ BOARD=$(BOARD) DEBUG=$(DEBUG)
else
# The real build checks its own kernel configs (the Host's and the guest's)
# and the Host kernel's version string (no builder name, the commit time),
# and a normal build its root file system, before the image is copied out.
os: toolchain
	@test -n "$(COMMIT_TIME)" || { echo "no commit time for the clock floor: build from a git checkout" >&2; exit 1; }
	mkdir -p $(BR_OUT)
	# Buildroot never removes files from output/target, so modules from a
	# build before #58 (or from a branch without it) would stay in the image.
	# The Host kernel has no module loader; scripts/check-rootfs refuses them.
	rm -rf $(BR_OUT)/target/lib/modules
	# Buildroot merges a kernel config again only when a fragment file is
	# newer than its stamp. A changed BR2_ line, such as BR2_LINUX_KERNEL_LZ4,
	# changes the fixups it applies, and it would keep the old .config. So
	# when the defconfig changed, remove the stamp: the kernel config is
	# merged and fixed up again, and the kernel build is incremental.
	cat $(CONFIGS) >$(BR_OUT)/fenice_defconfig.new
	cmp -s $(BR_OUT)/fenice_defconfig.new $(BR_OUT)/fenice_defconfig || \
		rm -f $(BR_OUT)/build/linux-$(KERNEL_VERSION)/.stamp_dotconfig
	mv $(BR_OUT)/fenice_defconfig.new $(BR_OUT)/fenice_defconfig
	$(BR_MAKE) defconfig BR2_DEFCONFIG=$(BR_OUT)/fenice_defconfig
	$(BR_MAKE) fenice-init-dirclean
	$(BR_MAKE)
	scripts/check-kernel-config $(DEFCONFIG) $(BR_OUT)/build/linux-$(KERNEL_VERSION)/.config
	scripts/check-kernel-config --rules $(GUEST_KERNEL)/rules.txt \
		$(BR_OUT)/build/guest-kernel-$(KERNEL_VERSION)/.config $(GUEST_KERNEL)/fenice.config
	scripts/check-build-id $(BR_OUT)/images/fenice.efi $(COMMIT_TIME)
ifneq ($(DEBUG),1)
	scripts/check-rootfs $(BR_OUT)/images/rootfs.cpio
endif
	mkdir -p bin
	cp $(BR_OUT)/images/fenice.efi bin/fenice-$(IMAGE).efi
	cp $(BR_OUT)/images/fenice.img bin/fenice-$(IMAGE).img

# The cross toolchain, built once per build machine (about 10 minutes) and
# used by every image and worktree (os/configs/toolchain_defconfig).
toolchain: $(BR_SRC)/Makefile
	scripts/build-toolchain $(BR_SRC) os/configs/toolchain_defconfig $(TOOLCHAIN_DIR) $(BR_CACHE)/dl

# The toolchain folder's name, for the CI cache key.
toolchain-hash:
	@echo $(TOOLCHAIN_HASH)

# The kernel config of BOARD without a build (about a minute; CI runs it).
kernel-config:
	scripts/resolve-kernel-config $(DEFCONFIG) $(BR_CACHE) $(BR_CACHE)/kernel-config/$(BOARD).config
	scripts/check-kernel-config $(DEFCONFIG) $(BR_CACHE)/kernel-config/$(BOARD).config
	scripts/kernel-metrics check $(BOARD) $(BR_CACHE)/kernel-config/$(BOARD).config os/kernel/metrics.txt

# Every Board: each defconfig in os/configs with a Host kernel, by its Board
# name (qemu_test_defconfig -> qemu-test).
KERNEL_BOARDS     := $(subst _,-,$(patsubst os/configs/%_defconfig,%,$(shell grep -l '^BR2_LINUX_KERNEL=y$$' os/configs/*_defconfig)))

# The options that are on in each Board's Host kernel config, and the size
# and the system calls of its kernel, written to os/kernel/metrics.txt
# (scripts/kernel-metrics). A change to the Host kernel config builds every
# Board with make os, then runs this and commits the file. The numbers come
# from each Board's normal build in this worktree, which must be of the
# current config. make kernel-config checks the file, so this target
# resolves the configs itself instead of calling it. Each Board's build
# folder is named by the kernel version in its own defconfig.
board_kernel_version = $(shell sed -n 's/^BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="\(.*\)"/\1/p' os/configs/$(subst -,_,$(1))_defconfig)
kernel-metrics:
	for board in $(KERNEL_BOARDS); do \
		scripts/resolve-kernel-config os/configs/$$(echo $$board | tr - _)_defconfig $(BR_CACHE) \
			$(BR_CACHE)/kernel-config/$$board.config || exit 1; \
	done
	scripts/kernel-metrics write os/kernel/metrics.txt \
		$(foreach b,$(KERNEL_BOARDS),$(b) $(BR_CACHE)/kernel-config/$(b).config \
			$(BR_CACHE)/output/$(notdir $(CURDIR))/$(b)/build/linux-$(call board_kernel_version,$(b)))

# The numbers of BOARD's build against its line in os/kernel/metrics.txt,
# printed as ::warning:: lines; a difference does not fail. The Image
# workflow runs it after make os.
kernel-metrics-compare:
	scripts/kernel-metrics compare $(BOARD) $(BR_OUT)/build/linux-$(KERNEL_VERSION) os/kernel/metrics.txt

# The guest kernel's config without a build, the same way (CI runs it). The
# version comes from BOARD's defconfig, and the tarball's hash from
# os/patches/linux/<version>/linux.hash, as for the Host kernel.
guest-kernel-config:
	scripts/resolve-kernel-config --base $(GUEST_KERNEL)/microvm-kernel-ci-x86_64-6.18.config \
		$(DEFCONFIG) $(BR_CACHE) $(BR_CACHE)/kernel-config/guest.config $(GUEST_KERNEL)/fenice.config
	scripts/check-kernel-config --rules $(GUEST_KERNEL)/rules.txt \
		$(BR_CACHE)/kernel-config/guest.config $(GUEST_KERNEL)/fenice.config

# The Debian 13 Base image and its manifest, built as a normal user with
# mmdebstrap and mke2fs (about 90 s). Not part of make check.
guest-image:
	guest/rootfs/debian/build $(GUEST_OUT)
	mkdir -p bin
	rm -f bin/debian-13-*.ext4 bin/debian-13-*.manifest.txt
	# GNU cp keeps the holes of a sparse file by default. --sparse=always
	# fails on the Mac's folder in OrbStack, which cannot punch holes.
	cp $(GUEST_OUT)/debian-13-*.ext4 $(GUEST_OUT)/debian-13-*.manifest.txt bin/

# Boots the image of BOARD (and DEBUG) in QEMU with OVMF and waits for
# BOOT_EXPECT on the serial console. A normal build boots a second time with
# no network card, and must fail the uplink check after its 30 s deadline,
# and a third time the way a boot loader would start it, with a command line
# and an initrd of its own: the kernel must use neither (CMDLINE_OVERRIDE
# and noinitrd). The kernel prints the boot loader's line as "Command line:"
# before it replaces it, so the test looks for what an unknown parameter or
# an initrd would print. Not part of make check. Run make os first.
test:
	tests/boot/run.sh bin/fenice-$(IMAGE).img bin/fenice-$(IMAGE).serial.log
ifneq ($(DEBUG),1)
	scripts/check-boot-budget bin/fenice-$(IMAGE).serial.log $(BOOT_BUDGET)
	BOOT_NIC=none BOOT_PLUG_AFTER= BOOT_POWERDOWN= BOOT_EXPECT='fenice: FAILED uplink: no address after 30s' \
		BOOT_REJECT='fenice: HEALTHY' tests/boot/run.sh bin/fenice-$(IMAGE).img bin/fenice-$(IMAGE).no-uplink.serial.log
	mkdir -p bin/loader-initrd
	echo probe >bin/loader-initrd/fenice-probe
	cd bin/loader-initrd && echo fenice-probe | cpio --quiet -o -H newc >../fenice-loader.initrd
	BOOT_POWERDOWN= BOOT_KERNEL=bin/fenice-$(IMAGE).efi BOOT_APPEND=fenice_probe BOOT_INITRD=bin/fenice-loader.initrd \
		BOOT_EXPECT='fenice: HEALTHY' BOOT_REJECT="$$(printf 'Unknown kernel command line parameters\nRAMDISK:')" \
		tests/boot/run.sh bin/fenice-$(IMAGE).img bin/fenice-$(IMAGE).loader.serial.log
endif
endif

# Boots the same disk image in the Proxmox test VM and waits for the health
# line (tests/test-vm). Runs on the Mac, and needs the Site config
# ~/.config/fenice/site.toml (docs/site.example.toml). Not part of make check
# or CI. Run make os first.
test-vm:
	go run ./tests/test-vm bin/fenice-$(IMAGE).img bin/fenice-$(IMAGE).test-vm.serial.log
	scripts/check-boot-budget bin/fenice-$(IMAGE).test-vm.serial.log $(TEST_VM_BUDGET)

$(BR_SRC)/Makefile:
	scripts/fetch-buildroot $(BUILDROOT_VERSION) $(BUILDROOT_SHA256) $(BR_CACHE)
