################################################################################
#
# guest-kernel
#
################################################################################

# The kernel that the VMs boot (#223). It is built from the same pinned
# source as the Host kernel, so one point release updates both. Buildroot's
# linux package builds only one kernel per image, so this is a second,
# generic package. It names the same tarball and site as linux/linux.mk,
# and with DL_SUBDIR it uses the tarball that Buildroot already keeps in
# dl/linux. Its hash file repeats the line of
# os/patches/linux/<version>/linux.hash: a new Host kernel version needs
# both.
GUEST_KERNEL_VERSION = $(call qstrip,$(BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE))
GUEST_KERNEL_SOURCE = linux-$(GUEST_KERNEL_VERSION).tar.xz
GUEST_KERNEL_SITE = $(BR2_KERNEL_MIRROR)/linux/kernel/v$(firstword $(subst ., ,$(GUEST_KERNEL_VERSION))).x
GUEST_KERNEL_DL_SUBDIR = linux
GUEST_KERNEL_LICENSE = GPL-2.0
# The Host kernel's default list (BR2_LINUX_KERNEL_LICENSE_FILES).
GUEST_KERNEL_LICENSE_FILES = COPYING LICENSES/preferred/GPL-2.0 LICENSES/exceptions/Linux-syscall-note

# The Host kernel gets these through BR2_LINUX_KERNEL_NEEDS_HOST_OPENSSL and
# BR2_LINUX_KERNEL_NEEDS_HOST_LIBELF, which apply only to Buildroot's linux
# package. The base config has SYSTEM_TRUSTED_KEYRING, so the build compiles
# certs/extract-cert, which needs OpenSSL's headers. objtool needs libelf,
# found through pkg-config. Kconfig's parsers need bison and flex, and
# linux.mk adds a newer make when the build machine's is too old; each of
# these three is empty when the build machine has a good one.
GUEST_KERNEL_DEPENDENCIES = \
	host-openssl \
	host-elfutils \
	host-pkgconf \
	$(BR2_BISON_HOST_DEPENDENCY) \
	$(BR2_FLEX_HOST_DEPENDENCY) \
	$(BR2_MAKE_HOST_DEPENDENCY)

# The base config and the fragment, in guest/kernel next to os/.
GUEST_KERNEL_BASE_CONFIG = $(BR2_EXTERNAL_FENICE_PATH)/../guest/kernel/microvm-kernel-ci-x86_64-6.18.config
GUEST_KERNEL_FRAGMENT = $(BR2_EXTERNAL_FENICE_PATH)/../guest/kernel/fenice.config

# The same tools and flags as linux.mk's LINUX_MAKE_ENV and
# LINUX_MAKE_FLAGS. HOST_MAKE_ENV puts Buildroot's host tools first in PATH
# and points pkg-config at the host libraries. HOSTCC carries the include
# and library paths of host-openssl and host-elfutils into the kernel's own
# host programs. CROSS_COMPILE is Buildroot's x86_64 toolchain: Kconfig asks
# the compiler what it supports, and on an arm64 build machine its own gcc
# would drop options such as the MITIGATION_* ones (guest/kernel/rules.txt).
# WERROR=0 keeps a new compiler warning from failing the build, as for the
# Host kernel.
GUEST_KERNEL_MAKE_ENV = $(HOST_MAKE_ENV)
GUEST_KERNEL_MAKE_FLAGS = \
	HOSTCC="$(HOSTCC) $(subst -I/,-isystem /,$(subst -I /,-isystem /,$(HOST_CFLAGS))) $(HOST_LDFLAGS)" \
	ARCH=x86_64 \
	CROSS_COMPILE="$(TARGET_CROSS)" \
	WERROR=0

# No builder name and no build time in the kernel, like the Host kernel
# (linux.mk does the same under BR2_REPRODUCIBLE): the time is
# SOURCE_DATE_EPOCH, the commit time that the Makefile passes.
ifeq ($(BR2_REPRODUCIBLE),y)
GUEST_KERNEL_MAKE_ENV += \
	KBUILD_BUILD_VERSION=1 \
	KBUILD_BUILD_USER=buildroot \
	KBUILD_BUILD_HOST=buildroot \
	KBUILD_BUILD_TIMESTAMP="$(shell LC_ALL=C TZ='UTC' date -d @$(SOURCE_DATE_EPOCH))"
endif

# The base config, then fenice.config with merge_config.sh -m, then
# olddefconfig, which resolves the dependencies. Buildroot's fixups belong to
# its linux package and do not apply here. make os checks the result with
# scripts/check-kernel-config, because Kconfig drops a fragment line whose
# dependencies are not met and says nothing.
define GUEST_KERNEL_CONFIGURE_CMDS
	cp $(GUEST_KERNEL_BASE_CONFIG) $(@D)/.config
	cd $(@D) && $(GUEST_KERNEL_MAKE_ENV) ./scripts/kconfig/merge_config.sh -m .config $(GUEST_KERNEL_FRAGMENT)
	$(GUEST_KERNEL_MAKE_ENV) $(BR2_MAKE) $(GUEST_KERNEL_MAKE_FLAGS) -C $(@D) olddefconfig
endef

# Firecracker boots the uncompressed vmlinux (PVH entry). Nothing is built
# as a module.
define GUEST_KERNEL_BUILD_CMDS
	$(GUEST_KERNEL_MAKE_ENV) $(BR2_MAKE) $(GUEST_KERNEL_MAKE_FLAGS) -C $(@D) vmlinux
endef

# Stripped: the Host root is a tmpfs, so every byte of the file costs Host
# RAM for as long as the Host runs. strip keeps the ELF notes that the PVH
# entry needs. Mode 0644: nothing runs it on the Host, Firecracker reads it.
# The name has no version, so the code that starts a VM needs no change
# when the kernel's point release changes.
define GUEST_KERNEL_INSTALL_TARGET_CMDS
	$(TARGET_CROSS)strip -o $(@D)/vmlinux.stripped $(@D)/vmlinux
	$(INSTALL) -D -m 0644 $(@D)/vmlinux.stripped $(TARGET_DIR)/usr/lib/fenice/guest/vmlinux
endef

$(eval $(generic-package))

# Buildroot reruns a configure step only when its stamp is gone. With these
# prerequisites, a changed base config or fragment configures and builds
# the kernel again, as the Host kernel does when one of its fragments
# changes.
$(GUEST_KERNEL_TARGET_CONFIGURE): $(GUEST_KERNEL_BASE_CONFIG) $(GUEST_KERNEL_FRAGMENT)
