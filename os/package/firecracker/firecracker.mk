################################################################################
#
# firecracker
#
################################################################################

# Firecracker and the jailer come from the release tarball, not from a source
# build. The tarball holds the release build for x86_64-unknown-linux-musl.
# That matters: a debug build, or a build for a target with no JSON in
# resources/seccomp (such as glibc), silently gets
# resources/seccomp/unimplemented.json, an empty default seccomp filter, with
# only a cargo warning (src/firecracker/build.rs, lines 28 to 44, in 1.18.0).
# A source build here would also need a Rust musl toolchain in Buildroot.
# The hash in firecracker.hash pins the whole download. The Seccomp: 2 check
# of #237 catches a wrong build.
FIRECRACKER_VERSION = 1.18.0
FIRECRACKER_SITE = https://github.com/firecracker-microvm/firecracker/releases/download/v$(FIRECRACKER_VERSION)
FIRECRACKER_SOURCE = firecracker-v$(FIRECRACKER_VERSION)-x86_64.tgz
FIRECRACKER_LICENSE = Apache-2.0
FIRECRACKER_LICENSE_FILES = LICENSE

# Only the two programs the Host runs. The tarball also holds seccompiler-bin,
# which only the test of #237 needs, other tools, and debug symbols.
define FIRECRACKER_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/firecracker-v$(FIRECRACKER_VERSION)-x86_64 $(TARGET_DIR)/usr/bin/firecracker
	$(INSTALL) -D -m 0755 $(@D)/jailer-v$(FIRECRACKER_VERSION)-x86_64 $(TARGET_DIR)/usr/bin/jailer
endef

$(eval $(generic-package))
