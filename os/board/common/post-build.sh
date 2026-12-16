#!/bin/sh
# Runs before the root file system is packed (BR2_ROOTFS_POST_BUILD_SCRIPT,
# set in os/configs/toolchain.fragment). Buildroot's external toolchain
# support always copies glibc's ldd, a shell script, and libnsl. Nothing in
# the image uses them, and a normal image has no scripts (scripts/check-rootfs).
set -eu
rm -f "${TARGET_DIR}/usr/bin/ldd" "${TARGET_DIR}"/lib/libnsl.so.*
