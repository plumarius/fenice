################################################################################
#
# fenice-init
#
################################################################################

# The source is this repository. Buildroot copies it with rsync; the Makefile
# runs fenice-init-rebuild before each build, so the copy is never stale.
FENICE_INIT_VERSION = local
FENICE_INIT_SITE = $(BR2_EXTERNAL_FENICE_PATH)/..
FENICE_INIT_SITE_METHOD = local
FENICE_INIT_LICENSE = MIT
FENICE_INIT_LICENSE_FILES = LICENSE

FENICE_INIT_GOMOD = github.com/plumarius/fenice
FENICE_INIT_BUILD_TARGETS = cmd/fenice-init

# No cgo (ADR 0004), so the program is static. Buildroot builds Go with
# -mod=vendor and no proxy; there is no vendor folder, so build in readonly
# mode: that works offline because fenice-init imports only the standard
# library and packages of this module.
FENICE_INIT_GO_ENV = CGO_ENABLED=0 GOFLAGS=-mod=readonly

# Installed as /init, so Buildroot does not add its own /init script
# (fs/cpio/cpio.mk adds one only when /init is missing).
define FENICE_INIT_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/bin/fenice-init $(TARGET_DIR)/init
endef

$(eval $(golang-package))
