################################################################################
#
# fenice-init
#
################################################################################

# The source is this repository. Buildroot copies it with rsync, which never
# deletes, so the Makefile runs fenice-init-dirclean before each build. The
# copy leaves out the build output and the git-ignored *.local.* files, which
# hold facts about one home network.
FENICE_INIT_VERSION = local
FENICE_INIT_SITE = $(BR2_EXTERNAL_FENICE_PATH)/..
FENICE_INIT_SITE_METHOD = local
FENICE_INIT_OVERRIDE_SRCDIR_RSYNC_EXCLUSIONS = --exclude /bin --exclude '*.local.*'
FENICE_INIT_LICENSE = MIT
FENICE_INIT_LICENSE_FILES = LICENSE

FENICE_INIT_GOMOD = github.com/plumarius/fenice
FENICE_INIT_BUILD_TARGETS = cmd/fenice-init
# The Makefile passes FENICE_VERSION and FENICE_COMMIT, like its own -ldflags,
# and FENICE_COMMIT_TIME, the clock floor.
FENICE_INIT_LDFLAGS = \
	-X github.com/plumarius/fenice/internal/version.Version=$(FENICE_VERSION) \
	-X github.com/plumarius/fenice/internal/version.Commit=$(FENICE_COMMIT) \
	-X github.com/plumarius/fenice/internal/version.CommitTime=$(FENICE_COMMIT_TIME)
# Debug builds only (os/configs/debug.fragment): fenice-init runs a getty on
# this port, since there is no other init to run one.
ifeq ($(BR2_TARGET_GENERIC_GETTY),y)
FENICE_INIT_LDFLAGS += -X main.gettyPort=$(call qstrip,$(BR2_TARGET_GENERIC_GETTY_PORT))
endif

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
