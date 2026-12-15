# A USB probe stick that writes a Board's kernel config

Date: 2026-12-15. Decisions 2, 4, 23, 27 and 32 in PLAN.md, ADR 0009.

Note: the design was decided on 2026-12-15 and recorded in ADR 0009. It took
every recommendation in section 6. It also decided three things this note
does not cover: the stick is released with every Host image on the same
kernel source, `qemu-test` is generated from a probe in QEMU, and the roles
are found by walking up from each role's device in `/sys` plus a short list
of platform drivers. `PLAN.md` milestone 7b holds the work. This note is the
research as it was written.

A review on the same day changed four of the recommendations below. A module
maps to a set of options, not to exactly one (`libahci` has two), so D3's
"ambiguous mappings fail the build" is replaced by three classes of driver
and an exceptions file. Firmware hashes come from the pinned linux-firmware
package, not from the report (D7). A Board can have several reports (D5).
The uplink rule in section 5.3 misses the Thunderbolt controller, which is a
sibling, not a parent. ADR 0009 has the result.

## Question

fenice's Host image is one EFI-stub Linux 6.18.67 kernel with the initramfs
built in and no loadable modules. Each Board has its own kernel fragment,
`os/board/<board>/linux.config`. People who are not fenice developers must be
able to add a Board for their own machine.

The proposed design:

- A USB stick image, built with Buildroot, boots the same 6.18.67 source with
  almost every driver as a module (config from Debian's 6.18 config plus
  `olddefconfig`), loads drivers with udev coldplug, carries linux-firmware,
  and runs a static Go program, `fenice-probe`.
- `fenice-probe` records devices, drivers, modules, firmware files that were
  really loaded, the CPU and the DMI vendor and product. It runs functional
  checks (KVM with a tiny Firecracker guest, an NVMe read, uplink carrier and
  address, framebuffer console). It writes a versioned JSON hardware report
  with no serial numbers or MAC addresses to the stick's FAT EFI partition.
- On the build machine, `make board-config REPORT=... BOARD=...` turns the
  report into a Board fragment with `streamline_config.pl`
  (`make LSMOD=file localyesconfig`), a modalias lookup for unclaimed devices,
  and `CONFIG_EXTRA_FIRMWARE` for firmware.
- The same stick could also be the Rescue image, and later the installer.

Who has done this before, which facts does the design depend on, and which
decisions does it force?

Kernel facts were checked in the Linux 6.18.67 tree that
`scripts/resolve-kernel-config` extracts on the build machine
(`~/.cache/fenice/kernel-config/linux-6.18.67`). Buildroot facts were checked
in the Buildroot 2026.11 tarball that the Makefile pins. kmod facts were
checked in kmod 34.3, the version Buildroot 2026.11 ships. Two experiments in
section 3 ran on the build machine; their inputs are described there. Repo
dates were read on 2026-12-15 with the GitHub API.

## Summary

The design is sound, and most of its pieces exist upstream. Six findings
change the design:

1. **`localyesconfig` alone does not give a Board fragment.** It keeps every
   `=y` line of its base config unchanged and only turns kept `=m` lines
   into `=y`. On a Debian base that leaves about 1,958 `=y` options. What we
   want is the difference: the symbols that went from `m` to `y`. In the
   experiment in section 3, that difference was 60 symbols.
2. **The difference must be checked against fenice's own base.** Applied to
   the resolved `qemu-test` config, 11 of the 60 symbols were dropped by
   `olddefconfig`. Two were real drivers (`DELL_LAPTOP`, `DELL_WMI`), lost
   because a menu gate (`X86_PLATFORM_DRIVERS_DELL`) is `y` in Debian and not
   set in fenice's base. The other 9 were helper symbols with no prompt,
   which do not matter. So generate needs a fixed-point loop that adds
   missing gates, and a check that only requires the "direct" symbols.
3. **`streamline_config.pl` over-includes.** It treats `||` like `&&`. With
   `kvm` loaded it turned on `KVM_AMD`, because `KVM_X86` has
   `default ... if (KVM_INTEL != n || KVM_AMD != n)`. `os/kernel/rules.txt`
   already forbids `KVM_AMD`, so the existing config check catches it. That
   check is the safety net generate needs.
4. **Firmware does not need `CONFIG_EXTRA_FIRMWARE`.** A built-in driver that
   asks for firmware waits for the built-in initramfs to be unpacked
   (`wait_for_initramfs()`), so files in the Host image's `/lib/firmware`
   work for built-in drivers. `EXTRA_FIRMWARE` is still right for the CPU
   microcode (decision 27). The probe can see which files were really loaded
   with `CONFIG_FW_LOADER_DEBUG` (Debian has it on) and the boot parameter
   `firmware_class.dyndbg=+p`: the kernel then logs
   `Loaded FW: <name>, sha256: <hash>` for each file.
5. **The probe must also record what lsmod never shows.** Bool-only drivers
   (`intel_pstate`), filesystems, netfilter and other features loaded on
   use. These are not Board facts: KVM, cgroups, XFS and nftables belong in
   fenice's common fragments. The Board fragment is only for hardware.
6. **Do not copy hw-probe's privacy method.** hw-probe hashes serials and MACs
   with a salt that is written in its public source, so anyone can test a
   guessed serial. Our report should leave such fields out, not hash them.

Two facts about today's repo came up on the way:

- The resolved `qemu-test` config (made by `resolve-kernel-config` on
  2026-12-14) has `CONFIG_MODULES=y` and 12 options set to `=m` (netfilter
  log and target modules, `X86_PKG_TEMP_THERMAL`, `EFIVAR_FS`).
  `rules.txt` does not forbid modules yet. If the Host is "built in only",
  a rule `# CONFIG_MODULES is not set` is missing.
- Debian stopped its 6.18 branch at `6.18.15-1` (2026-02-27); Debian is on
  7.3 now. A Debian 6.18 config is still a fine probe base, but it will not
  get updates.

The decisions this design forces are in section 6, each with a
recommendation.

## 1. Prior art

| Project | What it does | Last activity | Reusable | Gap versus our design |
|---|---|---|---|---|
| `streamline_config.pl` (`localmodconfig`, `localyesconfig`) | Turns off `=m` options for modules not in an lsmod list; `localyesconfig` turns kept ones into `=y` | In the 6.18.67 tree | The module to symbol map and the dependency walk | Keeps all `=y` of the base; over-includes on `||`; misses non-module features (section 3) |
| kergen (nichoski/kergen) | Reads `/sys`, maps modalias to modules with `modules.alias`, then to Kconfig symbols, resolves dependencies | Last commit 2019-09-22; Apache-2.0 | The idea of a dependency solver (`depgen`) | Python, unmaintained, PCI/USB/SCSI only |
| dywisor/kernelconfig with `hwcollect.sh` | `hwcollect.sh` collects driver names and modalias strings on a small target as JSON; the desktop maps them to symbols | Last commit 2016-08-23; GPL-2.0 | The split "collect on the target, generate on the build machine" is the same as ours | Unmaintained; Python; no functional checks |
| Gentoo genkernel | Builds a generic, "large modular kernel" and loads module groups at boot | 4.3.18 in Gentoo | Nothing for detection | It does not detect hardware |
| NixOS `nixos-generate-config` | Writes `hardware-configuration.nix`; picks initrd modules by PCI class and USB interface class from each device's `driver/module` link | Changed 2026-10-21 | Selecting by device class, reading `driver/module` | Chooses modules, not Kconfig |
| linux-hardware.org `hw-probe` | Collects logs and device lists, rates devices "works", "detected", "failed", uploads | Last commit 2026-08-14, last release 1.6 (2021) | Status vocabulary; a list of private fields to remove | Its hashing of serials is not private (section 5.8) |
| Debian initramfs-tools `MODULES=dep` | Walks from the root block device up through every parent in `/sys`, adds each parent's modalias and `driver/module` | Tag v0.148.4, 2026-05-07 | The walk to parents, for the uplink and the data disk | Builds an initramfs, not Kconfig |
| dracut hostonly | Keeps only modules whose aliases match a modalias under `/sys/devices` | Release 113, 2026-11-21 | Same modalias idea | Same gap |
| Talos Linux | One kernel with modules (629 `=m` in `config-amd64`); firmware and extra drivers come as signed system extensions picked per machine | Kernel config changed 2026-12-14 | Firmware per machine instead of per kernel | Ships a broad kernel |
| Flatcar | Broad kernel with modules; firmware set is computed from `MODULE_FIRMWARE` of every built module, and the build fails if a file is missing | Ebuild for linux-firmware 20261019 | Use this rule to shrink the stick's firmware | Broad kernel, no per-machine config |
| Bottlerocket | Base config from Amazon Linux, plus Bottlerocket fragments with `merge_config.sh`; the full resolved configs are checked in and checked for drift (`make full-config`) | 2026-12-15 | Checking in resolved output and diffing it in CI | The 6.18 kernel has no bare-metal variant |
| ChromeOS | `chromeos/config/chromeos/base.config`, an x86_64 `common.config` and a few flavour configs (one broad generic flavour) | chromeos-6.12 branch | Nothing new | Broad kernel per architecture |
| LinuxBoot Heads | 75 board folders, 35 kernel configs (several boards share one), stored as `savedefconfig` output; `BOARDS_AND_TESTERS.md` names a tester per board | 2026-12-11 | The tester-per-board model and minimal defconfig files | Configs are written by hand |
| u-root | Go userland and initramfs builder | v0.16.0, 2026-02-27 | Nothing needed: fenice already has a Go init | Not a hardware tool |
| linuxboot/mainboards | Per-board LinuxBoot builds | Archived (2022-12-09) | Nothing | Archived |

What we learn:

- Nobody ships "probe, then generate a minimal built-in config" as a
  maintained tool. The two that tried (kergen and kernelconfig) stopped in
  2019 and 2016.
- Immutable OSes (Talos, Flatcar, Bottlerocket, ChromeOS) all ship a broad
  kernel and handle per-machine differences with firmware or extensions. Our
  per-Board kernel is the unusual choice. The probe is what makes it
  practical.
- Heads is the closest match to "small kernels for named machines that the
  community adds". Its answer to "who keeps a board working" is a named
  tester per board.

## 2. Mapping module names to Kconfig symbols (B1)

### No build output has the mapping

Kbuild writes these files ([kbuild.rst lines 9 to 29][kbuild]):

- `modules.order`: the modules in Makefile order, used by modprobe.
- `modules.builtin`: the built-in modules, so modprobe does not fail on
  them.
- `modules.builtin.modinfo`: the modinfo of built-in modules, each field
  prefixed with the module name.
- `modules.builtin.ranges`: address ranges of built-in modules
  (`CONFIG_BUILTIN_MODULE_RANGES`, [lib/Kconfig.debug line 585][kdebug]).

None of them names a Kconfig symbol. `modules.builtin` is made from the
`file=` field in `modules.builtin.modinfo` ([scripts/Makefile.vmlinux lines
109 to 124][mkvmlinux]). That field comes from `MODULE_FILE`, which
`MODULE_LICENSE` expands to only in built-in code ([include/linux/module.h
lines 183 to 190 and 236][moduleh]). modpost refuses a module with no
`MODULE_LICENSE` ([scripts/mod/modpost.c line 1595][modpost]). So every
driver that can be a module is listed in `modules.builtin` once it is built
in.

That gives us a reliable **check after the fact**: build the Board kernel,
then require that every module name in the report appears in its
`modules.builtin`. Example line format:

```
kernel/drivers/net/usb/r8152.ko
```

### The mapping itself comes from Makefiles

`streamline_config.pl` finds every `Makefile` and `Kbuild` file
([line 139][scp139]) and reads lines of the form
`obj-$(CONFIG_X) += name.o` ([line 322][scp322]). It replaces `-` with `_`
in the object name and keys the map by the name alone. The module name
always equals the `obj-m` object name, also for modules made of several
objects. Examples from 6.18.67:

```
# drivers/base/firmware_loader/Makefile
obj-$(CONFIG_FW_LOADER)	+= firmware_class.o
firmware_class-objs := main.o

# drivers/thunderbolt/Makefile: module "thunderbolt", symbol USB4
# arch/x86/kvm/Makefile, lines 35 to 37
obj-$(CONFIG_KVM_X86)	+= kvm.o
obj-$(CONFIG_KVM_INTEL)	+= kvm-intel.o
obj-$(CONFIG_KVM_AMD)	+= kvm-amd.o
```

Known limits, all checked in the tree:

- **Name only, all architectures.** `kvm` matched 12 entries in the debug run,
  including `KVM_BOOK3S_64` and `KVM_E500MC` from powerpc. These do no harm,
  because the script only keeps symbols that are set in `.config`, but two
  modules with the same name in different folders are merged.
- **Modules with no symbol.** Some Makefiles use `obj-m` directly, for
  example `drivers/usb/cdns3/Makefile` (`obj-m += cdns3.o`) and the
  `brcmfmac-wcc`, `brcmfmac-cyw` and `brcmfmac-bca` vendor modules. The
  script prints `<module> config not found!!` for these ([line 418][scp400]).
- **Computed object lists.** 14 Makefile lines outside `tools/` use
  `obj-$(subst m,y,$(CONFIG_X))` or `obj-$(if ...)`, for example
  `drivers/mmc/Makefile` line 7. The regex still finds the symbol in most of
  them, but this is luck, not design.
- **`ifdef` and `ifeq` blocks** in Makefiles are ignored.

### Better: build the map once, from the stick's own build

The stick kernel is built by us, from the same pinned tree. At stick build
time we know, for each module, its path (from `modules.order`, for example
`drivers/net/usb/r8152.o`) and its symbol value (from `.config`). So the stick
build can write a map and **validate** each entry: the entry
`r8152 -> CONFIG_USB_RTL8152` is accepted only if that Makefile line exists
in that folder and `CONFIG_USB_RTL8152=m` in the stick's `.config`. Modules
with zero or two candidates fail the stick build, not a user's generate run.
The map ships on the stick and in the release, and the report records the
map's SHA-256.

### Built-in drivers still show their module name, on some buses

For a built-in driver, the driver core creates `/sys/module/<name>` and a
`module` link only when the driver sets `mod_name`
([drivers/base/module.c, `module_add_driver()`][basemodule]). PCI, USB and HID
set it ([pci-driver.c line 1468][pcidrv], [usb/core/driver.c line
1078][usbdrv], [hid-core.c line 3140][hidcore]). Platform, ACPI and WMI do
not. So the probe kernel may build in PCI and USB drivers (for example the
USB storage path it boots from) and still see their names, but platform
drivers must stay modules on the stick.

## 3. Two experiments with `localyesconfig`

### Input

- Probe base: Debian's `debian/config/config`, `kernelarch-x86/config` and
  `amd64/config` at tag `debian/6.18.15-1`, concatenated in that order, then
  `olddefconfig` against 6.18.67 with `x86_64-linux-gnu-` (the same cross
  compiler `resolve-kernel-config` uses).
- Result: 4,065 options `=m` and 2,742 `=y`.
- A **made-up** lsmod list for a Precision 5540. It is not from the real
  laptop:

```
nvme nvme_core xhci_pci xhci_hcd thunderbolt r8152 i915 iTCO_wdt
intel_pmc_core mei_me dell_laptop dell_wmi kvm_intel kvm coretemp
x86_pkg_temp_thermal aesni_intel efivarfs
```

### Experiment 1: what `localyesconfig` gives

```
$ make O=/tmp/deb/yes ARCH=x86_64 CROSS_COMPILE=x86_64-linux-gnu- \
       LSMOD=/tmp/deb/lsmod.txt localyesconfig < /dev/null
before: m=4065 y=2742
after:  m=3    y=1958
```

What happened, with the code that does it:

- Every `=y` line of the base is printed unchanged, and only `=m` lines are
  changed ([streamline_config.pl lines 675 to 693][scp675]). The `=y` count
  fell from 2,742 to 1,958 mostly because `=y` options that depend on removed
  modules lost their parent.
- 60 symbols went from `m` to `y`. These are the Board's real content.
- `CONFIG_IKCONFIG=m` was added, because the script turns `IKCONFIG` on "at
  least as a module" when it is off ([lines 629 to 638][scp629]). A Host
  with no modules does not want it.
- Two `WATCHDOG_PRETIMEOUT_GOV_*` options stayed `=m`.
- `thunderbolt` became `CONFIG_USB4=y`: the module name and the symbol name
  differ, and the Makefile map handles it.
- `KVM_AMD` became `y`. The debug log (`LOCALMODCONFIG_DEBUG=1`) says
  `CONFIG_KVM_AMD selected by depend KVM_X86`. The script adds every name in
  a dependency and ignores `&&`, `||` and `!` on purpose
  ([comment at lines 441 to 447][scp441]).
- Filesystems (`EXT4_FS`, `XFS_FS`, `VFAT_FS`), `NF_TABLES` and `TUN` were
  turned off: they were not loaded. HID and USB storage became invisible.
- `localyesconfig` runs `conf --oldconfig`, not `olddefconfig`
  ([scripts/kconfig/Makefile lines 58 to 70][kcmake]). It asked about NEW
  symbols and read end of file from `/dev/null`. Generate must run it
  non-interactively (`yes "" |` as the kernel guide does, or follow it with
  `olddefconfig`).
- Run by hand, the script needs `SRCARCH=x86` in the environment, or it
  fails on `arch//Kconfig.debug` (line 171 expands `$(SRCARCH)`); `make` sets
  it.

### Experiment 2: the difference applied to fenice's base

The 60 `m -> y` symbols were merged onto the resolved `qemu-test` config with
`merge_config.sh -m`, then `olddefconfig`:

```
requested 60, dropped 11
dropped: CONFIG_CEC_CORE=y            (no prompt, selected by Debian-only options)
dropped: CONFIG_CRYPTO_HKDF=y         (no prompt)
dropped: CONFIG_DCDBAS=y              (Dell, gate missing)
dropped: CONFIG_DELL_LAPTOP=y         (Dell, gate missing)
dropped: CONFIG_DELL_SMBIOS=y         (Dell, gate missing)
dropped: CONFIG_DELL_WMI_DESCRIPTOR=y (Dell, gate missing)
dropped: CONFIG_DELL_WMI=y            (Dell, gate missing)
dropped: CONFIG_DRM_CLIENT_LIB=y      (no prompt)
dropped: CONFIG_NVME_AUTH=y           (no prompt)
dropped: CONFIG_NVME_KEYRING=y        (no prompt)
dropped: CONFIG_WATCHDOG_PRETIMEOUT_DEFAULT_GOV_PANIC=y
```

The Dell drivers need `CONFIG_X86_PLATFORM_DRIVERS_DELL=y`. It is `y` in the
Debian base and not set in fenice's base, so it never appeared in the
difference. With that one line added, every Dell driver stayed and only the
6 helper symbols with no prompt were still dropped.

Lessons for generate:

1. The fragment should hold only symbols with a prompt. Helper symbols are
   chosen by `select` and need no line.
2. Generate needs a loop: merge, `olddefconfig`, and for each requested
   symbol that did not survive, add the names in its `depends on` that are
   `y` in the probe config and not set in the result. Repeat until nothing
   changes, or stop and name the symbol.
3. `scripts/check-kernel-config` already requires every fragment line in the
   final config, and `rules.txt` forbids `KVM_AMD`. With a clean fragment,
   the existing check catches both a dropped driver and an over-included one.
4. Kconfiglib (last push 2023-09-22) is not a safe solver here: 6.18 added a
   new Kconfig keyword, `transitional`, already used in `arch/Kconfig`
   ([kconfig-language.rst line 235][kclang]). Use the kernel's own
   `scripts/kconfig`.

The probe-config alternative "fenice's base plus only Debian's `=m` lines"
was tried too. It loses 1,144 of Debian's 4,065 modules (92 `SND_SOC_*`, 61
`NETFILTER_XT_*`, and the Dell drivers), because their bool menu gates are
`y` in Debian and not set in fenice's base. So the probe config should be
Debian's whole config, not an overlay.

## 4. Firmware (B2)

### What the loader does in 6.18.67

- Lookup order: built-in firmware, the firmware cache, the filesystem, the
  platform fallback, then the sysfs fallback
  ([lookup-order.rst][lookuporder]).
- Filesystem paths: `/lib/firmware/updates/<release>`,
  `/lib/firmware/updates`, `/lib/firmware/<release>`, `/lib/firmware`, plus
  the `firmware_class.path` parameter ([main.c lines 472 to 477][fwmain472]).
- Before the filesystem lookup, the loader calls `wait_for_initramfs()`
  ([main.c line 513][fwmain513]). That function waits for the asynchronous
  unpack of the initramfs, which starts at `rootfs_initcall`, before device
  initcalls ([init/initramfs.c lines 766 to 791][initramfs766]). So a
  built-in driver that requests firmware during boot finds files in the
  built-in initramfs. `initramfs_async=0` makes the unpack finish before
  device initcalls ([kernel-parameters.txt line 2417][kp2417]).
- Compressed files (`.zst`, `.xz`) are tried only after the plain name
  fails, and only with `FW_LOADER_COMPRESS_*`. Compression never applies to
  `EXTRA_FIRMWARE` ([firmware_loader/Kconfig lines 182 to 191][fwkconfig]).

### Seeing which files were really loaded

`CONFIG_FW_LOADER_DEBUG` ("Log filenames and checksums for loaded firmware",
default `FW_LOADER`, needs `DYNAMIC_DEBUG`) ([Kconfig lines 28 to
36][fwkconfig]) makes every successful request log one `dev_dbg` line
([main.c lines 808 to 818 and 919][fwmain808]):

```
r8152 2-1:1.0: Loaded FW: rtl_nic/rtl8153a-3.fw, sha256: 5c1f...
```

The line names the device and the driver, so the report can tie each file to
a device. The Debian-derived probe config has `FW_LOADER_DEBUG=y` and
`DYNAMIC_DEBUG=y`. `dev_dbg` is off by default, so the stick's command line
needs:

```
firmware_class.dyndbg=+p
```

`firmware_class` is the module name of the loader
(`obj-$(CONFIG_FW_LOADER) += firmware_class.o`). `<module>.dyndbg` works for
built-in code and is applied again when a module loads
([dynamic-debug-howto.rst lines 239 to 259][dyndbg]). This also covers
built-in firmware (`using built-in <name>` at [main.c line 758][fwmain758])
and async requests, which all pass through `_request_firmware()`.

Uevents are not a good source: a uevent is sent only by the sysfs fallback,
after a direct load failed ([lookup-order.rst][lookuporder]). The
`MODULE_FIRMWARE` list is not a good source either: it lists every file a
driver might load. Two examples from 6.18.67:

- `r8152` declares 7 files ([r8152.c lines 9598 to 9604][r8152]); the
  Precision 5540's adapter needs one, `rtl_nic/rtl8153a-3.fw`.
- `i915` declares 17 DMC files in `intel_dmc.c` alone, plus GuC and HuC
  files. On Coffee Lake (the i7-9850H) the driver turns GuC and HuC off
  before Gen12 ([intel_uc.c lines 33 to 37][intelc]), so only the DMC file
  `i915/kbl_dmc_ver1_04.bin` is needed ([intel_dmc.c lines 173 to
  175][inteldmc]).

### `EXTRA_FIRMWARE` or the initramfs

`EXTRA_FIRMWARE` puts each file in `.rodata` with `.incbin`
([builtin/Makefile][fwbuiltin]). No size limit is written in Kconfig or the
Makefile; the limit is what the firmware and RAM accept (not tested). Its
directory, `EXTRA_FIRMWARE_DIR`, defaults to the build host's
`/lib/firmware` ([Kconfig lines 86 to 89][fwkconfig]). Buildroot does not
set it: `linux.mk` only makes `linux-firmware` and `intel-microcode` build
before the kernel ([linux.mk lines 77 to 82][brlinux77]). Both packages also
install their files into `BINARIES_DIR` (`LINUX_FIRMWARE_INSTALL_IMAGES =
YES`, `INTEL_MICROCODE_INSTALL_IMAGES = YES`), and `linux.mk` exports
`BR_BINARIES_DIR` to the kernel build ([lines 67 to 69][brlinux67]) and uses
it in a Kconfig string itself (`CONFIG_INITRAMFS_SOURCE`, [line
420][brlinux420]). So this fragment line should work, but it is not tested:

```
CONFIG_EXTRA_FIRMWARE_DIR="${BR_BINARIES_DIR}"
```

The kernel's own guide lists the costs of built-in firmware: license terms,
a kernel rebuild for each firmware update, and large files
([built-in-fw.rst][builtinfw]).

Because our initramfs is already inside the EFI file, putting device firmware
in `/lib/firmware` of the initramfs costs nothing extra and keeps the files
separate from the kernel. One condition: fenice-init copies the initramfs to
tmpfs and switches root (decision 3). `/lib/firmware` must be in the new root,
because the USB adapter that "returns as a new interface" (PLAN section 8)
loads its firmware again at that time.

Real sizes, from the linux-firmware 20261019 tarball (the version Buildroot
2026.11 pins):

```
-rw-rw-r-- 8840 linux-firmware-20261019/i915/kbl_dmc_ver1_04.bin
-rw-rw-r-- 1440 linux-firmware-20261019/rtl_nic/rtl8153a-3.fw
```

Buildroot's `linux-firmware` options are coarse. `RTL_815X` installs 7 files
([linux-firmware.mk lines 774 to 784][brlf]); `I915` installs the whole
`i915` folder, 28.3 MB unpacked, for 8.8 KB that the laptop uses.

## 5. Other facts the design depends on

### 5.3 Drivers that are not "devices with a modalias" (B3)

Many of them still load through a modalias, just not one on a bus device:

- **CPU feature drivers** use `MODULE_DEVICE_TABLE(x86cpu, ...)`: `coretemp`,
  `x86_pkg_temp_thermal`, `aesni_intel`, `kvm_intel` (`vmx.c` line 89),
  `intel_pmc_core`, `intel_pstate` (line 2742). The CPU device has a
  `modalias` file of the form `cpu:type:...:feature:...`
  ([drivers/base/cpu.c lines 342 to 350 and 493][cpuc]). Coldplug loads
  them.
- **DMI-matched platform drivers**: `dell-laptop` uses
  `MODULE_DEVICE_TABLE(dmi, ...)` ([dell-laptop.c line 168][delllaptop]);
  `/sys/class/dmi/id/modalias` matches it.
- **WMI drivers**: `dell-wmi` uses `MODULE_DEVICE_TABLE(wmi, ...)`
  ([dell-wmi-base.c line 883][dellwmi]).
- **ACPI devices** have `acpi:<HID>:` modaliases; `intel_pmc_core` also has an
  ACPI table ([core.c line 2035][pmccore]).

What lsmod (and so `localyesconfig`) never shows:

- **Bool-only drivers**, such as `X86_INTEL_PSTATE` ("bool",
  [Kconfig.x86 lines 6 to 9][pstate]). The probe should read the driver in
  use instead: `/sys/devices/system/cpu/cpufreq/policy0/scaling_driver`
  ([cpufreq.rst line 309][cpufreqrst]) and `cpuidle/current_driver`
  ([cpuidle.rst line 182][cpuidlerst]). On fenice's base both are already on
  (`CONFIG_X86_INTEL_PSTATE=y` in the resolved `qemu-test` config).
- **Features loaded on use**: filesystems load as `fs-<name>`
  ([fs/filesystems.c line 284][fsc], `MODULE_ALIAS_FS("xfs")` in
  [xfs_super.c line 2310][xfs]); nftables loads by netlink subsystem alias
  ([nf_tables_api.c line 12272][nft]). These are not hardware and belong in
  fenice's common fragments (`kvm.config`, `cgroups.config`, and later
  `net.config` and `storage.config`).
- **Watchdog**: the probe should record `/sys/class/watchdog/watchdog0/identity`
  ([watchdog_dev.c line 569][wdt]), because the watchdog matters to
  decision 20 even if nothing opens it during the probe.
- **Crypto**: `/proc/crypto` prints each algorithm's `module`
  ([crypto/proc.c line 43][cryptoproc]). Accelerated crypto is not needed by
  the Host today; record it, do not generate from it.

Device walk: like initramfs-tools ([hook-functions lines 385 to 407][itools]),
the probe should walk from the uplink's `/sys/class/net/<if>/device` and the
data disk up through every parent, and mark each driver on that path as
required. For the 5540 that path is `r8152 -> usb -> xhci_hcd -> PCIe port
-> thunderbolt`.

### 5.4 Debian's 6.18 config and sizes (B4)

- Repository: `salsa.debian.org/kernel-team/linux`. The x86-64 config is
  three files: `debian/config/config`, `debian/config/kernelarch-x86/config`
  and `debian/config/amd64/config`; flavours (`cloud-amd64`, `rt-amd64`) add
  more files listed in `debian/config/amd64/defines.toml`.
- Last 6.18 tags: `debian/6.18.15-1` (branch `debian/6.18/forky`,
  2026-02-27) and `debian/6.18.15-1_bpo13+1` (2026-03-12). Newest tags today:
  `debian/7.3.9-1`.
- License: `debian/*` is GPL-2 ([debian/copyright][debcopy]).
- `olddefconfig` against 6.18.67 works with no errors. It gives 4,065 `=m`.
  110 of Debian's `=m` lines change: 86 are symbols not visible on x86_64,
  22 became `y` because a built-in option selects them, 2 became `n`.
  Debian has `enable_rust = true`; with our toolchain `CONFIG_RUST` goes
  off, which drops Rust-only drivers. `DEBUG_INFO_BTF=y` needs `pahole`
  (`BR2_LINUX_KERNEL_NEEDS_HOST_PAHOLE`); the stick does not need BTF and
  should turn it off.
- Debian's module signing lines (`SYSTEM_TRUSTED_KEYS`, `MODULE_SIG_*`)
  survive. The stick config should turn signing off or use a throwaway key.
- Debian's `linux-image-6.18.15+deb13-amd64` is 163,498.2 kB to download and
  166,232.0 kB installed ([packages.debian.org][debpkg]); Debian compresses
  its modules with xz (`MODULE_COMPRESS_XZ=y` survives in our config).
- linux-firmware 20261019: the tarball is 642 MiB
  (672,694,092 bytes); unpacked it is 2,089,210,093 bytes. The largest
  folders are `qcom` (599 MB), `intel` (406 MB), `nvidia` (161 MB),
  `netronome` (147 MB) and `amdgpu` (116 MB). Measured on the build machine
  from `cdn.kernel.org`.

So a stick with all modules and all firmware is about 2.3 GB unpacked. With
Flatcar's rule (only files named by a built module's `MODULE_FIRMWARE`) and
the loader's `.xz` or `.zst` support, it is much smaller; this was not
measured.

### 5.5 Buildroot (B5)

- **Modules**: if `.config` has `CONFIG_MODULES=y`, `linux.mk` runs
  `modules_install` and later `depmod -a` in a target-finalize hook
  ([linux.mk lines 600 to 625][brlinux600]).
- **Coldplug**: three choices in `system/Config.in`: devtmpfs only,
  devtmpfs + mdev, devtmpfs + eudev. eudev's `S10udevd` runs
  `udevadm trigger --type=subsystems --action=add`, then
  `--type=devices`, then `udevadm settle`. BusyBox's `S10mdev` does one pass:
  `find /sys/ -name modalias ... | xargs -0 modprobe -abq`. One pass misses
  devices that appear only after their bus driver loads (USB devices after
  `xhci_pci`). Buildroot ships eudev 3.2.15; upstream released 3.3.2 on
  2026-12-07.
- **Firmware**: `linux-firmware` 20261019 with 143 options; files are
  installed to `TARGET_DIR/lib/firmware` and `BINARIES_DIR`, with the
  `WHENCE` symlinks recreated ([linux-firmware.mk][brlf]).
- **Images**: genimage 20. `board/pc/genimage-efi.cfg` is an example of a GPT
  disk with a 16 MB `vfat` ESP holding `EFI/` and `bzImage`, plus a root
  partition. Buildroot 2026.11 also has `erofs` and `squashfs` root images.
- **Two configs from one kernel source**: already the repo's model. Each
  defconfig pins `BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.18.67"` and
  `os/patches/linux/6.18.67/linux.hash`, and each Board builds in its own
  `O=` folder (`BR_OUT := $(BR_CACHE)/output/$(BOARD)`). The stick uses
  `BR2_LINUX_KERNEL_USE_CUSTOM_CONFIG` with
  `BR2_LINUX_KERNEL_CUSTOM_CONFIG_FILE`, which accepts a full `.config`
  ([linux/Config.in lines 230 to 249][brconfigin]).
- **Fragments**: `BR2_LINUX_KERNEL_CONFIG_FRAGMENT_FILES` merges with
  `merge_config.sh -m`, then `olddefconfig` ([pkg-kconfig.mk][brpkgk]).
  `make linux-diff-config` prints the difference between the current config
  and the configured one, "useful to identify the configuration changes
  that may have to be propagated to configuration fragments"
  ([adding-packages-kconfig.adoc][brkconfigdoc]). `linux-update-defconfig`
  does not work when fragments are set. There is no Buildroot facility for
  "one fragment per board" beyond listing files in each defconfig, which
  the repo already does.

### 5.6 Booting the stick (B6)

- Removable media boot path for x86-64: `\EFI\BOOT\BOOTX64.EFI`
  (`EFI_REMOVABLE_MEDIA_FILE_NAME_X64` in EDK2's
  [MdePkg/Include/Uefi/UefiSpec.h][edk2], the reference implementation of
  the UEFI spec). I could not read the spec text itself: `uefi.org/specs`
  returned an anti-bot page.
- The stick needs no boot loader: `post-image.sh` already copies `bzImage`
  to an `.efi` file, and genimage can place it at `EFI/BOOT/BOOTX64.EFI`.
- Dell 5540: the one-time boot menu is F12 and lists "Removable Drive (if
  available)" ([Dell manual, one-time boot menu][dellf12]). System Setup has
  "Secure Boot" and "Expert Key Management", which lets the user edit PK,
  KEK, db and dbx ([Dell manual, system setup options][dellsetup]). The same
  page lists "Boot List Option: Legacy" and "Secure Boot: Disabled" as
  defaults, which does not match PLAN section 8 ("Secure Boot on"); the page
  looks copied from an older model, so do not trust its defaults.
- Secure Boot: an unsigned EFI file does not start when Secure Boot is on.
  The usual way around it is shim: shim tries `LoadImage()`, and when Secure
  Boot refuses the next file, checks it against its own built-in certificate
  ([rhboot/shim README][shim]). Getting our own shim signed means a public
  review ([rhboot/shim-review][shimreview]). That README also says that
  since 27 June 2026 shims are signed only with the "Microsoft UEFI CA 2023".
  Whether a 2019 Dell firmware trusts that CA was not checked. Decision 23
  already keeps Secure Boot off until milestone 10.

### 5.7 Firecracker as the KVM check (B7)

- `/dev/kvm` check: `KVM_GET_API_VERSION` returns 12
  ([Documentation/virt/kvm/api.rst line 132][kvmapi]).
- Firecracker's CI publishes guest kernels and root filesystems in the public
  bucket `s3://spec.ccfc.min`, under `firecracker-ci/<version>/<arch>/`; the
  v1.18.0 getting-started guide downloads the newest ones
  ([getting-started.md lines 94 to 145][fcgs]). On 2026-12-15 the newest
  prefix was `firecracker-ci/v1.15/`, with `vmlinux-5.10.245`,
  `vmlinux-6.1.155`, `ubuntu-24.04.squashfs` (108 MB) and
  `initramfs.cpio` (2,194,944 bytes), all dated 2025-12-18. There was no
  6.18 guest kernel and no v1.16 to v1.18 prefix.
- The v1.18.0 tag has `resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config`,
  and `resources/rebuild.sh` builds that `initramfs.cpio`: a static BusyBox
  as `/bin/sh` and an init that mounts `/dev`, `/proc`, `/sys` and writes
  `123` to MMIO address `0xc0000000` ([rebuild.sh lines 61 to 93][fcrebuild]).
- That write hits Firecracker's boot timer device, enabled with
  `--boot-timer` ([main.rs line 247][fcmain]), which logs
  `Guest-boot-time = ... us` ([boot_timer.rs][fcboot]).

So the stick does not need a downloaded guest. PLAN already ships a guest
kernel built from Firecracker's 6.18 CI config (milestone 2). The stick can
carry that `vmlinux` and a tiny initramfs whose init writes the boot-timer
value and powers off, and the probe passes the check when Firecracker logs
`Guest-boot-time`. Run it with `--no-api --config-file` ([main.rs lines 201
to 217][fcmain]).

### 5.8 Privacy (B8)

Identifying fields the probe must never copy, all checked in 6.18.67:

| Source | Field | Note |
|---|---|---|
| DMI | `product_serial`, `product_uuid`, `board_serial`, `chassis_serial` | Mode 0400 ([dmi-id.c lines 49 to 61][dmiid]); Dell's Service Tag is usually the product serial (not checked in a Dell document) |
| DMI | `board_asset_tag`, `chassis_asset_tag` | Mode **0444**, readable by anyone, and can hold a company asset number |
| DMI | `modalias` | Safe: vendor, product, BIOS version and date, SKU; no serial, UUID or asset tag ([dmi-id.c `get_modalias()`][dmiid]) |
| Network | `/sys/class/net/*/address` | MAC address ([net-sysfs.c lines 260 to 276][netsysfs]) |
| USB | `/sys/bus/usb/devices/*/serial` | ([usb sysfs.c line 143][usbsysfs]) |
| NVMe | `serial`, `wwid`, `nguid`, `eui` | ([nvme sysfs.c lines 132 to 163 and 375][nvmesysfs]) |
| Thunderbolt | `unique_id` | A UUID per device ([switch.c line 2210][tbswitch]) |
| PCI | Device Serial Number capability | In config space, read with `pci_get_dsn()` ([pci.c lines 562 to 573][pcidsn]) |
| EDID | `serial_number` (bytes 12 to 15) and the `0xff` descriptor | ([drm_edid.h lines 188 and 286][edid]) |
| Kernel log | USB `SerialNumber:` lines, the `DMI:` line | ([hub.c lines 2423 to 2429][hub], [dmi_scan.c line 637][dmiscan]) |
| ACPI tables | Raw tables under `/sys/firmware/acpi/tables` (mode 0400) | Do not dump them; for example the `MSDM` table carries Windows licensing data (not checked in a primary source) |

hw-probe "decorates" private data before upload. Its README says it uploads
"32-byte prefix of salted SHA512 hash of MAC addresses and serial numbers"
([README, Privacy][hwprobe]). The salt is a constant in the public source,
`my $SALT_CLIENT = "GN-4w?T]>r3FS/*_";` ([hw-probe.pl line 2190][hwprobepl]).
A Dell Service Tag has 7 characters, so anyone with a guess can compute the
same hash. Rule for fenice: **leave the field out**. The report keeps only
modalias strings (which carry no serials), driver and module names, firmware
file names and hashes, and DMI vendor, product, SKU and BIOS version.

## 6. Decisions this design forces

| # | Decision | Options | Recommendation |
|---|---|---|---|
| D1 | Report schema and versioning | (a) free JSON; (b) JSON with `"schema": "fenice.hwreport"` and an integer `"version"`, a Go type, and a JSON Schema file; (c) protobuf, like the API | (b). Add fields without changing the version; bump it only when meaning changes, and generate refuses a version it does not know. Record the stick's build version and the SHA-256 of its module map |
| D2 | Probe kernel config | (a) Debian 6.18.15 config + `olddefconfig` + a small fenice fragment; (b) fenice base + Debian's `=m` lines (loses 1,144 modules); (c) `allmodconfig` (turns on test and debug code, not a real distro set) | (a). Check in the full resolved config as `os/board/probe/linux.config`, made by a script from a pinned Debian tag and hash. The fragment adds `firmware_class.dyndbg=+p` on the command line and builds in only the boot path (xHCI, USB storage, UAS, SCSI disk, the root filesystem), which keeps driver names visible (section 2) |
| D3 | Module to symbol map | (a) `streamline_config.pl` at generate time; (b) a validated map written by the stick build | (b) for the lookup, then reuse `streamline_config.pl`'s dependency walk. Ambiguous or missing mappings fail the stick build |
| D4 | What the generated fragment contains | (a) every driver bound on the stick; (b) only drivers on the path of a role (uplink, data disk, console, watchdog) plus CPU and platform drivers | (b). Sound, Wi-Fi, Bluetooth, camera and the discrete GPU (`nouveau` on the 5540) stay out. Unused drivers go into the report only |
| D5 | Generate reproducible and checked in CI | (a) run once, commit the output; (b) commit the report too, and CI re-runs generate and diffs, as Bottlerocket does with its full configs | (b). Generate has no network and no clock input; the report is privacy-safe by D9, so it can live in `os/board/<board>/report.json` |
| D6 | Built-in only on the Host | (a) built in only; (b) allow modules | (a), as PLAN says. Add `# CONFIG_MODULES is not set` to `rules.txt`; today's resolved `qemu-test` config still has `CONFIG_MODULES=y` and 12 `=m`. Strip `CONFIG_IKCONFIG=m` that `streamline_config.pl` adds |
| D7 | Firmware on the Host | (a) `EXTRA_FIRMWARE` for all; (b) exact files in the initramfs `/lib/firmware`, microcode in `EXTRA_FIRMWARE`; (c) Buildroot `linux-firmware` options | (b). Write the file list per Board (`os/board/<board>/firmware.list`) from the report's `Loaded FW` lines, install those exact files from the pinned linux-firmware with a small fenice package, and check their SHA-256 against the report. Keep them in the switched root (decision 3) |
| D8 | Stick root filesystem | (a) everything in the built-in initramfs (about 2.3 GB unpacked before trimming); (b) EFI file + a read-only `erofs` or `squashfs` partition, `root=PARTLABEL=...` and `rootwait`, with the USB boot path built in | (b). The kernel supports `PARTLABEL=` ([block/early-lookup.c line 236][earlylookup]) and `rootwait` ([kernel-parameters.txt line 6602][kp6602]) |
| D9 | Privacy | (a) hash identifiers like hw-probe; (b) leave them out | (b), with a unit test that fails if the report contains a MAC-shaped string or any value read from the files in section 5.8 |
| D10 | Coldplug | (a) eudev with `S10udevd`; (b) BusyBox mdev (one pass); (c) `fenice-probe` scans `modalias` files and runs kmod's `modprobe -a` until no new ones appear | (c) or (a). (c) has fewer moving parts and records the order; (a) is closer to what distros do. Not (b) |
| D11 | Devices absent during the probe | (a) only what was seen; (b) required roles: the probe fails if no uplink with carrier or no data disk is found; hand-written additions live in a separate file | (b). Keep `linux.config` (hand-written: command line, extras) and `linux.generated.config` (generate only) apart, and generate never edits the hand-written file |
| D12 | "Machine supported" | Which checks must pass | Must: `/dev/kvm` API 12 and a Firecracker guest boot (`Guest-boot-time`); a read from the data disk; uplink carrier and a DHCP address; a console on the framebuffer. Should: watchdog present, IOMMU present, microcode revision. Everything else is information |
| D13 | Stick = Rescue image | (a) one stick, default action is the probe, a key press gives the rescue shell; (b) two images | (a), with no boot loader: the Go init shows a short prompt on the console. The glossary entry "Rescue image" then says it also runs the probe. It is still never a Host image |
| D14 | Contributing a Board back | (a) issue only; (b) a PR with `report.json`, the generated files and a defconfig, plus a named tester like Heads' `BOARDS_AND_TESTERS.md` | (b). An issue form takes the report from users who do not open a PR. CI re-runs generate (D5) |
| D15 | Secure Boot on the stick | (a) require it off; (b) sign with our own key and enroll it (Dell's Expert Key Management); (c) shim | (a) now, in line with decision 23; (b) in milestone 10 together with the Host. (c) needs a shim review and, since 2026-06-27, a firmware that trusts the Microsoft UEFI CA 2023 |

Example of the files one Board would hold under D5, D7 and D11:

```
os/board/dell-precision-5540/
  report.json              # from the stick, privacy-safe
  linux.generated.config   # make board-config writes only this
  linux.config             # by hand: CONFIG_CMDLINE and extras
  firmware.list            # i915/kbl_dmc_ver1_04.bin, rtl_nic/rtl8153a-3.fw
```

and the command:

```
make board-config REPORT=report.json BOARD=dell-precision-5540
```

## 7. Not verified

- The real lsmod and firmware list of the Precision 5540: the module list
  in section 3 is made up.
- `CONFIG_EXTRA_FIRMWARE_DIR="${BR_BINARIES_DIR}"` in a fragment: follows
  Buildroot's own pattern, not built.
- The size of a stick with only `MODULE_FIRMWARE`-referenced, compressed
  firmware.
- The UEFI spec text for the removable media path (only the EDK2 header was
  read).
- Whether the 5540's firmware db holds the Microsoft UEFI CA 2023, and its
  real Secure Boot defaults.
- That Dell's Service Tag is the SMBIOS product serial, and what the `MSDM`
  ACPI table holds.
- ChromeOS: whether its kernels load modules (only the config folder layout
  was read).
- eudev's udev rules for module loading (not read).

## Sources

Linux 6.18.67 (tarball pinned in `os/patches/linux/6.18.67/linux.hash`):

- `scp139`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n139
- `scp322`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n322
- `scp400`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n400
- `scp441`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n441
- `scp629`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n629
- `scp675`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n675
- `kcmake`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/Makefile?h=v6.18.67#n58
- `Documentation/admin-guide/README.rst` lines 204 to 227 (localmodconfig, `LSMOD`, `LMC_KEEP`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/README.rst?h=v6.18.67#n204
- `Documentation/admin-guide/quickly-build-trimmed-linux.rst` lines 218 and 728 to 750 (the "big pitfall"): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/quickly-build-trimmed-linux.rst?h=v6.18.67#n728
- `kbuild`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/kbuild/kbuild.rst?h=v6.18.67#n9
- `kclang`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/kbuild/kconfig-language.rst?h=v6.18.67#n235
- `kdebug`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/lib/Kconfig.debug?h=v6.18.67#n585
- `mkvmlinux`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/Makefile.vmlinux?h=v6.18.67#n99
- `moduleh`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/linux/module.h?h=v6.18.67#n183
- `modpost`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/mod/modpost.c?h=v6.18.67#n1595
- `basemodule`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/module.c?h=v6.18.67
- `pcidrv`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/pci/pci-driver.c?h=v6.18.67#n1468
- `usbdrv`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/usb/core/driver.c?h=v6.18.67#n1078
- `hidcore`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/hid/hid-core.c?h=v6.18.67#n3140
- `arch/x86/kvm/Makefile` lines 35 to 37: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/Makefile?h=v6.18.67#n35
- `fwmain472`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/main.c?h=v6.18.67#n472
- `fwmain513`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/main.c?h=v6.18.67#n513
- `fwmain758`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/main.c?h=v6.18.67#n758
- `fwmain808`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/main.c?h=v6.18.67#n808
- `fwkconfig`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/Kconfig?h=v6.18.67#n28
- `fwbuiltin`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/builtin/Makefile?h=v6.18.67
- `drivers/base/firmware_loader/Makefile` (`firmware_class`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/Makefile?h=v6.18.67
- `builtinfw`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/driver-api/firmware/built-in-fw.rst?h=v6.18.67
- `lookuporder`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/driver-api/firmware/lookup-order.rst?h=v6.18.67
- `initramfs766`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/initramfs.c?h=v6.18.67#n766
- `kp2417`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67#n2417
- `kp6602`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67#n6602
- `dyndbg`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/dynamic-debug-howto.rst?h=v6.18.67#n239
- `r8152`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/net/usb/r8152.c?h=v6.18.67#n9598
- `inteldmc`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/gpu/drm/i915/display/intel_dmc.c?h=v6.18.67#n173
- `intelc`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/gpu/drm/i915/gt/uc/intel_uc.c?h=v6.18.67#n26
- `cpuc`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/cpu.c?h=v6.18.67#n342
- `delllaptop`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/platform/x86/dell/dell-laptop.c?h=v6.18.67#n168
- `dellwmi`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/platform/x86/dell/dell-wmi-base.c?h=v6.18.67#n883
- `pmccore`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/platform/x86/intel/pmc/core.c?h=v6.18.67#n2035
- `pstate`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/cpufreq/Kconfig.x86?h=v6.18.67#n6
- `drivers/cpufreq/intel_pstate.c` line 2742: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/cpufreq/intel_pstate.c?h=v6.18.67#n2742
- `cpufreqrst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/pm/cpufreq.rst?h=v6.18.67#n309
- `cpuidlerst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/pm/cpuidle.rst?h=v6.18.67#n182
- `fsc`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/filesystems.c?h=v6.18.67#n284
- `xfs`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/xfs/xfs_super.c?h=v6.18.67#n2310
- `nft`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nf_tables_api.c?h=v6.18.67#n12272
- `wdt`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/watchdog/watchdog_dev.c?h=v6.18.67#n569
- `cryptoproc`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/crypto/proc.c?h=v6.18.67#n43
- `kvmapi`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/virt/kvm/api.rst?h=v6.18.67#n132
- `earlylookup`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/block/early-lookup.c?h=v6.18.67#n236
- `dmiid`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/dmi-id.c?h=v6.18.67#n41
- `dmiscan`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/dmi_scan.c?h=v6.18.67#n637
- `netsysfs`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/core/net-sysfs.c?h=v6.18.67#n260
- `usbsysfs`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/usb/core/sysfs.c?h=v6.18.67#n143
- `hub`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/usb/core/hub.c?h=v6.18.67#n2423
- `nvmesysfs`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/nvme/host/sysfs.c?h=v6.18.67#n132
- `tbswitch`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/thunderbolt/switch.c?h=v6.18.67#n2210
- `pcidsn`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/pci/pci.c?h=v6.18.67#n562
- `edid`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/drm/drm_edid.h?h=v6.18.67#n188
- `Documentation/admin-guide/thunderbolt.rst` (security levels, `authorized`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/thunderbolt.rst?h=v6.18.67

kmod 34.3 (Buildroot 2026.11's version), man pages: `modprobe -R`
(`--resolve-alias`), `-d`, `-S`, `--show-depends`, and `modinfo -F`:
https://git.kernel.org/pub/scm/utils/kernel/kmod/kmod.git/tree/man/modprobe.8.scd?h=v34.3

Buildroot 2026.11 (tarball hash pinned in the Makefile):

- `brlinux67`, `brlinux77`, `brlinux420`, `brlinux600`: `linux/linux.mk` lines 67 to 69, 77 to 82, 420, 600 to 625: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/linux.mk
- `brconfigin`: `linux/Config.in` lines 214 to 258: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/Config.in
- `brpkgk`: `package/pkg-kconfig.mk`: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/package/pkg-kconfig.mk
- `brkconfigdoc`: `docs/manual/adding-packages-kconfig.adoc` lines 40 to 80: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/docs/manual/adding-packages-kconfig.adoc
- `brlf`: `package/linux-firmware/linux-firmware.mk` and `Config.in`: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/package/linux-firmware/linux-firmware.mk
- `package/intel-microcode/intel-microcode.mk`: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/package/intel-microcode/intel-microcode.mk
- `package/eudev/S10udevd`, `package/busybox/S10mdev`, `system/Config.in` lines 273 to 290: https://gitlab.com/buildroot.org/buildroot/-/tree/2026.11/package/eudev
- `board/pc/genimage-efi.cfg`: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/board/pc/genimage-efi.cfg

Debian:

- Config files at `debian/6.18.15-1`: https://salsa.debian.org/kernel-team/linux/-/tree/debian/6.18.15-1/debian/config
- `debcopy`: https://salsa.debian.org/kernel-team/linux/-/blob/debian/6.18.15-1/debian/copyright
- `debpkg`: https://packages.debian.org/trixie-backports/linux-image-6.18.15+deb13-amd64
- `itools`: initramfs-tools v0.148.4, `hook-functions` lines 385 to 407 and 595 to 630: https://salsa.debian.org/kernel-team/initramfs-tools/-/blob/v0.148.4/hook-functions

Other projects:

- kergen README: https://github.com/nichoski/kergen
- kernelconfig, `doc/rst/draft/hwdetection.rst` and `files/scripts/hwcollect.sh`: https://github.com/dywisor/kernelconfig
- Gentoo genkernel: https://wiki.gentoo.org/wiki/Genkernel and https://packages.gentoo.org/packages/sys-kernel/genkernel
- `nixos-generate-config.pl` lines 139 to 175 and 255 to 275, at commit `ce1bd4ea`: https://github.com/NixOS/nixpkgs/blob/ce1bd4eab063ac479a6f2b1d3d5353fd58526afc/nixos/modules/installer/tools/nixos-generate-config.pl#L139
- dracut-ng 113, `dracut.sh` lines 1550 to 1554 and `src/install/dracut-install.c` (`--modalias`): https://github.com/dracut-ng/dracut-ng/blob/113/dracut.sh#L1550
- `hwprobe`: https://github.com/linuxhw/hw-probe/blob/master/README.md#privacy
- `hwprobepl`: `hw-probe.pl` lines 2188 to 2234 and 2611 to 2640, commit `cb7902a9`: https://github.com/linuxhw/hw-probe/blob/cb7902a902c0ac33c84214a750a8388643b34af2/hw-probe.pl#L2190
- Talos kernel config, commit `31e7d896`: https://github.com/siderolabs/pkgs/blob/31e7d896f0912533e9fa3de24bb07b6e4accdd9b/kernel/build/config-amd64 and extensions: https://github.com/siderolabs/extensions
- Flatcar `coreos-firmware-20261019.ebuild` (`src_prepare`): https://github.com/flatcar/scripts/blob/main/sdk_container/src/third_party/coreos-overlay/sys-kernel/coreos-firmware/coreos-firmware-20261019.ebuild
- Bottlerocket kernel 6.18 README and spec: https://github.com/bottlerocket-os/bottlerocket-kernel-kit/tree/develop/packages/kernel-6.18
- ChromeOS config layout: https://chromium.googlesource.com/chromiumos/third_party/kernel/+/refs/heads/chromeos-6.12/chromeos/config/chromeos/
- Heads: https://github.com/linuxboot/heads/blob/master/BOARDS_AND_TESTERS.md and `config/linux-*.config_defconfig`
- u-root: https://github.com/u-root/u-root ; linuxboot/mainboards (archived): https://github.com/linuxboot/mainboards
- Kconfiglib: https://github.com/ulfalizer/Kconfiglib
- modprobed-db: https://github.com/graysky2/modprobed-db

Firecracker v1.18.0:

- `fcgs`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/getting-started.md#L94-L145
- `fcrebuild`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/rebuild.sh#L61-L93
- `fcmain`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/firecracker/src/main.rs#L201-L250
- `fcboot`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/pseudo/boot_timer.rs
- Guest configs: https://github.com/firecracker-microvm/firecracker/tree/v1.18.0/resources/guest_configs
- CI bucket listing: https://s3.amazonaws.com/spec.ccfc.min?list-type=2&prefix=firecracker-ci/v1.15/x86_64/

UEFI, Secure Boot and Dell:

- `edk2`: https://github.com/tianocore/edk2/blob/33663d6d0971b567aaa369242987cfaecbcbd68d/MdePkg/Include/Uefi/UefiSpec.h#L2263-L2278
- `shim`: https://github.com/rhboot/shim/blob/main/README.md
- `shimreview`: https://github.com/rhboot/shim-review/blob/main/README.md
- `dellf12`: https://www.dell.com/support/manuals/en-us/precision-15-5540-laptop/5540_setup_specs/one-time-boot-menu?guid=guid-71da763a-3f2f-4021-8ef7-3e50da009c74&lang=en-us
- `dellsetup`: https://www.dell.com/support/manuals/en-us/precision-15-5540-laptop/5540_setup_specs/system-setup-options?guid=guid-04482f0a-131d-4180-ad1f-8478669bec22

linux-firmware 20261019: https://cdn.kernel.org/pub/linux/kernel/firmware/linux-firmware-20261019.tar.xz

[basemodule]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/module.c?h=v6.18.67
[brconfigin]: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/Config.in
[brkconfigdoc]: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/docs/manual/adding-packages-kconfig.adoc
[brlf]: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/package/linux-firmware/linux-firmware.mk
[brlinux420]: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/linux.mk#L420
[brlinux600]: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/linux.mk#L600
[brlinux67]: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/linux.mk#L67
[brlinux77]: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/linux.mk#L77
[brpkgk]: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/package/pkg-kconfig.mk
[builtinfw]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/driver-api/firmware/built-in-fw.rst?h=v6.18.67
[cpuc]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/cpu.c?h=v6.18.67#n342
[cpufreqrst]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/pm/cpufreq.rst?h=v6.18.67#n309
[cpuidlerst]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/pm/cpuidle.rst?h=v6.18.67#n182
[cryptoproc]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/crypto/proc.c?h=v6.18.67#n43
[debcopy]: https://salsa.debian.org/kernel-team/linux/-/blob/debian/6.18.15-1/debian/copyright
[debpkg]: https://packages.debian.org/trixie-backports/linux-image-6.18.15+deb13-amd64
[dellf12]: https://www.dell.com/support/manuals/en-us/precision-15-5540-laptop/5540_setup_specs/one-time-boot-menu?guid=guid-71da763a-3f2f-4021-8ef7-3e50da009c74&lang=en-us
[delllaptop]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/platform/x86/dell/dell-laptop.c?h=v6.18.67#n168
[dellsetup]: https://www.dell.com/support/manuals/en-us/precision-15-5540-laptop/5540_setup_specs/system-setup-options?guid=guid-04482f0a-131d-4180-ad1f-8478669bec22
[dellwmi]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/platform/x86/dell/dell-wmi-base.c?h=v6.18.67#n883
[dmiid]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/dmi-id.c?h=v6.18.67#n41
[dmiscan]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/dmi_scan.c?h=v6.18.67#n637
[dyndbg]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/dynamic-debug-howto.rst?h=v6.18.67#n239
[earlylookup]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/block/early-lookup.c?h=v6.18.67#n236
[edid]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/drm/drm_edid.h?h=v6.18.67#n188
[edk2]: https://github.com/tianocore/edk2/blob/33663d6d0971b567aaa369242987cfaecbcbd68d/MdePkg/Include/Uefi/UefiSpec.h#L2263-L2278
[fcboot]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/pseudo/boot_timer.rs
[fcgs]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/getting-started.md#L94-L145
[fcmain]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/firecracker/src/main.rs#L201-L250
[fcrebuild]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/rebuild.sh#L61-L93
[fsc]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/filesystems.c?h=v6.18.67#n284
[fwbuiltin]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/builtin/Makefile?h=v6.18.67
[fwkconfig]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/Kconfig?h=v6.18.67#n28
[fwmain472]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/main.c?h=v6.18.67#n472
[fwmain513]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/main.c?h=v6.18.67#n513
[fwmain758]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/main.c?h=v6.18.67#n758
[fwmain808]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/main.c?h=v6.18.67#n808
[hidcore]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/hid/hid-core.c?h=v6.18.67#n3140
[hub]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/usb/core/hub.c?h=v6.18.67#n2423
[hwprobe]: https://github.com/linuxhw/hw-probe/blob/master/README.md#privacy
[hwprobepl]: https://github.com/linuxhw/hw-probe/blob/cb7902a902c0ac33c84214a750a8388643b34af2/hw-probe.pl#L2190
[initramfs766]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/initramfs.c?h=v6.18.67#n766
[intelc]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/gpu/drm/i915/gt/uc/intel_uc.c?h=v6.18.67#n26
[inteldmc]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/gpu/drm/i915/display/intel_dmc.c?h=v6.18.67#n173
[itools]: https://salsa.debian.org/kernel-team/initramfs-tools/-/blob/v0.148.4/hook-functions
[kbuild]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/kbuild/kbuild.rst?h=v6.18.67#n9
[kclang]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/kbuild/kconfig-language.rst?h=v6.18.67#n235
[kcmake]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/Makefile?h=v6.18.67#n58
[kdebug]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/lib/Kconfig.debug?h=v6.18.67#n585
[kp2417]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67#n2417
[kp6602]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67#n6602
[kvmapi]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/virt/kvm/api.rst?h=v6.18.67#n132
[lookuporder]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/driver-api/firmware/lookup-order.rst?h=v6.18.67
[mkvmlinux]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/Makefile.vmlinux?h=v6.18.67#n99
[modpost]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/mod/modpost.c?h=v6.18.67#n1595
[moduleh]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/linux/module.h?h=v6.18.67#n183
[netsysfs]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/core/net-sysfs.c?h=v6.18.67#n260
[nft]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nf_tables_api.c?h=v6.18.67#n12272
[nvmesysfs]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/nvme/host/sysfs.c?h=v6.18.67#n132
[pcidrv]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/pci/pci-driver.c?h=v6.18.67#n1468
[pcidsn]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/pci/pci.c?h=v6.18.67#n562
[pmccore]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/platform/x86/intel/pmc/core.c?h=v6.18.67#n2035
[pstate]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/cpufreq/Kconfig.x86?h=v6.18.67#n6
[r8152]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/net/usb/r8152.c?h=v6.18.67#n9598
[scp139]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n139
[scp322]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n322
[scp400]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n400
[scp441]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n441
[scp629]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n629
[scp675]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kconfig/streamline_config.pl?h=v6.18.67#n675
[shim]: https://github.com/rhboot/shim/blob/main/README.md
[shimreview]: https://github.com/rhboot/shim-review/blob/main/README.md
[tbswitch]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/thunderbolt/switch.c?h=v6.18.67#n2210
[usbdrv]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/usb/core/driver.c?h=v6.18.67#n1078
[usbsysfs]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/usb/core/sysfs.c?h=v6.18.67#n143
[wdt]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/watchdog/watchdog_dev.c?h=v6.18.67#n569
[xfs]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/xfs/xfs_super.c?h=v6.18.67#n2310
