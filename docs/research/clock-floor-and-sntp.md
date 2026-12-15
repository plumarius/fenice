# Issue #43: the clock floor and a first SNTP step

Date: 2026-12-15. Issue #43, PLAN.md decision 25. This note goes deeper than
section 7 of `docs/research/init-process-design.md` and corrects one claim
there (see section 2).

Versions checked: Linux `v6.18.67` (the resolved `.config` and the source on
the build machine), Go `go1.27.4` (the Buildroot host-go tree on the build
machine), Buildroot `2026.11`, chrony `4.9` (the version Buildroot 2026.11
packages), systemd at commit `c8a2b3b1` (main, version 263~rc3), QEMU 10.0.13
and OVMF 2025.02 from Debian 13 on the build machine. Other projects are
pinned to the commit named in each link. "Unverified" marks every claim that
I did not read in a primary source or test.

Status: the PR for #43 builds the design below, with two changes. The floor
uses `settimeofday`, since the floor is whole seconds. The QEMU test keeps
user networking without `restrict=on`, because #42 needs the router and DNS;
so a real SNTP sync runs in `make test` when the build machine is online,
and the test does not depend on it. The server list is a constant in the
code for now, not in the board configuration. The log lines read
`fenice-init: clock=raised floor=... was=...` and `clock=ok floor=... now=...`,
in the style of fenice-init's other status lines.

## Summary

1. **The kernel does not use `CONFIG_RTC_HCTOSYS` here, but it still reads
   the RTC at boot.** The option is off in the x86_64 default config and in
   our resolved config. On x86 the timekeeping code reads the CMOS clock
   directly. With `-rtc base=2000-01-01`, the debug image boots with the
   clock at `Sat Jan 1 00:00:48 UTC 2000` (tested, section 2).
2. **The floor is the commit time (`git log -1 --format=%ct`), passed with
   `-X` like `FENICE_COMMIT`.** Buildroot's own `SOURCE_DATE_EPOCH` is not
   usable: it is set only with `BR2_REPRODUCIBLE`, and then it is the
   Buildroot release date, because the Buildroot source is a tarball, not a
   git checkout (section 1).
3. **Apply the floor first, in stage 1, forward only.** This is what systemd
   does (`clock_apply_epoch`). Writing the floor to the RTC gains nothing.
4. **The SNTP client is about 150 lines of standard-library Go.** A
   prototype with a fake server on loopback passes tests for a bad origin,
   a KoD, leap 3, stratum 16, a zero transmit timestamp, a large root
   distance, a time before the floor, a wrong source port and the 2036 era
   (section 7).
5. **Use a random nonce as the transmit timestamp, a connected UDP socket,
   and drop replies whose origin does not match.** These three things
   defeat off-path forgery. Nothing defeats an on-path attacker except
   authentication (NTS).
6. **Step with `adjtimex(ADJ_SETOFFSET)`, not `settimeofday`.** It adds the
   offset inside the kernel, so the time between reading and setting the
   clock is not lost. `syscall.Adjtimex` exists in the standard library.
7. **In M01, do not mark the clock "synced" (leave `STA_UNSYNC` set).** An
   unauthenticated SNTP answer should not make the kernel copy the time to
   the RTC, and should not count as "trusted time" for later code
   (RFC 8915 section 8.5 uses exactly this kernel flag for that). chrony
   with NTS and `rtcsync` takes over this job later.
8. **Go timers and `time.Sleep` do not move when the wall clock steps.**
   The runtime uses `CLOCK_MONOTONIC`. Only wall-clock values move, such as
   log times and certificate checks.
9. **Do not use the `pool.ntp.org` names as a default.** The pool asks
   vendors and open-source projects to get a vendor zone. Cloudflare says
   `time.cloudflare.com` is free to use.
10. **The QEMU test works as the issue says, with TCG.** Under KVM the
    kernel takes its boot time from kvmclock, which follows the host clock,
    so `-rtc base=` would not test the floor there (read in source, not
    tested).

## Recommended design for M01

### Build

```make
# Makefile: the floor is the commit time of HEAD, in Unix seconds.
COMMIT_TIME ?= $(shell git log -1 --format=%ct 2>/dev/null)
BR_MAKE += FENICE_COMMIT_TIME=$(COMMIT_TIME)
```

```make
# os/package/fenice-init/fenice-init.mk
FENICE_INIT_LDFLAGS += \
	-X github.com/plumarius/fenice/internal/version.CommitTime=$(FENICE_COMMIT_TIME)
```

```go
// internal/version: the commit time of the build in Unix seconds, from
// "git log -1 --format=%ct". It is the Host's clock floor (decision 25).
var CommitTime = ""
```

The `os` target should stop with an error when `COMMIT_TIME` is empty. An
image without a floor would pass the QEMU test only by luck.

### Boot

```
stage 1 (first step, after Umask and CatchSignals)
  1. floor := version.CommitTime
     if time.Now() < floor: clock_settime(CLOCK_REALTIME, floor)
     log: fenice-init: clock: floor=2026-12-15T11:01:12Z was=2000-01-01T00:00:03Z raised
       or fenice-init: clock: floor=2026-12-15T11:01:12Z now=2027-03-02T09:14:55Z ok
  ... switch root, exec stage 2 ...

stage 2 (after the uplink has an address, #42)
  2. start one goroutine, "clock sync", and record "sync started"
     log: fenice-init: clock: sntp started servers=time.cloudflare.com,...
  3. in that goroutine:
     a. resolve each server name (DNS from DHCP, #42)
     b. one SNTP request to each of up to 3 servers, in parallel, 2 s timeout
     c. keep the replies that pass every check (section 3)
     d. 0 valid  -> retry after 64 s, doubling to 1 h
        1 valid  -> use it
        2 valid  -> use their mean if they agree within 1 s, else retry
        3 valid  -> use the median offset
     e. step with adjtimex(ADJ_SETOFFSET) if |offset| >= 0.5 s,
        else slew with adjtimex(ADJ_OFFSET_SINGLESHOT)
     f. never step below the floor (the reply check already refuses it)
     log: fenice-init: clock: sntp server=203.0.113.10 stratum=2
          offset=+840s delay=21ms stepped
     g. next query after 12 h plus a random part of up to 1 h
```

"Clock fine" for the health line (#44) is:

```
time.Now() >= floor  &&  the sync goroutine was started
```

It does not depend on a reply, so `make test` needs no internet. The health
line can show the SNTP state next to it, for example `clock=ok sntp=none`
before the first reply and `sntp=ok` after it, but only `clock` decides
HEALTHY.

M01 does not write the RTC, does not clear `STA_UNSYNC`, and does not
persist a "last known time" (there is no disk yet). chrony with NTS replaces
step 3 later (section 6).

## 1. The floor

### systemd

systemd has two floors. Both only move the clock forward at boot (with one
exception, below), and neither writes the RTC.

- **PID 1 (`clock_apply_epoch`).** It takes the largest of three times:
  the mtime of `/var/lib/systemd/timesync/clock`, the mtime of
  `/usr/lib/clock-epoch`, and the compiled-in `TIME_EPOCH`
  ([src/core/clock-warp.c lines 25 to 44](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/core/clock-warp.c#L25-L44),
  paths in
  [src/shared/clock-util.h lines 7 to 9](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/clock-util.h#L7-L9)).
  If the clock is earlier, it calls `clock_settime(CLOCK_REALTIME, ...)`
  (lines 52 to 62). If the clock is more than
  `CLOCK_VALID_RANGE_USEC_MAX` after the epoch (default 15 years,
  [meson_options.txt line 77](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/meson_options.txt#L77)),
  it moves the clock *back* to the epoch, because it treats such an RTC as
  broken (lines 54 to 57). It runs very early in `main()`, right after the
  security setup
  ([src/core/main.c lines 3705 to 3708](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/core/main.c#L3705-L3708)).
  There is no RTC write in this function (read the whole file, 91 lines).
- **Where `TIME_EPOCH` comes from.** The build option `-Dtime-epoch`; if it
  is 0, then `$SOURCE_DATE_EPOCH`; if that is empty and the source is a git
  checkout, the author time (`%at`) of the latest git tag; else the mtime of
  the `NEWS` file
  ([meson.build lines 899 to 928](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/meson.build#L899-L928)).
  So systemd's floor is a release time, not a build time.
- **timesyncd.** At start it does the same with its own file: it raises
  the clock to `max(TIME_EPOCH, mtime of the clock file) + 1 us`
  ([src/timesync/timesyncd.c lines 72 to 123](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd.c#L72-L123)).
  After each sync it touches the clock file, so the next boot starts at
  least at the last synced time
  ([timesyncd-manager.c line 586](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd-manager.c#L586)).
  It also refuses NTP replies whose receive or transmit time is before
  `TIME_EPOCH`
  ([lines 476 to 480](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd-manager.c#L476-L480)).
- **The RTC in systemd.** timesyncd never writes the RTC itself. It clears
  `STA_UNSYNC` with `clock_adjtime`, and the comment says this "will enable
  the kernel's 11-minute mode, which syncs the system time periodically to
  the RTC". When the RTC is in local time, it keeps `STA_UNSYNC` set so the
  kernel never writes it
  ([lines 280 to 286](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd-manager.c#L280-L286)).

### Other prior art

- **Android.** The time detector rejects automatic time suggestions earlier
  than `max(mtime of /system, Build.TIME)`
  ([TimeDetectorHelper.java lines 92 to 93](https://github.com/aosp-mirror/platform_frameworks_base/blob/1cdfff555f4a21f71ccc978290e2e212e2f8b168/core/java/android/app/timedetector/TimeDetectorHelper.java#L92-L93),
  used in
  [TimeDetectorStrategyImpl.java lines 708 to 715](https://github.com/aosp-mirror/platform_frameworks_base/blob/1cdfff555f4a21f71ccc978290e2e212e2f8b168/services/core/java/com/android/server/timedetector/TimeDetectorStrategyImpl.java#L708-L715)).
  So Android uses the build time as a floor for *network answers*. I did
  not find code that steps the clock to the floor at boot (unverified that
  none exists).
- **gokrazy.** No build-time floor. Its NTP program saves the time to
  `/perm` at shutdown and restores it at the next start, forward only
  ([cmd/ntp/ntp.go lines 136 to 158](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/cmd/ntp/ntp.go#L136-L158)).
  After each NTP answer it sets the clock with `syscall.Settimeofday` and
  writes the RTC with `RTC_SET_TIME`
  ([lines 108 to 134](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/cmd/ntp/ntp.go#L108-L134),
  [cmd/ntp/rtc.go](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/cmd/ntp/rtc.go)).
  It uses `github.com/beevik/ntp` and its own vendor zone
  `0.gokrazy.pool.ntp.org` (lines 24 to 29). It drops root but keeps
  `CAP_SYS_TIME`
  ([cmd/ntp/privdrop.go](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/cmd/ntp/privdrop.go)).
  "Wait for clock" means only "later than 1971"
  ([wait.go lines 66 to 76](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/wait.go#L66-L76)).
- **u-root.** `ntpdate` sets the clock with `syscall.Settimeofday` and, with
  `--rtc`, the RTC; it uses `beevik/ntp` and falls back to
  `time.google.com`
  ([pkg/ntpdate/ntpdate.go](https://github.com/u-root/u-root/blob/aca3375e54d86cfd673b660667f3593aa531130b/pkg/ntpdate/ntpdate.go),
  [cmds/core/ntpdate/ntpdate.go line 42](https://github.com/u-root/u-root/blob/aca3375e54d86cfd673b660667f3593aa531130b/cmds/core/ntpdate/ntpdate.go#L42)).
  No floor found.
- **LinuxKit.** Ships OpenNTPD as a service with `CAP_SYS_TIME`, using
  `servers pool.ntp.org`; the HTTPS "constraints" line is commented out
  ([pkg/openntpd/etc/ntpd.conf](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/openntpd/etc/ntpd.conf)).
  No floor found.
- **OpenWrt `sysfixtime`.** At boot it loads the RTC, finds the newest file
  under `/etc`, and if the clock is earlier, sets the clock to that file's
  mtime *and writes it to the RTC*
  ([package/base-files/files/etc/init.d/sysfixtime lines 10 to 18](https://github.com/openwrt/openwrt/blob/e526d44ff31ec9492e4de86916fa67669ad14f6a/package/base-files/files/etc/init.d/sysfixtime#L10-L18)).
- **BusyBox ntpd.** No floor found. It sends a random 64-bit transmit
  timestamp
  ([networking/ntpd.c lines 928 to 941](https://git.busybox.net/busybox/tree/networking/ntpd.c?id=394f1002438211793dd23e2dba2ecb36c987eef6#n928)),
  treats LI 3 or stratum 0 as "unsynced" and backs off on any KoD code
  (lines 1900 to 1915), and sets `maxerror` so the kernel keeps the clock
  "synced" (lines 1742 to 1750).
- **RFC 8633 section 5.2** asks NTP implementers to "prevent the NTP daemon
  from taking time steps that set the clock to a time earlier than the
  compile date of the NTP daemon". The floor check on SNTP replies does
  exactly this.

### Which time: commit time, with `%ct`

- The reproducible-builds spec defines `SOURCE_DATE_EPOCH` as Unix seconds
  that "MUST be reproducible (deterministic) across different executions of
  the build, depending only on the source code", and "SHOULD be set to the
  last modification time of the source"
  ([spec](https://reproducible-builds.org/specs/source-date-epoch/)).
  Its docs give `export SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)`
  ([docs](https://reproducible-builds.org/docs/source-date-epoch/)).
- `%ct` is the committer time, `%at` the author time. A rebase or an amend
  changes the committer time and keeps the author time, so `%ct` is the
  later one in normal use, and it is the time the commit object was made.
  Use `%ct`. Today `git log -1 --format='%ct %at'` gives
  `1797332472 1797332472` (2026-12-15 11:01:12 UTC).
- `git log -1` works in a shallow clone (`--depth 1`), because it needs
  only the HEAD commit.
- If #35 sets `SOURCE_DATE_EPOCH`, it should use the same value, so the
  kernel's build date and the floor are one number.

### Buildroot and `SOURCE_DATE_EPOCH`

- Buildroot sets `SOURCE_DATE_EPOCH` only when `BR2_REPRODUCIBLE=y`, with
  `?=`, so a value from the environment wins
  (`~/.cache/fenice/buildroot-2026.11/Makefile` lines 528 to 534 on the
  build machine,
  [online](https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/Makefile#L528-L534)):

  ```make
  ifeq ($(BR2_REPRODUCIBLE),y)
  BR2_VERSION_GIT_EPOCH := $(shell $(GIT) log -1 --format=%at 2> /dev/null)
  export SOURCE_DATE_EPOCH ?= $(or $(BR2_VERSION_GIT_EPOCH),$(BR2_VERSION_EPOCH))
  endif
  ```

  `git log` runs in Buildroot's own directory. Ours is an unpacked tarball
  (`git log` there says "not a git repository"), so the value would be
  `BR2_VERSION_EPOCH = 1796307000` (line 97), the Buildroot 2026.11 release
  time (2026-12-03 14:10 UTC), not our commit. Our defconfig does not set
  `BR2_REPRODUCIBLE`.
- Buildroot's `golang-package` builds with `-trimpath` and
  `-buildvcs=false`
  (`package/pkg-golang.mk` lines 49 to 55). So `debug.ReadBuildInfo` has
  no `vcs.time` in fenice-init, and the commit time must come in through
  `-ldflags -X`, like `FENICE_COMMIT` today
  (`os/package/fenice-init/fenice-init.mk` lines 20 to 23).
- `-X` sets only string variables. Parse the string once at start:

  ```go
  func Floor() (time.Time, error) {
  	s, err := strconv.ParseInt(version.CommitTime, 10, 64)
  	if err != nil || s <= 0 {
  		return time.Time{}, fmt.Errorf("no clock floor in this build (CommitTime=%q)", version.CommitTime)
  	}
  	return time.Unix(s, 0), nil
  }
  ```

## 2. The kernel side

### Reading the RTC at boot

- `CONFIG_RTC_HCTOSYS` (default `y` in `drivers/rtc/Kconfig`,
  [lines 25 to 31](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/rtc/Kconfig?h=v6.18.67#n25))
  is **off** in the x86_64 default config
  (`arch/x86/configs/x86_64_defconfig` line 225:
  `# CONFIG_RTC_HCTOSYS is not set`), and so it is off in our resolved
  config (`~/.cache/fenice/output/qemu-test/build/linux-6.18.67/.config`
  line 4047). `init-process-design.md` section 7 says "With
  `CONFIG_RTC_HCTOSYS=y` (default)"; for our image that is wrong.
- The clock is still read from the RTC. `timekeeping_init()` calls
  `read_persistent_clock64()`
  ([kernel/time/timekeeping.c lines 1767 to 1772 and 1803 to 1816](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/timekeeping.c?h=v6.18.67#n1803)).
  On x86 that is `x86_platform.get_wallclock`
  ([arch/x86/kernel/rtc.c lines 109 to 112](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/rtc.c?h=v6.18.67#n109)),
  which defaults to `mach_get_cmos_time`, a direct read of the MC146818
  CMOS clock
  ([arch/x86/kernel/x86_init.c line 149](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/x86_init.c?h=v6.18.67#n149),
  [rtc.c lines 57 to 79](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/rtc.c?h=v6.18.67#n57)).
- **Tested.** The debug image in QEMU (q35, TCG, OVMF) with
  `-rtc base=2000-01-01`, then commands at the shell:

  ```
  # date -u; cat /sys/class/rtc/rtc0/hctosys; dmesg | grep -i rtc
  Sat Jan  1 00:00:48 UTC 2000
  0
  [    0.360471] PM: RTC time: 00:00:03, date: 2000-01-01
  [    1.219008] rtc_cmos PNP0B00:00: registered as rtc0
  ```

  `hctosys` is `0`: the RTC class did not set the clock, the x86 code did.
  The kernel has `/dev/rtc0` (`CONFIG_RTC_DRV_CMOS=y`,
  `CONFIG_RTC_INTF_DEV=y`).
- **Under KVM it is different.** With kvmclock, `get_wallclock` becomes
  `kvm_get_wallclock`
  ([arch/x86/kernel/kvmclock.c lines 61 to 67 and 325 to 326](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/kvmclock.c?h=v6.18.67#n325)),
  and the host computes that wall clock from its own real time
  (`kvm_get_wall_clock_epoch`,
  [arch/x86/kvm/x86.c line 3109](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.c?h=v6.18.67#n3109)).
  So a KVM guest starts with the host's time even with `-rtc base=2000-01-01`
  (read in source; not tested, because the build machine has no x86 KVM).
  Our config has `CONFIG_KVM_GUEST=y`. The Proxmox test VM is KVM, so it
  cannot run the 2000 test this way; the Mac's TCG test can.

### Writing the RTC: the "11-minute mode"

- With `CONFIG_RTC_SYSTOHC=y` (on in our config, line 4048) the kernel
  stores the system time in the RTC "approximately every 11 minutes if
  userspace reports synchronized NTP status"
  ([drivers/rtc/Kconfig lines 74 to 80](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/rtc/Kconfig?h=v6.18.67#n74)).
- "Synchronized" means exactly `STA_UNSYNC` clear:
  `ntp_synced()` is `!(time_status & STA_UNSYNC)`, and `sync_hw_clock()`
  returns at once when it is false
  ([kernel/time/ntp.c lines 614 to 617 and 627 to 666](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/ntp.c?h=v6.18.67#n627)).
  The period is `11 * 60` seconds (line 497).
- At boot `STA_UNSYNC` is set (line 94). Every clock step sets it again:
  `settimeofday` and `clock_settime` go through `do_settimeofday64` with
  `TK_UPDATE_ALL`, which includes `TK_CLEAR_NTP`
  ([timekeeping.c lines 36 to 39, 724 to 727, 1435 to 1465](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/timekeeping.c?h=v6.18.67#n1435)),
  and `ntp_clear` sets `STA_UNSYNC` and `maxerror = 16 s`
  ([ntp.c lines 334 to 340](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/ntp.c?h=v6.18.67#n334)).
  `ADJ_SETOFFSET` does the same (timekeeping.c line 1520).
- The flag comes back by itself. Each second the kernel adds 500 us to
  `maxerror`, and sets `STA_UNSYNC` when `maxerror` passes 16 s
  ([ntp.c lines 453 to 458](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/ntp.c?h=v6.18.67#n453);
  `NTP_PHASE_LIMIT` in
  [include/linux/timex.h lines 135 to 140](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/linux/timex.h?h=v6.18.67#n135)).
  So after one `adjtimex` with `maxerror = 200 ms`, the clock counts as
  synced for (16 s - 0.2 s) / 500 us per s = about 8.8 hours.
- When `adjtimex` leaves the clock synced, `ntp_notify_cmos_timer()` queues
  the RTC write *at once*, not only after 11 minutes
  ([timekeeping.c lines 2772 to 2790](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/timekeeping.c?h=v6.18.67#n2772),
  [ntp.c lines 668 to 686](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/ntp.c?h=v6.18.67#n668)).
- Under KVM, `kvm_set_wallclock` returns `-ENODEV`, so the kernel falls back
  to the RTC class device `rtc0` (ntp.c lines 655 to 662).

### Should fenice-init write the RTC?

**Not in M01.**

- After the floor: no. The floor is in the image, so the next boot applies
  it again anyway. Writing it would only hide that the RTC battery or the
  firmware is wrong.
- After an SNTP answer: no. The answer is unauthenticated. An on-path
  attacker could then put a far-future time into the RTC, and the floor
  cannot correct a time that is too late.
- Later: chrony with NTS and `rtcsync` clears `STA_UNSYNC` after an
  authenticated sync, and the kernel's 11-minute mode writes the RTC. That
  needs no code in fenice-init. This is the same split systemd uses.

### UTC or local time

The kernel reads the CMOS clock as UTC. It treats it as local time only if
userspace calls `settimeofday` with a non-zero timezone *before* setting the
time, the first time ("warp clock",
[kernel/time/time.c lines 169 to 196](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/time.c?h=v6.18.67#n169),
[timekeeping.c lines 1558 to 1568](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/timekeeping.c?h=v6.18.67#n1558)).
Go's `syscall.Settimeofday` passes a nil timezone
([zsyscall_linux_amd64.go lines 819 to 825](https://github.com/golang/go/blob/go1.27.4/src/syscall/zsyscall_linux_amd64.go#L819-L825)),
so no warp happens. The Host is a dedicated laptop: keep the RTC in UTC and
never call `settimeofday` with a timezone. If Windows ever ran on the laptop
with a local-time RTC, the first boot would be off by the zone offset until
SNTP corrects it. The floor does not care.

## 3. A correct SNTP client

RFC 4330 (SNTPv4) is obsoleted by RFC 5905; SNTP is now RFC 5905 section 14,
which says a client "can operate with any subset of the NTP on-wire
protocol", but "a full implementation is encouraged". The checks below come
from RFC 4330 section 5 (with its errata), RFC 5905 sections 7.4 and 8, and
RFC 8633.

### The packet

48 bytes, big-endian (RFC 4330 section 4, Figure 1). A request from our
client:

```
offset  bytes                                    field
 0      23                                       LI=0 VN=4 Mode=3 (00 100 011)
 1..3   00 00 00                                 stratum, poll, precision
 4..23  00 x 20                                  root delay, root disp, refid, reference ts
24..39  00 x 16                                  origin ts, receive ts
40..47  9f 3a 61 c2 07 d4 e8 15                  transmit ts = 64 random bits
```

RFC 4330 section 5 says the client sets every field to 0 except mode, VN
and the optional transmit timestamp. Put random bits in the transmit
timestamp instead of the clock: the server copies it unchanged to the
origin field (RFC 5905 Figure 31, `x.org <-- r.xmt`), so it works as a
nonce, and our clock (which may be in 2000) does not leak. This is what
systemd timesyncd does
([timesyncd-manager.c lines 133 to 134](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd-manager.c#L133-L134))
and what the expired draft "NTP Client Data Minimization"
(draft-ietf-ntp-data-minimization-04) proposed. We keep our own send time
`T1` locally.

A reply, made up for this example (not a capture):

```
 0      24                    LI=0 VN=4 Mode=4
 1      02                    stratum 2
 2      00                    poll (copied)
 3      e7                    precision -25 (about 30 ns)
 4..7   00 00 02 1a           root delay   = 0x021a / 65536 s = 8.2 ms
 8..11  00 00 00 4c           root disp    = 0x004c / 65536 s = 1.2 ms
12..15  c0 00 02 01           refid (IPv4 of its upstream, 192.0.2.1)
16..23  ee cb 9c 40 00 00 00 00   reference ts
24..31  9f 3a 61 c2 07 d4 e8 15   origin ts  = our nonce
32..39  ee cb 9c 78 1c 28 f5 c2   receive ts  T2
40..47  ee cb 9c 78 1c 2a 0e 3b   transmit ts T3
```

`0xeecb9c78` is 4006321272 NTP seconds; minus 2208988800 (1900 to 1970)
gives Unix 1797332472 = 2026-12-15 11:01:12 UTC; the fraction
`0x1c28f5c2 / 2^32` is 0.110 s.

### Checks on a reply

In this order:

| # | Check | Action if it fails | Source |
|---|-------|--------------------|--------|
| 1 | Source address and port are the server's | drop silently; a connected socket does this in the kernel | RFC 4330 sec. 5 checks 1 and 2; RFC 9109 sec. 4 |
| 2 | Length >= 48 | drop | RFC 4330 sec. 4 |
| 3 | Origin timestamp == our nonce | drop silently and keep waiting until the timeout | RFC 4330 sec. 5 check 3; RFC 5905 sec. 8 ("bogus") |
| 4 | Mode == 4; VN is 3 or 4 (not 0) | reject | RFC 4330 sec. 5 check 4, errata 2263 |
| 5 | Stratum == 0: kiss-o'-death; read refid as ASCII | DENY, RSTR: stop using this server. RATE: back off. Others: discard | RFC 5905 sec. 7.4; RFC 8633 sec. 5.4 |
| 6 | LI == 3 or stratum >= 16 | reject: server unsynchronized | RFC 4330 sec. 4; RFC 5905 sec. 7.3, MAXSTRAT |
| 7 | Receive and transmit timestamps non-zero | reject | RFC 4330 sec. 5 table and check 4 |
| 8 | Root delay / 2 + root dispersion <= 1 s | reject | RFC 4330 sec. 5 check 5; RFC 5905 MAXDIST = 1 s |
| 9 | T3 >= T2, and delay >= 0 | reject | delay < 0 is only possible in symmetric modes (RFC 4330 sec. 5) |
| 10 | T3 >= floor | reject | RFC 8633 sec. 5.2; timesyncd lines 476 to 480 |

Notes on the table:

- RFC 4330 check 4 as printed says "discarded if any of the LI, Stratum, or
  Transmit Timestamp fields is 0". That is an error: verified erratum 2263
  replaces LI with VN, because "Zero is a legal value for the LI field"
  ([errata](https://www.rfc-editor.org/errata/rfc4330)). Reject LI **3**,
  not LI 0.
- Check the origin *before* acting on a KoD. RFC 8633 section 5.4: "a client
  MUST only accept a KoD packet if it has a valid origin timestamp".
  Otherwise any off-path host can make us stop asking a server.
- RFC 5905 section 7.4 says that for RATE "the client MUST immediately
  reduce its polling interval". RFC 8633 section 5.4 says what is meant:
  "increase its poll interval value (thus decreasing its polling rate)",
  to at most 2^13 s (about two hours), and never blindly take the poll
  value from the packet.
- KoD codes are ASCII, left aligned, zero filled. Codes that start with "X"
  must be ignored if unknown (RFC 5905 section 7.4 c).
- systemd timesyncd does not handle KoD codes at all (no match for "RATE",
  "DENY" or "kiss" in `timesyncd-manager.c`). BusyBox treats every stratum 0
  as "back off".

### Offset and delay

With `T1` our send time, `T2` server receive, `T3` server transmit, `T4`
our receive time (RFC 4330 section 5, RFC 5905 section 8):

```
offset t = ((T2 - T1) + (T3 - T4)) / 2
delay  d = (T4 - T1) - (T3 - T2)
```

Example: our clock says 2026-12-15 10:47:12.000 when we send, the server
receives at 11:01:12.110, sends at 11:01:12.110, and we receive at
10:47:12.020. Then `offset = (840.110 + 840.090) / 2 = +840.100 s` and
`delay = 0.020 - 0.000 = 20 ms`. We add 840.1 s to the clock.

In Go, take `T1 := time.Now()` and `T4 := time.Now()`; their difference
uses the monotonic reading, so compute the wall `T4` as
`T1.Round(0).Add(T4.Sub(T1))`. Then a clock step by another goroutine in
between does not break the result.

### Eras and 2036

- The 32-bit seconds field counts from 1900 and wraps on 2036-02-07
  06:28:16 UTC (RFC 4330 section 3; RFC 5905 section 6, "era").
- RFC 5905 section 6: "if the client is set within 68 years of the server
  before the protocol is started, correct values are obtained even if the
  client and server are in adjacent eras". RFC 4330 section 3 asks for
  34 years when doing the arithmetic in the old way, and adds that "means
  must be available to initialize the clock at a date closer to the
  present". The floor is that means.
- The simple rule: choose the era that puts the timestamp within 68 years
  of the floor. In Go:

  ```go
  // fromNTP converts NTP seconds to Unix time, in the era within 68
  // years of pivot (the floor).
  func fromNTP(ts uint64, pivot time.Time) time.Time {
  	sec, frac := uint32(ts>>32), uint32(ts)
  	pivotNTP := uint32(pivot.Unix() + 2208988800) // wraps on purpose
  	unix := pivot.Unix() + int64(int32(sec-pivotNTP))
  	return time.Unix(unix, int64((uint64(frac)*1e9)>>32))
  }
  ```

  The prototype tests it at 2036-02-07 06:28:15 and 06:28:17 and in 2090.
  It works until the floor is more than 68 years old.
- Do not compute offsets by subtracting raw 64-bit NTP timestamps when the
  local clock is in 2000 and the server is in 2026; convert each one to
  `time.Time` first, as above. Our `T1` and `T4` are local `time.Time`
  values anyway.

### How often, and what the NTP Pool asks

- RFC 4330 section 10: a client "MUST NOT under any conditions use a poll
  interval less than 15 seconds", "SHOULD increase the poll interval using
  exponential backoff", and must let the operator configure servers. The
  same section suggests waiting 1 to 5 random minutes after power-up. We do
  not: one laptop does not cause a thundering herd, and the boot would wait
  for nothing. gokrazy waits 0 to 250 ms
  ([ntp.go line 102](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/cmd/ntp/ntp.go#L102)).
- RFC 4330 section 10 rule 5: a firmware default server "MUST be a server
  operated by the manufacturer or seller of the device or another server,
  but only with the operator's permission". RFC 8633 section 6.2 says the
  same, and points to RFC 4085 against hard-coded global IP addresses.
- The NTP Pool vendor page
  ([ntppool.org/en/vendors.html](https://www.ntppool.org/en/vendors.html)):
  "You must absolutely not use the default pool.ntp.org zone names as the
  default configuration in your application or appliance"; open-source
  projects "are of course particularly welcome", "but we ask that you get a
  vendor zone". Rules for SNTP clients there: handle KoD; "reasonable query
  intervals are typically from once or twice a day to a 4-5 times an hour";
  query at random times ("every 43200 seconds since boot is good, at
  midnight every day is bad"); re-query DNS when a server stops answering,
  "though not more often than once per hour".
- Cloudflare: "Cloudflare offers its version of NTP for free", on an
  anycast network, at `time.cloudflare.com`, and "does not implement leap
  smearing"
  ([NTP docs](https://developers.cloudflare.com/time-services/ntp/)).
  RFC 8633 section 3.7.1: do not mix smearing and non-smearing servers.
- So for fenice: default to `time.cloudflare.com`, and apply for a vendor
  zone (for example `N.fenice.pool.ntp.org`) if we want the pool. Keep the
  list in the board configuration so the operator can change it. Plan:
  one query at boot (with retries 64 s, 128 s, ... up to 1 h), then one
  every 12 h plus up to 1 h of random time.

### How many servers

- RFC 8633 section 3.2: with one source, "any issue with the time at the
  source will be passed on to the client"; with two that disagree, "it will
  be difficult to know which one is correct"; operators "SHOULD use at
  least four independent, diverse sources". It also warns that "if an
  attacker is in control of the network, the time coming from all servers
  could be compromised".
- RFC 5905 section 14 calls SNTP the choice for "clients with a single
  upstream server". The full selection, cluster and combine algorithms are
  what chrony is for.
- For M01: one request to each of up to 3 servers, then the median offset
  (with 2 replies, use them only if they agree within 1 s). This costs about
  15 lines and protects against one broken server (for example one that
  sends 2050). It does not help against an on-path attacker. If this seems
  too much for M01, "first valid reply wins" is acceptable, because the
  floor check already rejects the most common broken answer (a server that
  thinks it is 1900, 1970 or 2000).

### What an attacker can do, and what the floor protects against

- **Off-path attacker** (cannot see our packets): must guess the source
  port (16 bits, random per RFC 9109 when we do not bind) and the 64-bit
  nonce. RFC 9109 section 4 recommends a random port per request, a
  connected socket ("only packets from the specified remote socket will be
  received"), and closing the socket after the exchange. With these, forged
  replies and forged KoDs fail.
- **On-path attacker** (sees and changes packets, for example on the
  local network or at the ISP): plain SNTP has no defense. It can set any
  time it wants, within our checks. It can also drop replies (we stay at
  the floor) or delay them in one direction to shift the offset by up to
  half the added delay (RFC 8915 section 8.6, "delay attacks", applies even
  with NTS).
- **What the floor protects against:** a clock in the past. That covers an
  empty RTC battery, a reset CMOS, firmware that writes a default year
  (OVMF writes 1998 for an invalid date, below), a server that answers with
  a time before the image existed, and an attacker who tries to move us
  into the past (for example to make an expired certificate look valid, or
  to replay old signed data). It does **not** protect against a time in the
  future (tokens and certificates look expired; this is a denial of
  service) or against a time that is wrong but after the floor.
- RFC 8633 section 5.2 describes the "restart attack": an attacker sends a
  huge offset, the client exits, the supervisor restarts it, and the new
  process accepts any step. Our boot step accepts any forward step above
  the floor once per boot by design. The 12-hourly re-query should not
  step by more than some limit (for example 1000 s, the RFC 5905 panic
  threshold) without logging loudly.

### NTS, the later path

- NTS (RFC 8915) authenticates NTP with keys from a TLS 1.3 key exchange
  on TCP port 4460 (RFC 8915 sections 3 and 4, "conducted via TCP port
  4460").
- TLS needs a roughly right clock to check certificate validity. RFC 8915
  section 8.5 names this problem and lists mitigations: check whether the
  kernel says the time was set by trusted software ("a return code other
  than TIME_ERROR" from `ntp_adjtime`), save the time to disk once synced,
  and use several sources. The floor makes the first boot workable:
  certificates issued before the commit are "not yet valid" no more.
- Public NTS servers: Cloudflare `time.cloudflare.com`
  ([NTS docs](https://developers.cloudflare.com/time-services/nts/)),
  Netnod `nts.netnod.se` and per-city names such as `sth1.nts.netnod.se`,
  on port 4460 ([Netnod](https://www.netnod.se/nts/network-time-security)).
  Others are said to exist (PTB in Germany, System76); unverified.

## 4. Setting the clock from Go (standard library only)

### The calls

| Need | Standard library | Note |
|------|------------------|------|
| set absolute time, microseconds | `syscall.Settimeofday(&tv)` | `RawSyscall(SYS_SETTIMEOFDAY, tv, 0)`: the timezone is nil ([zsyscall_linux_amd64.go line 819](https://github.com/golang/go/blob/go1.27.4/src/syscall/zsyscall_linux_amd64.go#L819)) |
| set absolute time, nanoseconds | `syscall.Syscall(syscall.SYS_CLOCK_SETTIME, 0, uintptr(unsafe.Pointer(&ts)), 0)` | `SYS_CLOCK_SETTIME = 227` exists ([zsysnum_linux_amd64.go line 234](https://github.com/golang/go/blob/go1.27.4/src/syscall/zsysnum_linux_amd64.go#L234)); there is no `CLOCK_REALTIME` constant, use 0 |
| step by an offset, slew, read or set NTP status | `syscall.Adjtimex(&tx)` | exists ([zsyscall_linux_amd64.go line 293](https://github.com/golang/go/blob/go1.27.4/src/syscall/zsyscall_linux_amd64.go#L293)), with `syscall.Timex` ([ztypes_linux_amd64.go lines 32 to 57](https://github.com/golang/go/blob/go1.27.4/src/syscall/ztypes_linux_amd64.go#L32-L57)); the `ADJ_*` and `STA_*` names are missing, copy them from [include/uapi/linux/timex.h lines 139 to 203](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/uapi/linux/timex.h?h=v6.18.67#n139) |

`clock_adjtime` (syscall 305) has no constant in Go's amd64 table, but for
`CLOCK_REALTIME` it is the same as `adjtimex`.

The prototype's Linux file (compiled and vetted for `linux/amd64`; not run
on a real clock):

```go
const (
	adjMaxError  = 0x0004
	adjEstError  = 0x0008
	adjStatus    = 0x0010
	adjSetOffset = 0x0100
	adjNano      = 0x2000
	staUnsync    = 0x0040
	timeError    = 5
)

// RaiseToFloor sets CLOCK_REALTIME to floor if the clock is earlier.
func RaiseToFloor(floor time.Time) (raised bool, err error) {
	if !time.Now().Before(floor) {
		return false, nil
	}
	ts := syscall.NsecToTimespec(floor.UnixNano())
	_, _, e := syscall.Syscall(syscall.SYS_CLOCK_SETTIME, 0, uintptr(unsafe.Pointer(&ts)), 0)
	if e != 0 {
		return false, e
	}
	return true, nil
}

// StepBy adds d to CLOCK_REALTIME inside the kernel (ADJ_SETOFFSET).
func StepBy(d time.Duration) error {
	sec, nsec := int64(d/time.Second), int64(d%time.Second)
	if nsec < 0 { // the kernel wants -0.3 s as {-1, 700000000}
		sec--
		nsec += int64(time.Second)
	}
	tx := syscall.Timex{Modes: adjSetOffset | adjNano}
	tx.Time.Sec = sec
	tx.Time.Usec = nsec // with ADJ_NANO this field holds nanoseconds
	_, err := syscall.Adjtimex(&tx)
	return err
}

// Synced is the kernel's view. Modes 0 is read-only and needs no privilege.
func Synced() (bool, error) {
	var tx syscall.Timex
	state, err := syscall.Adjtimex(&tx)
	if err != nil {
		return false, err
	}
	return state != timeError && tx.Status&staUnsync == 0, nil
}
```

The `nsec < 0` rule and "ADJ_NANO uses nanoseconds in the microseconds
field" come from timesyncd
([timesyncd-manager.c lines 262 to 274](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd-manager.c#L262-L274))
and the kernel check that `tv_usec` must be non-negative
([timekeeping.c lines 2634 to 2650](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/timekeeping.c?h=v6.18.67#n2634)).

### Step or slew

- **Floor: `clock_settime`.** It is an absolute time, and a few
  microseconds of error do not matter.
- **SNTP at boot: `ADJ_SETOFFSET`.** The kernel adds the offset to the
  current time under its lock
  ([timekeeping.c lines 1481 to 1520 and 2739 to 2748](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/timekeeping.c?h=v6.18.67#n2739)),
  so the time spent between our measurement and the call is not lost.
  timesyncd steps this way for offsets of 0.4 s or more (`NTP_MAX_ADJUST`,
  [line 57](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd-manager.c#L57)).
- **Small later corrections: slew.** `adjtimex` with
  `Modes: 0x8001` (`ADJ_OFFSET_SINGLESHOT`, the old `adjtime()`) and the
  offset in microseconds. The kernel slews at most 500 us per second
  ([ntp.c lines 103 and 470 to 487](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/ntp.c?h=v6.18.67#n470)),
  so 0.4 s takes about 13 minutes. Every step clears an active slew
  (`time_adjust = 0` in `ntp_clear`).
- No PLL and no frequency correction in M01. That is chrony's job.

### Marking the clock "synced"

- To mark it: `adjtimex` with `ADJ_STATUS | ADJ_MAXERROR | ADJ_ESTERROR`,
  `Status` without `STA_UNSYNC`, and `Maxerror` in microseconds (for
  example root delay / 2 + root dispersion + delay / 2). It can be the same
  call as the step: the kernel applies `ADJ_SETOFFSET` first and the status
  after it ([timekeeping.c lines 2739 to 2751](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/timekeeping.c?h=v6.18.67#n2739)).
  BusyBox sets `maxerror` for the same reason: "without ADJ_MAXERROR ...
  kernel uses conservative maxerror value and quickly sets STA_UNSYNC"
  ([BusyBox networking/ntpd.c lines 1742 to 1750](https://git.busybox.net/busybox/tree/networking/ntpd.c?id=394f1002438211793dd23e2dba2ecb36c987eef6#n1742)).
- The effects: the kernel writes the RTC now and every 11 minutes; any
  program that reads `adjtimex` sees "synced"; after about 8.8 hours
  without a new call, the flag returns.
- **Recommendation for M01: do not mark it.** The answer is not
  authenticated. The issue says `feniced` should later "treat token and
  login expiry as unknown until the clock is synced (`adjtimex` with
  `STA_UNSYNC` clear)", and RFC 8915 section 8.5 tells NTS clients to treat
  "not TIME_ERROR" as "trusted software has already set the time". If
  plain SNTP cleared the flag, both would trust a time that an on-path
  attacker chose. Keep the SNTP result in fenice-init's own state for the
  health line instead. When chrony with NTS runs, it clears the flag.

### What a step does to Go

- Runtime timers, `time.Sleep`, `time.Ticker`, `time.After` and
  `context.WithTimeout` use `nanotime()`, which reads `CLOCK_MONOTONIC`
  ([runtime/sys_linux_amd64.s lines 222 and 270](https://github.com/golang/go/blob/go1.27.4/src/runtime/sys_linux_amd64.s#L270)).
  A wall-clock step does not move them. The kernel keeps
  `CLOCK_MONOTONIC` still on a step by changing `wall_to_monotonic` in the
  same update (timekeeping.c line 1455). A slew does change the
  monotonic rate slightly (up to 500 ppm).
- `time.Now()` reads both `CLOCK_REALTIME` and `CLOCK_MONOTONIC`
  ([runtime/time_linux_amd64.s lines 52 and 59](https://github.com/golang/go/blob/go1.27.4/src/runtime/time_linux_amd64.s#L52-L59)).
  The time package documents that "comparisons and subtractions" use the
  monotonic reading, so `time.Since(start)` and
  `time.Now().Before(deadline)` are "robust against wall clock resets"
  ([time/time.go lines 10 to 33](https://github.com/golang/go/blob/go1.27.4/src/time/time.go#L10-L33)).
- Network deadlines are converted with `time.Until(t)`
  ([internal/poll/fd_poll_runtime.go, setDeadlineImpl](https://github.com/golang/go/blob/go1.27.4/src/internal/poll/fd_poll_runtime.go)),
  which uses the monotonic reading if `t` has one. A deadline built from a
  wall time without a monotonic reading (for example `time.Unix(...)` or a
  time parsed from a file) moves with the step.
- What does move: log timestamps, file times, `time.Now().Format(...)`,
  and certificate checks (`x509.VerifyOptions.CurrentTime` defaults to
  `time.Now()`,
  [crypto/x509/verify.go lines 208 to 210 and 463](https://github.com/golang/go/blob/go1.27.4/src/crypto/x509/verify.go#L463)).
  The step's log line should print the old and the new time.
- A comparison with the floor uses the wall clock, because `time.Unix()`
  values have no monotonic reading. That is what we want.

### Privilege and seccomp

- Setting the time needs `CAP_SYS_TIME`: `cap_settime`
  ([security/commoncap.c lines 142 to 146](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/commoncap.c?h=v6.18.67#n142))
  and the `adjtimex` checks ("In order to modify anything, you gotta be
  super-user", [timekeeping.c lines 2613 to 2637](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/time/timekeeping.c?h=v6.18.67#n2613)).
  PID 1 runs as root with all capabilities, so this works.
- A read-only `adjtimex` (Modes 0) needs no capability (same lines), so an
  unprivileged `feniced` can read the sync state.
- `CONFIG_SECCOMP=y` only provides the feature. Nothing installs a filter
  on PID 1 today. If PID 1 later gets a seccomp filter or drops
  capabilities, it must keep `clock_settime`, `adjtimex` and
  `CAP_SYS_TIME`, or move the clock work to a child that keeps them
  (gokrazy and chrony both drop root but keep `CAP_SYS_TIME`).
- `crypto/rand.Read` (for the nonce) uses `getrandom`, which blocks until
  the kernel CRNG is ready; the kernel then actively generates entropy
  ([drivers/char/random.c lines 136 to 147](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/char/random.c?h=v6.18.67#n136)).
  By the time the uplink is up this is not a delay in practice
  (unverified on the laptop).

## 5. DNS

- Go's pure-Go resolver reads `/etc/resolv.conf`. If it is missing, the
  servers default to `127.0.0.1:53` and `[::1]:53`
  ([net/dnsconfig.go line 26](https://github.com/golang/go/blob/go1.27.4/src/net/dnsconfig.go#L26),
  [net/dnsconfig_unix.go lines 19 to 36](https://github.com/golang/go/blob/go1.27.4/src/net/dnsconfig_unix.go#L19-L36)),
  where nothing listens on the Host. It checks the file again at most every
  5 seconds
  ([net/dnsclient_unix.go line 430](https://github.com/golang/go/blob/go1.27.4/src/net/dnsclient_unix.go#L430)).
- In our image `/etc/resolv.conf` is a symlink to `../run/resolv.conf`
  (Buildroot skeleton), and `/etc/nsswitch.conf` says `hosts: files dns`.
  So the DHCP client of #42 should write the DNS servers from DHCP option 6
  to `/run/resolv.conf`, before the clock goroutine resolves names. Go
  picks it up without a restart.
- DHCP option 42 carries NTP servers. #42 could save them too; gokrazy uses
  them when present and falls back to its pool zone
  ([ntp.go lines 56 to 95](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/cmd/ntp/ntp.go#L56-L95)).
  They are as unauthenticated as everything else on the local network.
- A fixed IP address instead of a name avoids DNS, but RFC 4330 section 10
  rules 4 to 7 ask for names that are re-resolved, and RFC 8633 section
  6.2 points to RFC 4085 against hard-coded global addresses. Use names by
  default. An IP literal in the board configuration is fine for tests.
- Plain DNS does not need a correct clock, so the order DHCP -> DNS -> SNTP
  has no loop. DNSSEC validation and DNS over TLS or HTTPS do need a
  roughly right clock (signature and certificate validity). Go's resolver
  does no DNSSEC validation; the only related option is `trust-ad`, which
  sets the AD flag in queries
  ([net/dnsconfig_unix.go lines 116 to 117](https://github.com/golang/go/blob/go1.27.4/src/net/dnsconfig_unix.go#L116-L117)).
  The image has no CA certificates in `/etc/ssl` yet; NTS later needs
  them (or a pinned set).

## 6. chrony later (short)

- Buildroot 2026.11 packages chrony 4.9. It selects `libcap` and needs
  threads and an MMU. It adds `gnutls`, `nettle`, `libseccomp`, `libnss`
  and `libedit` only if those packages are enabled
  (`package/chrony/chrony.mk` and `Config.in` on the build machine). chrony
  needs "GnuTLS and Nettle" for NTS
  ([installation](https://chrony-project.org/doc/4.9/installation.html)),
  so NTS means turning on `BR2_PACKAGE_GNUTLS` and `BR2_PACKAGE_NETTLE`
  (Buildroot 2026.11 has GnuTLS 3.8.14 and Nettle 3.10.2) and a C library
  in the image.
- Size: not measured for Buildroot. As a rough indicator, Debian 13 arm64
  lists installed sizes of 760 KiB for chrony, 3623 KiB for libgnutls30,
  543 KiB for libnettle8 and 507 KiB for libhogweed6, plus GnuTLS's own
  dependencies (gmp, libtasn1, libunistring, libidn2, p11-kit)
  (`apt-cache show` on the build machine). Unverified for our build.
- Directives (chrony 4.9
  [chrony.conf](https://chrony-project.org/doc/4.9/chrony.conf.html)):
  - `server time.cloudflare.com iburst nts` and a second NTS operator.
  - `makestep 1 3`: step if the offset is larger than 1 s, but only in the
    first three updates ("step the system clock only on boot").
  - `rtcsync`: "On Linux, the RTC copy is performed by the kernel every 11
    minutes", that is, chrony clears `STA_UNSYNC` and the kernel writes.
  - `nocerttimecheck 1`: no certificate time checks until the first clock
    update. The floor alone is not enough: a server certificate renewed
    after the build has a `notBefore` later than the floor and looks "not
    yet valid". Many public certificates now live 90 days or less (not
    checked for these servers), so an image a few weeks old will often
    hit this. Keep `nocerttimecheck 1`; the floor
    still limits how far back an attacker can move the clock.
  - `ntsdumpdir /var/lib/chrony` once a data partition exists, so a restart
    does not need a new NTS-KE handshake.
- Run as a user: `chronyd -u chrony` drops root after start and needs
  libcap on Linux
  ([chronyd(8)](https://chrony-project.org/doc/4.9/chronyd.html)); the
  Buildroot package creates the `chrony` user. Run it in the foreground
  (`-n`, or `-d` to log to stderr) so fenice-init can supervise it.
- Supervision by fenice-init: start it in `host/chronyd/` with
  `SysProcAttr{UseCgroupFD: true}` (init-process-design.md section 8),
  restart with the same backoff as other services, and keep the floor step
  in fenice-init because it must happen before chrony starts. The Go SNTP
  code then goes away or stays as a fallback when chrony crash-loops.

## 7. How to test each piece

- **Unit tests, any OS (done in the prototype).** A fake server on
  `127.0.0.1:0` with `net.ListenPacket`, which answers each request with a
  function of the request. Cases that pass in the prototype:
  - a good reply from a server one year ahead: the offset is within 50 ms
    of one year;
  - LI 3; stratum 16; mode 3; zero transmit timestamp; root dispersion
    2 s; a server time of 2000-01-01 (before the floor): each is rejected
    with the right error;
  - stratum 0 with refid "RATE": a `KissError{Code: "RATE"}`;
  - a reply with a wrong origin, and a "DENY" KoD with a wrong origin:
    both ignored, the query times out;
  - a correct reply sent from a different port: never seen by the
    connected socket, the query times out;
  - `fromNTP(toNTP(t))` for 2026, both sides of 2036-02-07 06:28:16, and
    2090.

  Command: `go test ./...` in the prototype folder (1.6 s).
- **Unit tests, Linux only.** `RaiseToFloor` and `StepBy` change the real
  clock, so they cannot run in normal CI. Keep them behind a function
  variable (the test swaps in a fake setter), and test the decision logic
  (raise or not, step or slew, median of three) without syscalls.
- **QEMU.** Add `-rtc base=2000-01-01` to `tests/boot/run.sh` and expect
  the clock line, for example
  `BOOT_EXPECT='clock: floor=2026-12-15T11:01:12Z was=2000-01-01'` or the
  health line's `clock=ok`. Tested facts: q35 with OVMF honors the base
  (the guest saw 2000-01-01), and the kernel takes it as the boot time
  under TCG. OVMF would replace an *invalid* date with 1998-01-01: edk2
  checks the year against 1998 to 2097
  ([PcAtChipsetPkg.dec lines 72 to 83](https://github.com/tianocore/edk2/blob/873230250d05237f97054ceed30b45845c8eef0f/PcAtChipsetPkg/PcAtChipsetPkg.dec#L72-L83),
  [PcRtc.c lines 495 to 513 and 1301 to 1302](https://github.com/tianocore/edk2/blob/873230250d05237f97054ceed30b45845c8eef0f/PcAtChipsetPkg/PcatRealTimeClockRuntimeDxe/PcRtc.c#L1301)).
  This is upstream edk2; I did not check whether Debian's build changes
  these values. Both 2000 and 1998 are before the floor, so the test holds
  either way.
- **A second QEMU case** without `-rtc base` checks that the floor never
  moves a correct clock back: expect `... ok` and not `raised`.
- **No network in the test.** Today QEMU has no network device. After #42
  adds user networking, use `-netdev user,restrict=on`: "the guest will be
  isolated ... no guest IP packets will be routed over the host to the
  outside" ([qemu-options.hx, `restrict`](https://gitlab.com/qemu-project/qemu/-/blob/20c0565dea3cafee2ac9f1e9e28b4ee2b1df7746/qemu-options.hx#L3394-L3398)).
  Then SNTP fails, "clock fine" still holds, and the test proves that.
- **An end-to-end SNTP test in QEMU** (later, optional): run the fake
  server on the build machine and point the guest at the user-network
  host address (`10.0.2.2` by default, `host=` in the QEMU docs) with a
  non-privileged port from the board configuration. That slirp forwards
  such UDP to a service on the host's loopback is unverified.

## Pitfalls

- `CONFIG_RTC_HCTOSYS` is off, but the kernel reads the RTC anyway on x86.
  Do not add a rule that expects HCTOSYS; do not expect
  `/sys/class/rtc/rtc0/hctosys` to be `1`.
- Under KVM (Proxmox test VM, later Firecracker guests) the boot time comes
  from the host through kvmclock, not from the emulated RTC.
- RFC 4330's printed check "discard if LI is 0" is an error (erratum
  2263). Reject LI 3.
- Accept a KoD only with a matching origin, or anyone can switch off our
  servers.
- `settimeofday` and `clock_settime` set `STA_UNSYNC` again. If chrony or
  any code marks the clock synced, a later step by fenice-init silently
  undoes that.
- Clearing `STA_UNSYNC` makes the kernel write the RTC at once, not after
  11 minutes.
- `Timex.Time.Usec` holds nanoseconds when `ADJ_NANO` is set, and must not
  be negative.
- Buildroot's `SOURCE_DATE_EPOCH` would be the Buildroot release date in
  our setup, not our commit. Pass the commit time explicitly.
- `-buildvcs=false` in Buildroot means `vcs.time` is never in the binary.
- An empty `-X` value gives an image with no floor. Fail the build.
- Do not compute offsets from raw NTP timestamps across eras; convert to
  `time.Time` with the floor as pivot first.
- Do not use `pool.ntp.org` names as the default without a vendor zone.
- `time.Unix(...)` values have no monotonic reading. Deadlines made from
  them move with a clock step.
- The first log lines of stage 1 are printed before the floor step only if
  something logs before it. Keep the floor as the first step so every
  later line and every file copied to the tmpfs has a sane time.
- A dual-boot laptop with a local-time RTC would be off by the zone
  offset. The Host is dedicated; keep the RTC in UTC.

## Unverified claims

- That a KVM guest ignores `-rtc base=` for its boot time (read in kernel
  source only; no x86 KVM on the build machine).
- That Android has no boot-time step to its build-time floor (I found only
  the use as a lower bound for suggestions).
- Public NTS servers other than Cloudflare and Netnod (PTB, System76).
- Buildroot sizes of chrony with GnuTLS and Nettle (only Debian arm64
  sizes were read).
- That Debian's OVMF build keeps edk2's default valid-year range.
- That QEMU user networking forwards guest UDP for `10.0.2.2:port` to a
  service on the host's loopback.
- That `getrandom` causes no delay at boot on the real laptop.
- The `clock_linux.go` prototype was compiled and vetted, not run on a
  real clock.

## Sources

Kernel (Linux v6.18.67, stable tree; also read on the build machine under
`~/.cache/fenice/output/qemu-test/build/linux-6.18.67/`):

- `drivers/rtc/Kconfig`, `arch/x86/configs/x86_64_defconfig`,
  `arch/x86/kernel/rtc.c`, `arch/x86/kernel/x86_init.c`,
  `arch/x86/kernel/kvmclock.c`, `arch/x86/kvm/x86.c`,
  `kernel/time/timekeeping.c`, `kernel/time/ntp.c`, `kernel/time/time.c`,
  `include/linux/timex.h`, `include/uapi/linux/timex.h`,
  `security/commoncap.c`, `drivers/char/random.c`:
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67
- Resolved config: `~/.cache/fenice/output/qemu-test/build/linux-6.18.67/.config`
  lines 4044 to 4059.

Go (go1.27.4; also read under
`~/.cache/fenice/output/qemu-test/build/host-go-bin-1.27.4/src/`):

- https://github.com/golang/go/blob/go1.27.4/src/syscall/zsyscall_linux_amd64.go
- https://github.com/golang/go/blob/go1.27.4/src/syscall/zsysnum_linux_amd64.go
- https://github.com/golang/go/blob/go1.27.4/src/syscall/ztypes_linux_amd64.go
- https://github.com/golang/go/blob/go1.27.4/src/runtime/sys_linux_amd64.s
- https://github.com/golang/go/blob/go1.27.4/src/runtime/time_linux_amd64.s
- https://github.com/golang/go/blob/go1.27.4/src/time/time.go
- https://github.com/golang/go/blob/go1.27.4/src/internal/poll/fd_poll_runtime.go
- https://github.com/golang/go/blob/go1.27.4/src/crypto/x509/verify.go
- https://github.com/golang/go/blob/go1.27.4/src/net/dnsconfig.go
- https://github.com/golang/go/blob/go1.27.4/src/net/dnsconfig_unix.go
- https://github.com/golang/go/blob/go1.27.4/src/net/dnsclient_unix.go

RFCs and drafts:

- RFC 4330, SNTPv4: https://www.rfc-editor.org/rfc/rfc4330 (sections 3,
  4, 5, 8, 10); errata: https://www.rfc-editor.org/errata/rfc4330
  (erratum 2263)
- RFC 5905, NTPv4: https://www.rfc-editor.org/rfc/rfc5905 (sections 6,
  7.2, 7.3, 7.4, 8, 14)
- RFC 9109, NTP port randomization: https://www.rfc-editor.org/rfc/rfc9109
  (sections 3.1, 4)
- RFC 8633, NTP best current practices:
  https://www.rfc-editor.org/rfc/rfc8633 (sections 3.2, 3.6, 3.7.1, 5.1,
  5.2, 5.4, 6)
- RFC 8915, NTS: https://www.rfc-editor.org/rfc/rfc8915 (sections 3, 4,
  8.5, 8.6)
- draft-ietf-ntp-data-minimization-04 (expired):
  https://datatracker.ietf.org/doc/draft-ietf-ntp-data-minimization/

systemd (commit c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761):

- https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/core/clock-warp.c
- https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/core/main.c
- https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/clock-util.h
- https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/meson.build
- https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/meson_options.txt
- https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd.c
- https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/timesync/timesyncd-manager.c

Other prior art:

- gokrazy 451ecf75: https://github.com/gokrazy/gokrazy/tree/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8
- u-root aca3375e: https://github.com/u-root/u-root/tree/aca3375e54d86cfd673b660667f3593aa531130b
- LinuxKit 54450051: https://github.com/linuxkit/linuxkit/tree/544500516d62d21f98e74654c78cdb12524783fb/pkg/openntpd
- OpenWrt e526d44f: https://github.com/openwrt/openwrt/blob/e526d44ff31ec9492e4de86916fa67669ad14f6a/package/base-files/files/etc/init.d/sysfixtime
- BusyBox 394f1002: https://git.busybox.net/busybox/tree/networking/ntpd.c?id=394f1002438211793dd23e2dba2ecb36c987eef6
- AOSP frameworks/base 1cdfff55 (GitHub mirror):
  https://github.com/aosp-mirror/platform_frameworks_base/tree/1cdfff555f4a21f71ccc978290e2e212e2f8b168/services/core/java/com/android/server/timedetector

Build, firmware, emulator:

- Buildroot 2026.11 (`~/.cache/fenice/buildroot-2026.11/` on the build
  machine): `Makefile` lines 97 and 528 to 534, `package/pkg-golang.mk`
  lines 49 to 55, `package/chrony/`, `package/gnutls/gnutls.mk`,
  `package/nettle/nettle.mk`; online:
  https://gitlab.com/buildroot.org/buildroot/-/tree/2026.11
- Reproducible Builds, SOURCE_DATE_EPOCH:
  https://reproducible-builds.org/specs/source-date-epoch/ and
  https://reproducible-builds.org/docs/source-date-epoch/
- edk2 87323025:
  https://github.com/tianocore/edk2/tree/873230250d05237f97054ceed30b45845c8eef0f/PcAtChipsetPkg
- QEMU `qemu-options.hx` (`-rtc`, `-netdev user`), master 20c0565d:
  https://gitlab.com/qemu-project/qemu/-/blob/20c0565dea3cafee2ac9f1e9e28b4ee2b1df7746/qemu-options.hx

Services and daemons:

- NTP Pool, vendors: https://www.ntppool.org/en/vendors.html
- NTP Pool, use: https://www.ntppool.org/en/use.html
- Cloudflare NTP: https://developers.cloudflare.com/time-services/ntp/
- Cloudflare NTS: https://developers.cloudflare.com/time-services/nts/
- Netnod NTS: https://www.netnod.se/nts/network-time-security
- chrony 4.9: https://chrony-project.org/doc/4.9/chrony.conf.html,
  https://chrony-project.org/doc/4.9/chronyd.html,
  https://chrony-project.org/doc/4.9/installation.html

Experiments (on the build machine, 2026-12-15):

- The debug image `~/.cache/fenice/output/qemu-test-debug/images/fenice.efi`
  in QEMU 10.0.13, `-machine q35 -accel tcg -rtc base=2000-01-01`, OVMF
  2025.02 (Debian): `date -u` printed `Sat Jan  1 00:00:48 UTC 2000`,
  `hctosys` was `0`.
- The SNTP prototype (`sntp.go`, `sntp_test.go`, `clock_linux.go`,
  standard library only): `go test` passes on Go 1.27.5;
  `GOOS=linux GOARCH=amd64 go vet` passes. It is not in the repository.
