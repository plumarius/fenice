# The laptop hardware check (milestone 1b)

Date: 2026-12-16. Issues #211 to #218, PLAN.md milestone 1b, open questions
1 and 2, decision 20.

This note collects every result of milestone 1b. Section 1 holds what could
be read over ssh while the laptop still runs Proxmox. Those readings come
from the Proxmox kernel (7.0.14-28-pve), not from the fenice kernel, so they
settle nothing on their own: they show what to expect and where to look.
Section 3 is filled in on the laptop day.

## 1. Read under Proxmox, 2026-12-16

Every value below comes from `scripts/laptop-check` or from `journalctl -k`
on the laptop, read only.

| Item | Value |
|---|---|
| Machine | Dell Precision 5540, BIOS 1.12.0 (2021-06-10), UEFI, Secure Boot on |
| CPU | i7-9850H, family 6, stepping 13 |
| Microcode | firmware ships 0xea; Proxmox loads 0x104 early (`Updated early from: 0x000000ea`) |
| Boot entries | `BootOrder: 0000,0002,0003`: `proxmox` (shim), `USB NIC(IPV4)`, `USB NIC(IPV6)`; no `BootNext` |
| Power | `AC` (Mains) and a UCSI USB source; no battery |
| Watchdog | only `softdog` (`/dev/watchdog0`, "Software Watchdog"); Proxmox blacklists `iTCO_wdt` |
| PCH | CM246 LPC/eSPI `8086:a30e`, SMBus `8086:a323` (`i2c_i801`); no ACPI `WDAT` table |
| Thunderbolt | JHL6340 Alpine Ridge, security level `user`, no Thunderbolt devices attached |
| Uplink | RTL8153 `0bda:8153`, driver `r8152`, Dell MAC pass-through `98:e7:43:ad:2a:44` |
| CPU frequency | `intel_pstate` active, governor `powersave`, EPP `balance_performance`, `intel_idle` |
| THP | `madvise` (Proxmox) |
| `halt_poll_ns` | 200000 (the KVM default) |

### 1.1 GDS is off because of the Proxmox kernel build

`gather_data_sampling` says `Vulnerable` (#77). The reason is the build:
`/boot/config-7.0.14-28-pve` has `# CONFIG_MITIGATION_GDS is not set`. The
kernel prints plain "Vulnerable" when the mitigation is off; with missing
microcode it would say "Vulnerable: No microcode". The fenice kernel has
`CONFIG_MITIGATION_GDS=y`, and `os/kernel/rules.txt` now keeps it on. Under
the fenice kernel the expected line is `Mitigation: Microcode`. The laptop
run must still show it.

### 1.2 The uplink changes bus after a replug

The adapter is a USB-C adapter, not a Thunderbolt device. Its USB 2 lines go
to the chipset xHCI (`00:14.0`), and its USB 3 lines go to the xHCI inside the
Thunderbolt controller (`3a:00.0`). That second xHCI exists on PCIe only
while something is plugged in, and appears through native hotplug on root
port `00:1b.0` (`pciehp`). The journal shows both paths:

```
Nov 06 20:44:20  usb 1-5: new high-speed USB device ... using xhci_hcd     (boot)
Nov 19 16:17:07  r8152-cfgselector 1-5: USB disconnect
Nov 19 17:01:47  usb 4-1: new SuperSpeed USB device ... using xhci_hcd     (replug)
Dec 15 11:59:16  r8152-cfgselector 4-1: USB disconnect
Dec 15 15:41:57  usb 4-1: new SuperSpeed USB device ... using xhci_hcd     (replug)
```

So after a cold boot the uplink ran at USB 2 speed (480 Mbit/s, so less than
the adapter's 1 Gbit/s) for 13 days, and only a replug moved it to
SuperSpeed. #212 has to check which path the fenice kernel gets at boot, and
whether the Thunderbolt xHCI comes up without a replug. Both replugs under
Proxmox gave carrier within 3 seconds, with the same pass-through MAC.

### 1.3 The fenice kernel lacked the drivers

The resolved `.config` of the Dell Board had `# CONFIG_ITCO_WDT is not set`,
`# CONFIG_USB_RTL8152 is not set`, `# CONFIG_USB4 is not set` and
`# CONFIG_HOTPLUG_PCI_PCIE is not set`. #211 turns all four on in
`os/board/dell-precision-5540/linux.config`. `I2C_I801`, which registers the
TCO device on this chipset, was already on.

The screen would also have stayed blank: UEFI has no text mode, and the
kernel had no framebuffer console. #211 adds `SIMPLEDRM` and
`FRAMEBUFFER_CONSOLE` to the Dell Board, and the Dell debug build puts its
login prompt on `tty1` (`os/configs/dell_precision_5540_debug.fragment`),
since the shared debug fragment uses `ttyS0`. #204 decides which console the
Host keeps.

## 2. The laptop day

Two USB sticks: a Debian 13 live image, and the Dell debug build
(`make os BOARD=dell-precision-5540 DEBUG=1`, file
`bin/fenice-dell-precision-5540-debug.img`). Turn Secure Boot off in the BIOS
first. The VMs on Proxmox are down while the laptop runs from a stick.

The debug build shows the kernel messages, the health line and a login
prompt (root, no password) on the screen. To bring the
`laptop-check` output back to the Mac, use BusyBox `nc`:

```
Mac:     nc -l 9000 < scripts/laptop-check           # send the script
laptop:  nc MAC-ADDRESS 9000 > /tmp/laptop-check
Mac:     nc -l 9000 > laptop-check-fenice.txt         # receive the output
laptop:  sh /tmp/laptop-check | nc MAC-ADDRESS 9000
```

| Issue | Stick | Steps |
|---|---|---|
| #216 microcode, #77 GDS, #174 CPU | fenice debug | boot, run `laptop-check` |
| #212 uplink | fenice debug | boot with the adapter plugged in; unplug, wait 10 s, replug; boot with the adapter out and plug it in after the login prompt. Each time: `ip link`, the uplink's bus path, and whether DHCP works |
| #213 watchdog | fenice debug | `cat /sys/class/watchdog/watchdog*/identity`; open the iTCO device and stop feeding it, such as `exec 3> /dev/watchdog1` and wait; time the reset; after the reboot read `bootstatus` |
| #214 `BootNext` | Debian live | add an entry for the debug build's EFI file, `efibootmgr -n XXXX`, reboot twice, read `BootCurrent` each time; then point `BootNext` at a missing file |
| #215 AC loss | none | set the BIOS option, cut AC while running and while off, and see if it powers on; check the BIOS clock and settings after |
| #204 console | fenice debug | see what the screen shows with no `console=` |

## 3. Results on the laptop

Not done yet.
