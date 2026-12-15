# Issue #49: loading an image onto the Proxmox test VM

Date: 2026-12-15. Issue #49. How `make test-vm` (`tests/test-vm`) boots the
host disk image in the test VM with an API token and no root SSH, which
rights the token needs, and why the VM gets no boot options.

Versions checked: Proxmox VE `pve-manager/9.2.26` (the Perl API code
installed on the test host, `/usr/share/perl5/PVE`), QEMU `11.1.3` (the
`pve-qemu-kvm` that starts the VM), edk2 `master` for OVMF's boot manager,
Buildroot `2026.11` with genimage 20. Every step below ran against the real
test VM with the token, first by hand, then through `make test-vm`.

Facts about the home network (addresses, MAC address, VM id) are not in
this note. They are in the Site config on the Mac.

## 1. Can a token limited to one VM upload a disk?

No. The rights come from three places in the API code:

| Step | API call | Right the code checks | Source |
|---|---|---|---|
| Upload the file | `POST /nodes/{node}/storage/{storage}/upload`, `content=import` | `Datastore.AllocateTemplate` on `/storage/{storage}` | `API2/Storage/Status.pm`, method `upload` |
| Import it as a disk | `POST /nodes/{node}/qemu/{vmid}/config`, `scsi0=STORAGE:0,import-from=UPLOAD:import/NAME.raw` | `VM.Config.Disk` on the VM; `Datastore.AllocateSpace` on the disk's storage; `Datastore.AllocateSpace` or `Datastore.Audit` on the upload's storage | `API2/Qemu.pm`, `$check_storage_access`; `Storage.pm`, `check_volume_access` (an `import` volume needs read access to its storage) |
| Delete the old disk | the same call with `delete=unused0` | the VM's own disks need only the VM rights | `Storage.pm`, `check_volume_access` ("we are owner") |

So the token holds these rights, each on one path only:

| Path | Role | Rights |
|---|---|---|
| `/vms/<test VM>` | `FeniceTest` | `VM.Audit`, `VM.Console`, `VM.PowerMgmt`, `VM.Config.Disk` |
| `/storage/fenice-import` | `FeniceUpload` | `Datastore.AllocateTemplate`, `Datastore.Audit` |
| `/storage/local-lvm` | `FeniceDisk` | `Datastore.AllocateSpace` |

`fenice-import` is a directory storage made only for this, with the single
content type `import`:

```sh
pvesm add dir fenice-import --path /var/lib/fenice-import --content import \
  --create-base-path 1 --create-subdirs 1
```

A separate storage keeps the token away from `local`, which holds the
backups and ISO images: `Datastore.Audit` on `local` would list them.

What the token can still do, if someone takes it from the Mac:

- change, start and stop the test VM, and read its console;
- create disks on `local-lvm`, but only as disks of the test VM, because
  every disk change goes through the VM's config;
- upload files to `fenice-import`. That directory is on the Proxmox root
  file system, so large uploads could fill it. Deleting from a storage needs
  `Datastore.Allocate`, which the token does not have; an upload with the
  same name overwrites the file (`Status.pm`: "we simply overwrite the
  destination file if it already exists"), so the test keeps one file.

The token sees no other VM: a call for another VM's config answers 403.

The upload storage accepts the extensions `.ova`, `.qcow2`, `.raw` and
`.vmdk` (`Storage.pm`, `$UPLOAD_IMPORT_EXT_RE_1`), so the image is uploaded
as `fenice-test-vm.raw`.

## 2. Reading the serial console without losing lines

The VM's `serial0: socket` is a QEMU socket on the Proxmox host. Without
root SSH, the API reaches it through `termproxy`:

1. `POST /nodes/{node}/qemu/{vmid}/termproxy` with `serial=serial0` (right:
   `VM.Console`) starts `/usr/bin/termproxy ... -- qm terminal VMID -iface
   serial0` and answers with a port, a ticket and the user. With a token,
   the user is the token id (`USER@REALM!TOKENID`).
2. `GET .../vncwebsocket?port=PORT&vncticket=TICKET` with the token header
   and `Sec-WebSocket-Protocol: binary` upgrades to a WebSocket.
3. The first message is the login, `USER:TICKET\n`. termproxy answers
   `OK`, then `starting serial terminal on interface serial0`, then the
   console bytes.

A login message is about 380 bytes long, so it needs the 16-bit length form
of RFC 6455 (section 5.2). With the 7-bit form the server logs "received
websocket frame with RSV flags" and closes.

`qm terminal` fails when the VM does not run, so the console can connect
only after the start. QEMU's socket chardev drops output while no client
is connected. To lose no line, the VM starts with its CPU frozen:
`freeze: 1` in its config makes QEMU start with `-S` (status `prelaunch`).
After the console login, `POST .../status/resume` (right: `VM.PowerMgmt`)
lets the CPU run. The firmware's first screen then arrives on the console.
`freeze: 1` stays in the VM's config, so a start from the web interface
also waits for a "Resume".

## 3. The VM boots with empty load options

Decision 24 leaves one gap: the early microcode loader reads the firmware's
load options before the built-in command line replaces them, so a boot
entry with `dis_ucode_ldr` in its optional data would skip the microcode.

`make test-vm` makes no boot entry. OVMF makes one for the disk by itself,
and edk2's boot manager marks such an entry with a GUID in its optional
data (`MdeModulePkg/Library/UefiBootManagerLib/BmBoot.c`, in
`EfiBootManagerRefreshAllBootOption`: "Mark the boot option as added by BDS
by setting OptionalData to a special GUID"). When it boots an entry, it
passes the optional data as load options only if the entry is not one of
these (`EfiBootManagerBoot`: `if (!BmIsAutoCreateBootOption (BootOption))`).

The VM's EFI disk keeps the firmware's variables between runs, so a boot
entry made by hand would stay. The log line below shows whether the
options are still empty.

The boot logs show the result. The kernel prints the firmware's options as
`Command line:` and the line it uses as `Kernel command line:`. In QEMU and
in the test VM both logs have:

```
[    0.000000] Command line: 
[    0.040121] Kernel command line: console=ttyS0 kvm_intel.nested=0 noinitrd panic=10
```

## 4. One disk image for QEMU and the test VM

Before #49, `make test` showed a folder to QEMU as a FAT disk (`fat:` in
QEMU), so there was no file to upload. Now `make os` also writes
`bin/fenice-BOARD.img`: a GPT disk with one EFI system partition, FAT32, 64
MiB, holding `EFI/BOOT/BOOTX64.EFI`. Buildroot's genimage makes it in
`post-image.sh` (`os/board/common/genimage.cfg`), with the host packages
genimage, dosfstools and mtools. `make test` and `make test-vm` boot this
same file. FAT32 is what the UEFI specification asks for on the system
partition of a fixed disk (unverified: from memory, not read for this
note).

## 5. The run

```
$ make test-vm
go run ./tests/test-vm bin/fenice-qemu-test.img bin/fenice-qemu-test.test-vm.serial.log
uploading bin/fenice-qemu-test.img
starting the test VM
fenice: HEALTHY root=tmpfs cgroup2=ok uplink=eth0 clock=ok kvm=yes ucode=none
```

About 21 seconds in all, upload included. `kvm=yes` shows nested KVM; the
VM has the `hypervisor` CPU flag, so `ucode=none`, as
`docs/research/health-line.md` predicts. The clock line says `clock=ok`
and not `clock=raised`: Proxmox gives the VM the host's time in its RTC.

The serial log holds the VM's address, router and DNS server, so it stays
in `bin/` on the Mac. Copy only the health line into an issue.
