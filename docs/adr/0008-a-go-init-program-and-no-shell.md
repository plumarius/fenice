# A Go init program, and no shell on the Host

The Host has no shell (PLAN.md, must have 1). That means the normal image has
no `/bin/sh` and no other shell (`ash`, `bash`), no getty and no login, and
nothing that runs shell scripts. So the boot itself cannot be shell scripts.
`/init`, the first program the kernel starts, is `fenice-init`: a static Go
program from this repository (`cmd/fenice-init`), built by Buildroot and
installed by `os/package/fenice-init`. It mounts the kernel file systems,
runs the boot steps, and stays PID 1.

## Considered options

- **BusyBox init with `/etc/init.d` scripts** (Buildroot's default): every
  step is a shell script, so the image needs BusyBox's shell. A shell on the
  Host turns any way to run one command into a full session.
- **systemd**: large, needs a C library and many files, and does far more
  than one Host needs.
- **A small C init**: no Go runtime, but a second language and toolchain,
  and the later steps (DHCP, the clock) are simpler in Go.

## Consequences

- Every boot step is Go code in `internal/boot`, tested by `make test` in
  QEMU. Later steps (the uplink, the clock) add to it.
- Buildroot builds the program offline (`GOPROXY=off`) without a vendor
  folder, so `cmd/fenice-init` and `internal/boot` import only the standard
  library and the module's leaf packages. The layer test keeps them away from
  host and CLI code.
- If PID 1 exits, the kernel panics. `fenice-init` never returns, catches
  every signal (catching, not ignoring, so the programs it starts get the
  default actions back), and collects orphaned processes. It collects every
  child with one wait for any child, which takes the exit status that
  `exec.Cmd.Wait` needs (`Wait` then fails with `ECHILD`). So `fenice-init`
  starts each child with `boot.Reaper.Start`, which hands the status to the
  code that started the child, and never calls `exec.Cmd.Run`, `Output` or
  `Wait` (#40).
- A normal image has no BusyBox at all, and `scripts/check-rootfs` fails
  the build if a shell, a getty, a login or an empty password gets in.
  Debug builds (#41) add BusyBox back, and `fenice-init` itself runs the
  getty, because there is no other init to run it.
