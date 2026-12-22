# The Mac reaches the VMs through feniced, not through a route

Today the Mac reaches the VMs through a route on the Mac
(`networksetup -setadditionalroutes`, PLAN.md decision 10), and
`feniced` accepts only the Mac's address (PLAN.md section 4). Both
assume the Mac and the Host share a LAN.

A cloud Host (ADR 0016) is on the internet. The Mac's address changes,
and the VM addresses exist only inside the Host, so a route has nowhere
to go without a tunnel. The route also has a problem at home: PLAN.md
question 7 says it stays active on other networks, so `ssh` to a VM
address there reaches whatever answers.

## Decision

- **The Mac reaches a VM only through `feniced`'s TLS connection**
  (ADR 0006). `feniced` gets a streaming call that carries one TCP
  connection to one port of one VM. The CLI exposes it as a
  `ProxyCommand`:

  ```
  # ~/.ssh/config.d/fenice, written by fenice (milestone 4)
  Host fowl
    HostKeyAlias fenice-fowl
    ProxyCommand /usr/local/bin/fenice proxy fowl 22
  ```

  This is a sketch. The real block also pins the host key file, turns off
  the agent, X11 and every forward, and offers only the VM's key (#298;
  `docs/research/ssh-client-hostile-guest.md`, section 11.1).

  `ssh`, `scp` and `rsync` work through it. Remote editors whose client
  trusts the VM, such as VS Code Remote SSH, are not supported (PLAN.md
  decision 13); editing happens inside the VM, in a terminal or in
  code-server in the browser. The block clears every forward, also
  one given on the command line, so a web server in a VM is reached only
  through a forward that `fenice` opens on purpose, such as `fenice code`
  (#300).
- **The same path at home and in the cloud.** There is no route on the
  Mac anywhere, so question 7 goes away, and the VM prefixes (ADR 0017)
  never collide with a network the Mac is on.
- **One open port on the Host: `feniced`'s TCP port.** It answers on
  every address, because a cloud Host cannot know the Mac's address. An
  unknown client is refused in the TLS handshake, before any HTTP request
  (ADR 0006). nftables limits new connections per source address, so a
  stranger cannot exhaust `feniced` with handshakes.
- **`feniced` dials from inside the VM's network namespace**, from the
  gateway address on `tap0`, to the guest address only. The root
  namespace still never talks to a VM (ADR 0013). The VM namespace's
  input table stays stateless: `feniced` binds each forward's socket to a
  port from a reserved range that the VM's resolver never uses, and one rule
  accepts TCP from the guest to that range only (ADR 0013, "The VM
  namespace"). A guest can reach no other socket in the namespace.
- **Only the VM's own guest address.** The call names a VM and a port;
  `feniced` computes the address. A client cannot name a host, the LAN,
  another VM or the metadata server.
- **Every forward is logged**: the client key, the VM, the port, the
  start, the end and the bytes each way.
- **The scoped client keys of milestone 11** decide per key which VMs
  and ports it may forward to.

## Considered options

- **WireGuard in the Host, and the WireGuard app on the Mac.** The port
  is silent: it never answers a packet without a valid key, so a scan
  sees nothing. But it adds `CONFIG_WIREGUARD` and a second key type to
  the Host, needs admin rights and a route on the Mac, and keeps both
  question 7 and the prefix collisions.
- **WireGuard in the Host, and WireGuard built into the `fenice` CLI**
  (as Fly.io's `flyctl` does). Silent port, no route and no admin rights.
  But WireGuard code then lives on both sides, next to the TLS that
  `feniced` needs anyway. This is the upgrade path if a port that
  strangers can see becomes a problem.
- **Tailscale or Headscale.** A coordination server sees which machines
  talk, and `tailscaled` is a large program on a Host that should stay
  small.
- **Port forwards on the Host (DNAT) for SSH.** One public port per VM,
  each reaching the guest's SSH server straight from the internet.

## Consequences

- PLAN.md decision 10 (the route on the Mac), question 7, and the rule
  that `feniced` accepts only the Mac's address change. #48 no longer
  needs a reservation for the Mac.
- The data of each forward goes through `feniced` and the TLS
  connection, so it is encrypted twice (TLS, then SSH). For one user this
  costs little CPU. Each `fenice proxy` opens its own connection, so one
  busy forward does not slow another.
- A stranger can see that a TLS port is open, and the code a stranger
  reaches is Go's `crypto/tls` handshake. A test shows that a client
  without a pinned key gets no HTTP response and no forward.
- Tests, each showing the attack fails (ADR 0011):
  - A forward to a VM name that does not exist, or to a port above
    65535, is refused.
  - From inside a VM, a connection to the gateway address on any port
    other than DNS is still dropped.
  - A forward reaches only the named VM: the test runs a listener on a
    second VM and on the Host, and neither sees a connection.
