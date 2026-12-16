# How agents create and drive sandboxes, and what fenice should offer them

Date: 2026-12-16. Issue #148. PLAN.md section 2 (must have 12, "Not in
version 1"), section 3, decisions 7, 12, 17, 19 and 30, and section 9
(milestones 3, 3b and 3c), and THREAT_MODEL.md sections 1, 2 and 3.

## Question

Agents that test untrusted code need sandboxes they can create, run
commands in, reset and throw away. fenice will have such VMs after
milestones 3b and 3c. This note asks what interface agents should use to
drive them, next to the `fenice` CLI:

1. **SDKs agents already use.** What the E2B, Daytona and Modal sandbox
   calls do (create, run a command, read and write files, snapshot, pause
   and resume, kill, network rules), and which of them fenice can serve with
   M03b and M03c.
2. **MCP.** Is there a common MCP server shape for sandboxes? What do Claude
   Code and Codex expect from a sandbox or a remote environment?
3. **Anthropic's defending-code-reference-harness.** How it starts,
   isolates and resets its containers, and what a fenice backend for it
   would need.
4. **Where the orchestrating agent runs**, on the Mac or inside a VM, when a
   VM must never reach `feniced` (THREAT_MODEL.md section 3).
5. **A proposal:** an E2B-compatible API, an MCP server on the Mac, or only
   the CLI, with the cost and the risk of each.

All code facts come from shallow clones made on 2026-12-16:

| Repository | Commit | Version |
|---|---|---|
| `e2b-dev/E2B` (SDKs, API spec) | `9012acf` | JS and Python SDK 2.68.0 |
| `e2b-dev/infra` (now named E2B Runtime) | `d99bd4e` | |
| `e2b-dev/mcp-server` | `dba8743` | deprecated |
| `daytona/clients` (SDKs, CLI, MCP) | `029e950` | TypeScript SDK `2.0.0-alpha.1` in the tree |
| `modal-labs/modal-client` | `91db942` | 1.7.0 |
| `modelcontextprotocol/modelcontextprotocol` | `583690b` | specification 2026-07-28 |
| `openai/codex` | `3cf6869` | |
| `anthropics/defending-code-reference-harness` | `d3bea6b` | |

The Claude Code and Codex documentation was read on 2026-12-16 from
`code.claude.com/docs` and `learn.chatgpt.com/docs`. Nothing was run:
fenice has no `feniced` yet, and no downloaded script was executed.

## Result

- **All three SDKs have the same shape: a control-plane API for the
  lifecycle, and a guest agent inside the sandbox for commands and files.**
  E2B's control plane is a REST API with an `X-API-Key` header; commands and
  files go to `envd`, an agent inside every VM that speaks Connect RPC on
  port 49983. Daytona has a "toolbox" in the guest, and Modal a command
  router. fenice has no guest agent in v1 (decision 17); its equivalent is
  `sshd` in the base image, reached from the Mac over SSH.
- **M03, M03b and M03c cover most lifecycle calls, with different names.**
  E2B `kill()` and Modal `terminate()` destroy a sandbox: that is
  `fenice delete`, not `fenice kill`. `fenice kill` (cut the network, pause,
  keep the evidence) has no counterpart in any of the three SDKs. `fork`
  matches E2B and Daytona `fork`; `reset` has no direct counterpart. The
  egress allowlist (#119) matches E2B `allowOut` and `denyOut`, Daytona's
  network policy and Modal's outbound policy. Real gaps: a lifetime limit
  (E2B `timeoutMs`, Modal `timeout`), capturing a disk as a new image
  (Daytona `captureImage`, Modal `snapshot_filesystem`, the harness's
  `docker commit`), and command and file calls with structured results.
- **MCP has no standard sandbox shape.** The specification defines tools,
  not sandboxes, and says tool annotations are untrusted hints. The one
  maintained sandbox server that was found, Daytona's, uses eight tools:
  `sandbox_exec`, three process tools, and four file tools, plus create,
  list and delete in its project-wide variant. Daytona's own ADR says its
  scoping options "are usability controls, not authorization boundaries".
- **Claude Code and Codex do not need a sandbox API.** Both expect to run
  inside the isolation: Claude Code's docs list "microVMs such as
  Firecracker" as the strongest option, and Codex connects to a remote
  host over SSH. Claude Code's self-hosted cloud environments (beta, Team
  and Enterprise plans) do have a hook, `spawn-runner`, that could start one
  fenice VM per session.
- **The reference harness maps well onto fenice.** Its orchestrator is
  trusted code on the host that never runs model-chosen commands; each agent
  runs `claude -p` inside a gVisor container on a Docker network whose only
  way out is a proxy that allows `api.anthropic.com:443`; a fresh container
  from the same image re-checks each crash. With fenice: the orchestrator
  runs on the Mac, `docker run` becomes `fenice create` with
  `egress: allowlist`, `docker exec` becomes SSH, a fresh container becomes a
  fork of a clean snapshot. Two things need care: the harness puts the API
  key in the sandbox's environment, and a VM made for forking must hold no
  credentials (#125, decision 6); and `docker commit` needs a disk capture
  that fenice does not plan yet.
- **The orchestrating agent belongs on the Mac.** Every way for an agent
  inside a VM to drive `feniced` either lets a VM talk to `feniced`
  (forbidden by THREAT_MODEL.md section 3) or adds a new Host process that a
  VM can reach. The Mac-side choice has its own risk, which THREAT_MODEL.md
  section 2 does not list yet: an agent on the Mac reads output that a VM
  controls, and can be steered by it. Only `feniced` can limit what that
  agent may do, with a client key that allows some calls on some VMs.
- **Recommendation:** no E2B-compatible API. Now (M03): the CLI with
  `--json`, plus SSH, which agents on the Mac can already use. After M03c:
  scoped client keys in `feniced`, then a small stdio MCP server on the Mac
  (`fenice mcp`) that uses such a key and offers only agent-VM tools.

## 1. The sandbox SDKs

### 1.1 E2B

E2B runs Firecracker microVMs. The open source backend (`e2b-dev/infra`,
now "E2B Runtime") contains "the control-plane API, the per-node
orchestrator that drives Firecracker, the agent that runs inside every VM,
the edge router for sandbox traffic, and the template builder". A
single-machine package, E2B Embed, runs the whole stack with
`docker compose up -d --wait` on "a Linux host you own".

An agent talks to two endpoints:

- **The control plane**, `https://api.e2b.app` by default (`E2B_DOMAIN`
  changes the domain). The OpenAPI spec has 100 paths with 122 operations;
  17 paths are about sandboxes. Authentication is an `X-API-Key` header.
- **`envd` inside the VM**, at `https://49983-<sandboxID>.e2b.app`, reached
  through E2B's edge proxy. It serves two Connect RPC services, `Process`
  (`Start`, `Connect`, `SendInput`, `SendSignal`, and others) and
  `Filesystem` (`Stat`, `ListDir`, `MakeDir`, `Move`, `Remove`, `WatchDir`).
  The SDK sends a per-sandbox `X-Access-Token` header.

An SDK call, from the JS SDK's own doc comments:

```ts
import { Sandbox } from 'e2b'

const sandbox = await Sandbox.create({
  network: {
    allowOut: ['api.example.com'],
    denyOut: ({ allTraffic }) => [allTraffic],   // allTraffic is "0.0.0.0/0"
  },
})
await sandbox.commands.run('python3 -m http.server 3000', { background: true })
await sandbox.files.write('/app/state.json', '{"step": 1}')
const snapshot = await sandbox.createSnapshot({ name: 'my-snapshot' })
const [fork1, fork2] = await sandbox.fork({ count: 2 })
await sandbox.kill()
```

What each lifecycle call does, from the SDK's doc comments:

- `Sandbox.create(template, opts)`: `POST /v2/sandboxes`. A template is a
  prepared image; `timeoutMs` sets when the sandbox is killed by itself
  (at most 24 hours on the Pro plan).
- `pause()`: "memory and filesystem" by default; `mode: 'filesystem'` keeps
  only the disk, and the next resume cold-boots.
- `connect()`: "If the sandbox is paused, it will be automatically resumed."
- `createSnapshot()`: pauses the sandbox, saves memory and disk; "Snapshots
  are persistent and survive sandbox deletion", and
  `Sandbox.create(snapshotId)` starts a new sandbox from one.
- `fork({ count })`: "The sandbox is checkpointed in place (briefly paused,
  snapshotted with its full memory state, and resumed ...) and `count` new
  sandboxes are created from that snapshot."
- `kill()`: `DELETE /sandboxes/{sandboxID}`. It destroys the sandbox.
- `updateNetwork()`: `PUT /sandboxes/{sandboxID}/network`. "Replaces the
  current egress configuration atomically."
- `network.rules`: per-domain rules that add headers to outgoing HTTP
  requests, for example to inject a token the sandbox never sees.

`docs/research/similar-projects.md` already describes how E2B matches
`allowOut` names (by HTTP `Host` and TLS SNI), and
`docs/research/tls-interception-proxy.md` its TLS proxy.

E2B also has an `mcp` option on `create`. It is the other direction: it
starts an "MCP gateway" inside the sandbox, so the sandbox hosts other MCP
servers. It does not offer the sandbox as tools.

### 1.2 Daytona

Daytona moved its core development to a private codebase in June 2026
(the `daytonaio/daytona` README). The SDKs, the CLI and the MCP tools are
public in `daytona/clients`. Its sandboxes are OCI images with a "toolbox"
service inside; `sandbox.fs` and `sandbox.process` call that toolbox.

The TypeScript SDK's README quick start:

```ts
const daytona = new Daytona({ apiKey: 'dtn_...' })
await daytona.v2.images.pull('python:3.12', { name: 'py312' })
const sandbox = await daytona.v2.create('py312', { waitSeconds: 60 })
const result = await sandbox.exec('python -V')
await daytona.v2.delete(sandbox)
```

The `Sandbox` class has `exec`, `start`, `stop`, `pause` ("with its
memory"; only for a sandbox created with `persistent: true`), `resume`,
`restart`, `fork`, `delete`, `captureImage` ("Snapshot this sandbox's
filesystem as a new Image"), and `getNetworkPolicy`, `updateNetworkPolicy`
and `resetNetworkPolicy`. The network policy has `blockAll`, `allowCidrs`,
`allowDomains` and an optional forward proxy. The API reports it as a
`desired` and an `applied` policy, and an update needs an `If-Match`
value. That is the same idea as fenice's Spec and Status (ADR 0005).

### 1.3 Modal

`Sandbox.create(...)` in `py/modal/sandbox/_sandbox.py` takes an image,
`timeout` (300 seconds by default), `idle_timeout`, `cpu`, `memory`,
`block_network`, `outbound_policy` and `runtime`, which is `"gvisor"` or
`"vm"`. The other calls are `exec`, `filesystem` (`read_bytes`,
`write_bytes`, `copy_from_local`, and others), `snapshot_filesystem` (an
image, kept 30 days by default), `terminate`, `set_outbound_policy`, and
experimental `_experimental_pause`, `_experimental_resume`,
`_experimental_snapshot` (memory) and `_experimental_from_snapshot`.

### 1.4 Each call next to fenice

"Plan" names the fenice issue. Names in `code` that are not in an issue
are proposals of this note.

| Call | E2B | Daytona | Modal | fenice |
|---|---|---|---|---|
| Create | `Sandbox.create(template)` | `create(image)` | `Sandbox.create(image=...)` | `fenice create` (M03); images in M04. No lifetime limit |
| Run a command | `commands.run()` via `envd` | `exec()` via the toolbox | `exec()` | No API call. `ssh <vm> <command>` from the Mac (decision 17) |
| Read and write files | `files.read()`, `files.write()` via `envd` | `fs` via the toolbox | `filesystem.read_bytes()` and others | No API call. `ssh <vm> cat`, `scp`. The Host never mounts a guest disk (M04) |
| Snapshot (memory) | `createSnapshot()` | (pause only) | `_experimental_snapshot()` | `fenice snapshot` (#126, M03c) |
| Snapshot (disk only) | `createSnapshot({ mode: 'filesystem' })` | `captureImage()` | `snapshot_filesystem()` | Not planned. Gap |
| Pause | `pause()` | `pause()` | `_experimental_pause()` | Suspend (#81, M03c). `fenice kill` also pauses (#122) |
| Resume | `connect()` | `resume()` | `_experimental_resume()` | Resume (#81) |
| Fork | `fork({ count })` | `fork()` | `_experimental_from_snapshot()` | `fenice fork vm@snap --count N` (#126) |
| Reset | (create from a snapshot) | (none found) | (none found) | `fenice reset` (#126) |
| Destroy | `kill()` | `delete()` | `terminate()` | `fenice delete` (M03) |
| Stop and keep evidence | (none) | (none) | (none) | `fenice kill` (#122, M03b) |
| Network rules | `allowOut`, `denyOut`, `updateNetwork()` | `updateNetworkPolicy()` | `block_network`, `outbound_policy` | `egress: allowlist` and `egress: none` (#119, #120, #121, M03b). Change on a running VM: #119 decision 3 |
| Network log | (sandbox logs only) | (not checked) | (not checked) | `fenice log --json` (#123, M03b) |
| Lifetime limit | `timeoutMs`, `setTimeout()` | lifecycle policy | `timeout`, `idle_timeout` | Not planned. Gap |

What M03b and M03c can serve: create, destroy, network rules, the network
log, the stop that keeps evidence, snapshot, pause, resume, fork and reset.
What they cannot: commands and files with structured results (exit code,
stdout, stderr), a lifetime limit, and a disk capture.

Fork has one more condition in fenice that the SDK docs do not mention:
every copy must get new random state and keys (#125, decision 1). I did not
find how E2B does this; see "Claims not verified".

## 2. MCP

### 2.1 The specification

The specification (version 2026-07-28) defines tools as named functions
with an `inputSchema`, an optional `outputSchema` and optional
`annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`,
`openWorldHint`). It defines no sandbox tools. Three rules matter here:

- "clients **MUST** consider tool annotations to be untrusted unless they
  come from trusted servers."
- "there **SHOULD** always be a human in the loop with the ability to deny
  tool invocations."
- For authorization, "Implementations using an STDIO transport **SHOULD
  NOT** follow this specification, and instead retrieve credentials from
  the environment." A stdio server runs as a subprocess of the client.

### 2.2 The shapes in use

- **Daytona** (`daytona/clients`, `mcp/`, ADR 0007). Two servers share eight
  tools: `sandbox_exec`, `sandbox_process_list`, `sandbox_process_logs`,
  `sandbox_process_kill`, `sandbox_read_file`, `sandbox_write_file`,
  `sandbox_edit_file`, `sandbox_list_files`. The project-wide server adds a
  `sandbox` input to each tool, and adds create, list, delete, link tools and
  API tools. "Long commands return a process ID to continue reading rather
  than being killed when a call's wait ends. Results are bounded so logs
  cannot fill the conversation." The ADR also says: "API-write and
  one-sandbox selectors are usability controls, not authorization
  boundaries. Approval policy remains the client's job."
- **E2B's MCP server** has one tool, `run_code` ("Run python code in a
  secure sandbox by E2B"), and its README says it is deprecated.

So the common shape, as far as one maintained server shows, is: one exec
tool that returns a process ID for long commands, process tools, file
tools, and lifecycle tools only in the wider variant.

### 2.3 Claude Code

Claude Code's docs ("Choose a sandbox environment") compare a sandboxed Bash
tool, the sandbox runtime, dev containers, custom containers, virtual
machines and cloud sessions. They say the Bash sandbox "isn't a security
boundary", and for a VM: "A dedicated virtual machine provides the
strongest separation ... Options include cloud instances, local
hypervisors, and microVMs such as Firecracker." So Claude Code expects to
run inside the isolation, as it does today in a fenice VM. It does not
expect an API to create one.

Two parts are closer to an interface:

- **MCP servers**: `claude mcp add --transport stdio <name> -- <command>`
  adds a local server. The docs say local MCP servers "run outside the
  sandbox, with the same access you have".
- **Self-hosted environments** (public beta, Team and Enterprise plans).
  Anthropic's control plane queues a cloud session; a "runner" on your
  machine claims it and runs Claude Code. In on-demand mode, an
  orchestrator runs a `spawn-runner` hook once per session, and "Your hook
  submits a workload to your platform: a Kubernetes Job, an EC2 instance, a
  Nomad dispatch." The hook gets a single-use work order (a JWT) and must
  return within 60 seconds. All runner traffic is outbound HTTPS to
  `api.anthropic.com` and the git host; "Anthropic never connects into your
  network." A fenice hook on the Mac could run `fenice create`, then copy the
  work order into the new VM over SSH. The environment secret would stay on
  the Mac.

### 2.4 Codex

Codex sandboxes the commands it starts with Seatbelt on macOS and
bubblewrap on Linux ("Sandbox" docs). For remote work it has two paths:

- **An SSH host** ("Remote connections", "Set up a dev box"): the ChatGPT
  desktop app adds projects from a host in `~/.ssh/config`, and "Codex's
  remote app server and tools run on the host". A fenice VM is such a host.
- **`codex exec-server`** (`codex-rs/exec-server/README.md`): a JSON-RPC
  server for processes and files (`process/start`, `process/read`,
  `fs/readFile`, `fs/writeFile`, and others) over WebSocket, with an
  optional bearer token. The Codex harness connects to it as an
  "environment".

Both put a Codex program inside the VM and a client on the Mac. Neither
asks for a sandbox lifecycle API.

## 3. defending-code-reference-harness

### 3.1 How it starts, isolates and resets containers

From `harness/sandbox.py`, `harness/docker_ops.py`, `harness/grade.py`,
`scripts/egress_proxy.py` and `docs/agent-sandbox.md`:

- **The orchestrator is trusted and runs on the host.** "The orchestration
  code (the `vuln-pipeline` process itself) is trusted and never runs
  target code or model-chosen commands."
- **One container per agent and phase.** `agent_container()` runs
  `docker run -dit --runtime runsc --network vp-internal --memory 4g <image>
  /bin/bash`, checks with `docker inspect` that the runtime really is
  `runsc`, and removes the container with `docker rm -f` on exit.
- **The agent runs inside the container**: `docker exec -i ... <container>
  claude -p --output-format stream-json --permission-mode bypassPermissions
  ...`. Bypass is used only because gVisor and the proxy are the boundary.
- **Files cross with `docker exec`**, not `docker cp`: `cat <path>` to read,
  `sh -c 'cat > "$1"'` to write, because "host-side `docker cp` can't
  reach gVisor's tmpfs".
- **Network**: the `vp-internal` network is a Docker `--internal` network
  with no route out. A proxy container on it allows only `CONNECT` to
  listed `host:port` pairs (default `api.anthropic.com:443`) and logs each
  denial. Containers that only run target code get `--network none`.
- **The API key is in the container's environment** (`ANTHROPIC_API_KEY`
  or Bedrock keys). The patch grader runs target code with no key and no
  network.
- **Reset is a fresh container.** `grade.py`: "Fresh container from the
  SAME image ... A fresh container from the same tag is pristine. Only the
  PoC bytes cross the boundary." The re-attack step uses `docker commit` to
  turn a patched container into a new image.
- **It runs in parallel**: `--runs 8 --parallel` starts eight agents at
  once.

The harness's blog post says: "run the target and its PoCs in a microVM
(like Firecracker) or a full VM with egress locked down", and "snapshot the
environment and remove its network access ... Load the snapshot at the
start of each run".

### 3.2 What a fenice backend would need

The harness calls Docker only in `docker_ops.py`, so a backend replaces
those functions. The fenice commands below are the planned ones; flags not
in an issue are proposals.

| Harness call | Docker today | fenice backend |
|---|---|---|
| `build` | `docker build -t <tag> <dir>` | Build a disk image elsewhere, then `fenice image push` (M04) |
| `run` | `docker run -dit --runtime runsc --network vp-internal --memory 4g <img> /bin/bash` | `fenice create find-1 --image <img> --mem 4G` with `egress: allowlist` and `api.anthropic.com:443` (#119) |
| `run` with `network="none"` | `--network none` | `egress: none` (#119, decision 4) |
| `exec_sh` | `docker exec <c> sh -c <cmd>` | `ssh find-1 <cmd>`. SSH joins its arguments into one remote shell line, so the command must be quoted once, on purpose |
| `read_file` | `docker exec <c> cat <path>` | `ssh find-1 cat <path>` |
| `write_file` | `docker exec -i <c> sh -c 'cat > "$1"' _ <path>` | `ssh find-1 'cat > /tmp/poc.bin' < poc.bin` |
| `run_agent` | `docker exec -i ... claude -p --output-format stream-json ...` | The same command over `ssh`, reading stream-json from stdout |
| `rm` | `docker rm -f <c>` | `fenice delete find-1` |
| Fresh container to grade | `docker run` from the same tag | `fenice fork target@clean --count 1`, or a new VM from the base image |
| `commit` | `docker commit <c> <tag>` | A disk capture as a new base image. Not planned (gap) |
| Runtime check | `docker inspect` shows `runsc` | `fenice list --json` shows the VM and its Network policy |

Three conditions:

1. **Credentials and snapshots.** The harness gives each agent container
   the API key. A memory snapshot holds every secret in guest RAM, and #125
   says a VM made for forking must hold none. So the backend takes the
   `clean` snapshot before any key is in the VM, and passes the key after
   each fork, over SSH on stdin, never as a command argument. With the TLS
   proxy (#112), the VM would hold only a placeholder.
2. **Capacity.** Eight agents with 4 GB each need 32 GB of guest memory.
   The Host's memory limits (#79) and the Shared pool (ADR 0010) decide how
   many fit.
3. **Where the orchestrator runs.** It runs on the Mac, which is the
   harness's own model: trusted code outside the sandbox.

## 4. Where the orchestrating agent runs

`feniced` runs as root, and THREAT_MODEL.md section 3 says "A VM talks to
`feniced`" must not happen; VMs reach the Host only on DNS. The question is
where the agent that creates and resets VMs runs.

| Design | How it works | What it changes | Verdict |
|---|---|---|---|
| A. On the Mac | The agent, or the harness, runs on the Mac and uses the CLI or a Mac-side MCP server. Commands and files go over SSH from the Mac | Nothing in sections 1 and 3. Section 2 gains a new client: an agent that reads VM output | Recommended |
| B1. A control VM with a key for `feniced` | The VM reaches `feniced` over the network with a limited client key | A hostile VM sends input to a root process. A bug in TLS, Connect or a handler gives root on the Host | Rejected: breaks section 3 |
| B2. A control VM and a broker on the Host | A small unprivileged broker on the Host listens on a vsock for one VM and calls `feniced` with a limited key | A new Host process that a VM can reach. Same design question as #145 | Only with its own ADR, after v1 |
| B3. A control VM, relayed by the Mac | A Mac-side process connects to the control VM over SSH, reads its requests, checks them and calls `feniced` with a limited key | No new path into the Host or the Mac. The Mac process parses VM-written requests | Possible later; same scoped key as A |

Design A has one risk that the current threat model does not list. An
agent on the Mac reads the output of commands that run in a VM. A hostile
VM can write text that steers that agent, the same way THREAT_MODEL.md
section 1 already assumes for an agent inside a VM. If that agent has the
Mac's full client key, it can delete VMs, change allowlists or update the
Host. The harness avoids this because its orchestrator is plain code that
"never runs target code or model-chosen commands". For an agent that
decides by itself, the only real limit is in `feniced`: a client key that
allows only some calls (create, snapshot, fork, reset, kill, delete, log)
and only on VMs that this key created. Commands and files do not go
through `feniced` at all; they go over SSH to the VM. Tool lists in an
MCP server do not limit an agent that also has a Bash tool on the Mac and
can read the full key; Daytona's ADR says the same about its own selectors.

Design A and B3 both need the Mac to be on while agents run.

## 5. Three proposals

| Option | Cost | Risk |
|---|---|---|
| 1. Only the CLI, with `--json`, and SSH | Small. `--json` on every command is already planned in M03 (`docs/research/similar-projects.md`). Agents with a shell on the Mac can call it today | The agent gets the full CLI, including `delete` and `host update`. Exit codes and output of `ssh` are not structured |
| 2. A stdio MCP server on the Mac (`fenice mcp`) | Medium. About ten tools in Go, reusing the CLI's client; the MCP Go SDK as a new dependency. It needs scoped client keys in `feniced` to be worth more than option 1 | VM output enters the model through tool results. Annotations are hints only. Without a scoped key it is a convenience, not a boundary |
| 3. An E2B-compatible API | Large. The REST control plane (17 sandbox paths, API keys), plus `envd`'s Connect services for processes and files, which need a guest agent (decision 17) or a translation to SSH, plus one hostname per sandbox and port with TLS. The SDK moves fast (2.68.0) | Any server for it must not be `feniced`, or the CLI stops being its only client (section 3). The names mislead: E2B `kill` deletes, fenice `kill` keeps evidence. Easy to promise behaviour fenice does not have, such as `timeoutMs` |

An MCP tool for option 2 could look like this (a proposal, with the
annotations Daytona uses):

```json
{
  "name": "fenice_fork",
  "description": "Start new agent VMs from a snapshot. Each copy gets new random state and keys and cannot reach the others.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "snapshot": { "type": "string", "description": "VM and snapshot, such as target@clean." },
      "count": { "type": "integer", "minimum": 1, "maximum": 8 }
    },
    "required": ["snapshot", "count"],
    "additionalProperties": false
  },
  "annotations": { "destructiveHint": false, "openWorldHint": false }
}
```

It would be added to Claude Code on the Mac with:

```
$ claude mcp add --transport stdio fenice -- fenice mcp --key ~/.config/fenice/agent.key
```

## Recommendation

1. **Do not build an E2B-compatible API.** It needs a guest agent, a public
   naming and TLS scheme, and a large moving surface. If one harness later
   needs it, build a Mac-side translator on top of the same client, never in
   `feniced`.
2. **Now (M03):** finish `--json` on every command, and document how an
   agent on the Mac drives VMs with the CLI and SSH. This already serves the
   reference harness, with the backend in section 3.2.
3. **After M03c:** add scoped client keys to `feniced` (a key that allows
   only some calls on VMs it created), then `fenice mcp`, a stdio MCP server
   on the Mac that uses such a key and offers create, exec, read and write a
   file, snapshot, fork, reset, kill, log and delete for agent VMs only. No
   Host commands.
4. **Keep the orchestrating agent on the Mac** (design A). Add the "agent
   on the Mac reads VM output" threat to THREAT_MODEL.md section 2. Design
   B3 can come later with the same scoped key; B2 belongs to #145.

## Follow-up issues

Titles only; no issues were created.

1. `feniced: scoped client keys that allow some calls on some VMs`
2. `THREAT_MODEL.md section 2: an agent on the Mac that reads VM output`
3. `fenice exec and fenice cp: commands and files over SSH with --json results`
4. `Capture a VM's disk as a new Base image`
5. `Spec: a lifetime limit for agent VMs, then delete or kill`
6. `Prototype a fenice backend for defending-code-reference-harness`
7. `fenice mcp: a stdio MCP server on the Mac for agent VMs`
8. `Research: Claude Code self-hosted runners in fenice VMs (spawn-runner hook)`
9. `Research: a Mac relay for an orchestrating agent inside a control VM`

## Claims not verified

- How E2B gives each fork new random state. No VMGenID or reseed code was
  found in a search of `e2b-dev/infra`; that does not prove there is none.
- What Modal's `runtime="vm"` is. The code only lists `"gvisor"` and
  `"vm"`.
- Whether `@daytona/sdk` on npm matches the `2.0.0-alpha.1` tree that was
  read. The README says the stable line is 2.x.
- How much the ChatGPT desktop app trusts an SSH host. THREAT_MODEL.md
  section 2 does not support remote clients that trust the VM; this must be
  checked before Codex's SSH mode is used with fenice VMs.
- Whether the Mac can keep the full client key away from an agent that has
  a shell on the Mac (another macOS user, Keychain access rules).
- That 2026-07-28 is the newest released MCP specification. It is the
  newest dated folder; a `draft` folder also exists.
- Claude Code's self-hosted environments need a Team or Enterprise plan;
  whether the owner has one was not checked.

## Sources

E2B:

- SDK, `packages/js-sdk/src/sandbox/index.ts`, `sandboxApi.ts`,
  `network.ts`, `connectionConfig.ts`, `envd/api.ts`:
  https://github.com/e2b-dev/E2B/tree/9012acf1c7816512a677ce4deb9b99c4f4acdf7f/packages/js-sdk/src
- API spec, `spec/openapi.yml`, and `envd` protos, `spec/envd/`:
  https://github.com/e2b-dev/E2B/tree/9012acf1c7816512a677ce4deb9b99c4f4acdf7f/spec
- E2B Runtime README and Embed README:
  https://github.com/e2b-dev/infra/blob/d99bd4ed307e002c960d935778957426ac90f25f/README.md
  and https://github.com/e2b-dev/infra/blob/d99bd4ed307e002c960d935778957426ac90f25f/embed/README.md
- E2B MCP server: https://github.com/e2b-dev/mcp-server/tree/dba87432cacaa7a5af1326d72e37e2d770628a0b

Daytona:

- `daytonaio/daytona` README (moved to a private codebase):
  https://github.com/daytonaio/daytona
- TypeScript SDK, `sdk-typescript/README.md`, `src/v2/Sandbox.ts`,
  `src/v2/types.ts`:
  https://github.com/daytona/clients/tree/029e9504fe706f539e878206b217bc0b95d84b30/sdk-typescript
- MCP tools, `mcp/sandboxtools/definitions*.go`, and ADR 0007,
  `docs/adr/0007-mcp-server.md`:
  https://github.com/daytona/clients/tree/029e9504fe706f539e878206b217bc0b95d84b30/mcp

Modal:

- `py/modal/sandbox/_sandbox.py`, `_filesystem.py`, `py/modal/types.py`:
  https://github.com/modal-labs/modal-client/tree/91db94212cb41d8c0964d6a281741a9525c840d4/py/modal

MCP:

- Specification 2026-07-28, `server/tools.mdx`, `basic/transports/stdio.mdx`,
  `basic/authorization/index.mdx`, and `schema/2026-07-28/schema.ts`:
  https://github.com/modelcontextprotocol/modelcontextprotocol/tree/583690ba12fa3fd1c30a316495151226ac37f090

Claude Code (read 2026-12-16):

- Bash sandboxing: https://code.claude.com/docs/en/sandboxing
- Choose a sandbox environment: https://code.claude.com/docs/en/sandbox-environments
- Use Claude Code in the cloud: https://code.claude.com/docs/en/claude-code-on-the-web
- Self-hosted environments: https://code.claude.com/docs/en/self-hosted-environments
- Customize sessions in self-hosted environments (spawn-runner hook):
  https://code.claude.com/docs/en/self-hosted-environments-configuration
- MCP: https://code.claude.com/docs/en/mcp

Codex:

- Sandbox: https://learn.chatgpt.com/docs/sandboxing
- Codex environments: https://learn.chatgpt.com/docs/environments/modes
- Set up a dev box: https://learn.chatgpt.com/docs/environments/dev-box
- Remote connections: https://learn.chatgpt.com/docs/remote-connections
- `codex-rs/exec-server/README.md` and
  `codex-rs/exec-server-protocol/src/protocol.rs`:
  https://github.com/openai/codex/tree/3cf6869a2481f1e9cad04a09dfeea3861f29df11/codex-rs

defending-code-reference-harness:

- `harness/sandbox.py`, `harness/docker_ops.py`, `harness/grade.py`,
  `harness/agent.py`, `harness/patch_grade.py`, `scripts/egress_proxy.py`,
  `docs/agent-sandbox.md`, `docs/security.md`, `docs/blog-post.md`:
  https://github.com/anthropics/defending-code-reference-harness/tree/d3bea6b5793b5f3d59a75ebe69a58efa88383145

fenice:

- Issues #81, #119, #122, #123, #125, #126 and #145.
- `docs/research/similar-projects.md`, `docs/research/tls-interception-proxy.md`.
