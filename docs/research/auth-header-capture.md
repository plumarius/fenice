# The real auth headers and paths of gh, git, Copilot CLI, Claude Code and Codex

Date: 2026-12-16. Issue #111. Measures what
[`tls-interception-proxy.md`](tls-interception-proxy.md) (#103) and
[`coding-agent-auth.md`](coding-agent-auth.md) (#109) took from docs, source
code and strings in a binary. Related parts of the TLS note: section 6.3
(placeholders in exact listed forms), 6.9 (onboarding), decision 5
(WebSocket), decision 8 (path policy), rules 27 and 28.

## Question

When each client sends a credential, which header does it use, in which
exact form, to which hosts and paths? Does Copilot CLI exchange the GitHub
token for another token? Does Codex send its key on a WebSocket upgrade, and
can WebSocket be turned off?

## How each claim is known

- **[tested]**: run on 2026-12-16 in Docker on the Mac (OrbStack, **arm64**),
  with fake credentials only. A Debian 13 client container sent all its TCP
  80 and 443 traffic through a mitmproxy 12.3.2 container in transparent
  mode, as in section 4 of the TLS note. The servers answered 401 to every
  fake credential, so each client stopped early. I had no real token.
- **[tested, mocked]**: the same, but mitmproxy itself answered one request
  with a fake account (see the Copilot CLI section). That request never
  reached GitHub.
- **[code]**: read in the source at the version that ran.

The log has the method, host, path, the query parameter names (not their
values, except git's `service`), the response status, and for each
auth-related header only its shape. For example `token gho_<36 alnum>` means
the word `token`, a space, the prefix `gho_`, and 36 letters and digits. The
shape after the prefix is the shape of my fake value, not of a real one: what
the log shows is the header name, the scheme word, and that the client sends
the value unchanged.

| Client | Version |
|---|---|
| gh | 2.107.0 (cli.github.com apt repository) |
| git | 2.47.3 (Debian 13) |
| Node | v24.24.0 |
| GitHub Copilot CLI | 1.0.128 (npm `@github/copilot`) |
| Claude Code | 2.1.348 (npm `@anthropic-ai/claude-code`) |
| Codex CLI | 0.178.0 (npm `@openai/codex`; source tag `rust-v0.178.0`, commit `1009efd`) |

## Result

1. **gh sends `Authorization: token {p}`, never `Bearer`** [tested]. Most
   commands are one `POST /graphql`: `gh pr list`, `gh pr view`,
   `gh pr create`, `gh issue list`, `gh repo clone` and `gh auth status`. A
   path policy on `api.github.com` therefore cannot tell these commands
   apart; what they do is in the GraphQL body.
2. **git's Basic user name depends on where gh got the token** [tested].
   With `GH_TOKEN` (or any `*_TOKEN` variable) it is `x-access-token`. With a
   token stored by `gh auth login` it is the account's login name. git sends
   no credential until the server answers 401.
3. **Copilot CLI sends the GitHub token itself, in three forms** [tested].
   `Bearer {p}` to `api.github.com/copilot_internal/*` and to the Copilot
   API host, lowercase `bearer {p}` to `/copilot_internal/managed_settings`,
   and `token {p}` to its update check. I saw no token exchange. It refuses
   `ghp_` before any network request.
4. **Claude Code sends `x-api-key: {p}` to eight paths on
   `api.anthropic.com`, not only `/v1/messages`** [tested]. Also
   `/api/event_logging/v2/batch` carries the key.
5. **Codex sends `Authorization: Bearer {p}` on the WebSocket upgrade**
   [tested]. With an API key it also sends the key to
   `chatgpt.com/backend-api/codex/models` [tested] [code]. A custom provider
   with `supports_websockets = false` turns WebSocket off and keeps the key
   on `api.openai.com` [tested]. The same setting on the built-in `openai`
   provider has no effect [tested] [code].
6. **The full GitHub path list for a normal day is still missing.** It needs
   a real token, because each fake one stops at the first 401.

## gh

All runs with `GH_TOKEN=gho_<36 fake>` [tested]. Every request went over
HTTP/2.

| Command | Request | Auth header |
|---|---|---|
| `gh api user` | `GET api.github.com /user` | `Authorization: token gho_<36>` |
| `gh pr list -R cli/cli` | `POST api.github.com /graphql` | the same |
| `gh pr view 1 -R cli/cli` | `POST api.github.com /graphql` | the same |
| `gh pr create` (in a clone) | `POST api.github.com /graphql` | the same |
| `gh issue list -R cli/cli` | `POST api.github.com /graphql` | the same |
| `gh repo clone cli/cli` | `POST api.github.com /graphql` | the same |
| `gh run list -R cli/cli` | `GET api.github.com /repos/cli/cli/actions/runs` | the same |
| `gh auth status` | `POST api.github.com /graphql` | the same |

A `ghp_` token goes out the same way: gh does not look at the prefix.

## git over HTTPS with gh as the credential helper

`gh auth setup-git` wrote `credential.https://github.com.helper=!/usr/bin/gh
auth git-credential` (and the same for `gist.github.com`) [tested].

| Command | Requests | Auth header |
|---|---|---|
| `git ls-remote https://github.com/cli/cli` (public) | `GET github.com /cli/cli/info/refs?service=git-upload-pack` -> 200, `POST /cli/cli/git-upload-pack` -> 200 | none |
| `git push` to a repository, token in `GH_TOKEN` | `GET /plumarius/fenice/info/refs?service=git-receive-pack` -> 401, then the same with a credential -> 401 | `Authorization: Basic base64(x-access-token:gho_<36>)` |
| the same, token stored by gh as user `fakeuser` | the same two requests | `Authorization: Basic base64(fakeuser:gho_<36>)` |
| `git clone` of a missing repository, `GH_TOKEN` | `GET .../info/refs?service=git-upload-pack` -> 401, then again with a credential | `Basic base64(x-access-token:gho_<36>)` |

The code agrees: the helper uses `x-access-token` when the token's source
ends in `_TOKEN`, else the active user from gh's config, else
`x-access-token`
([`pkg/cmd/auth/gitcredential/helper.go`](https://github.com/cli/cli/blob/v2.107.0/pkg/cmd/auth/gitcredential/helper.go) L138-145) [code].
A push that is allowed would continue with `POST /{owner}/{repo}/git-receive-pack`;
I did not see it, because the fake token stopped at `info/refs`.

So push and fetch differ only in the `service` query value and in the
`git-receive-pack` path. A path policy that allows fetch but not push must
read the query.

## GitHub Copilot CLI

Each run started with an empty `~/.copilot` and `~/.cache/copilot`, ran
`copilot -p "hi" --allow-all-tools`, and set the fake token in
`COPILOT_GITHUB_TOKEN` [tested]. Every request went over HTTP/1.1.

| Token prefix | Result | Requests with the token |
|---|---|---|
| `ghp_` | refused before any request: "Classic Personal Access Tokens (ghp_) are not supported by Copilot." | none |
| `gho_`, `github_pat_`, `ghu_` | accepted; 8 tries, then "could not be validated" | `GET api.github.com /copilot_internal/user` with `Bearer {p}`; update check with `token {p}` |
| `ghs_` | accepted, another route | `GET api.github.com /copilot_internal/installation`, `POST api.githubcopilot.com /mcp/readonly`, `GET api.githubcopilot.com /meta`, all `Bearer {p}` |
| no known prefix | "No authentication information found." | only the update check, `token {p}` |
| `gho_` in `GH_TOKEN` | the same as in `COPILOT_GITHUB_TOKEN` | the same |

The update check is `GET api.github.com /repos/github/copilot-cli/releases`.
It sends the token, in the `token` form, even when the token has an
unknown prefix. After the 401 it asks again with no credential and gets 200.

**After a valid account lookup** [tested, mocked]. mitmproxy answered
`/copilot_internal/user` with a fake account whose API endpoint was
`https://api.individual.githubcopilot.com`. Copilot CLI then sent, with
both a `gho_` and a `github_pat_` token:

| Request | Auth header |
|---|---|
| `GET api.github.com /copilot_internal/managed_settings` | `Authorization: bearer {p}` (lowercase) |
| `GET api.github.com /copilot_internal/team_customizations` | `Authorization: Bearer {p}` |
| `GET api.individual.githubcopilot.com /meta` | `Authorization: Bearer {p}` |
| `GET api.github.com /repos/github/copilot-cli/releases` | `Authorization: token {p}` |
| `POST telemetry.individual.githubcopilot.com /telemetry` | none |
| `POST cafe.github.com /twirp/clientappsfe.observability.v1.TelemetryAPI/SubmitMetrics` | none |

So the GitHub token itself goes to the host that the account lookup names.
No request asked for another token (no `/copilot_internal/v2/token`). The
run stopped at `/meta`, which answered 401, so the model request itself was
not seen.

Copilot CLI caches the account lookup in
`~/.cache/copilot/copilot-user-cache.json`. A run after the mocked one
skipped the lookup and went straight to the cached host, so a test must
clear that directory.

Copilot CLI notices the extra CA. Its log says, for both
`NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE`: "forceLoginOrgs: an ad-hoc TLS
trust root is configured, so the organization memberships backing this pin
could in principle be intercepted". It is a warning; the run went on.

## Claude Code

`ANTHROPIC_API_KEY=sk-ant-api03-<95 fake>`, `claude -p "hi"` [tested].
Every request went over HTTP/1.1. The answer was "Invalid API key".

| Request | Auth header |
|---|---|
| `HEAD api.anthropic.com /api/hello` | none |
| `GET api.anthropic.com /api/claude_code/settings` | `x-api-key: {p}` |
| `GET api.anthropic.com /api/claude_code/policy_limits` | `x-api-key: {p}` |
| `POST api.anthropic.com /api/eval/sdk-<16 chars>` | `x-api-key: {p}` |
| `GET api.anthropic.com /api/claude_cli/bootstrap` | `x-api-key: {p}` |
| `GET api.anthropic.com /api/claude_code_penguin_mode` | `x-api-key: {p}` |
| `GET api.anthropic.com /api/directory/server-urls` | none |
| `POST api.anthropic.com /v1/messages?beta=...` | `x-api-key: {p}` |
| `GET api.anthropic.com /api/claude_code/organizations/metrics_enabled` | `x-api-key: {p}` |
| `POST api.anthropic.com /api/event_logging/v2/batch` | `x-api-key: {p}` |
| `GET downloads.claude.ai /model-catalog/v1/catalog.json` and `.raw-sig.json` | none (first run only; later runs used a cache) |
| `POST http-intake.logs.us5.datadoghq.com /api/v2/logs` | `DD-API-KEY: <35 chars>`, a key built into the client, not the user's |

The key goes as a bare value: no `Bearer`, no other header. No request
used WebSocket.

## Codex CLI

Fake key `sk-proj-<156 fake>` [tested].

| Setup | Result |
|---|---|
| only `OPENAI_API_KEY` set | `codex exec` stops: "Not logged in. Run `codex login` or set CODEX_API_KEY." No request carries the key |
| `CODEX_API_KEY` set | runs; requests below |
| `codex login --with-api-key`, then `codex exec` | the same requests as with `CODEX_API_KEY` |
| `-c model_providers.openai.supports_websockets=false` | no effect: still WebSocket first |
| a custom provider with `supports_websockets = false` | no WebSocket, no `chatgpt.com` |

With the built-in provider and an API key:

| Request | HTTP | Auth header |
|---|---|---|
| `GET chatgpt.com /backend-api/codex/models?client_version=...` | 2 | `Authorization: Bearer sk-proj-<156>` |
| `GET api.openai.com /v1/responses` with `Upgrade: websocket` | 1.1 | `Authorization: Bearer sk-proj-<156>` |
| `POST api.openai.com /v1/responses` (after 7 failed upgrades) | 2 | `Authorization: Bearer sk-proj-<156>` |
| `POST ab.chatgpt.com /otlp/v1/metrics` | 2 | `statsig-api-key: client-<43>`, a key built into the client |
| `GET github.com /openai/plugins.git/info/refs`, `POST .../git-upload-pack` | 2 | none |

The upgrade request also carries `openai-beta: responses_websockets=2026-02-06`.
After the upgrades fail, Codex prints "Falling back from WebSockets to HTTPS
transport" and uses plain HTTPS. The proxy saw the upgrade as an HTTP/1.1
`GET`, not an HTTP/2 extended `CONNECT`.

**Why `chatgpt.com` gets the API key.** The models list for an API key with
no `base_url` goes to the Codex backend on purpose: "Codex metadata is
served by the Codex backend, not the public /v1/models API"
(`codex-rs/model-provider/src/models_endpoint.rs` L231-242) [code]. After a
401 there, Codex went on with the run.

**Turning WebSocket off.** The built-in `openai` provider sets
`supports_websockets: true`
(`codex-rs/model-provider-info/src/lib.rs` L625) [code], and a configured
`openai` entry may change only `model_catalog_url`
(`merge_configured_model_providers`, L820-850, and
`codex-rs/config/src/config_toml.rs` L965-1000) [code]. So the setting must
go on a provider with another name. This `~/.codex/config.toml` worked
[tested]:

```toml
model_provider = "openai-http"

[model_providers.openai-http]
name = "OpenAI over HTTPS"
base_url = "https://api.openai.com/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
supports_websockets = false
```

With it, Codex read `OPENAI_API_KEY`, sent
`GET api.openai.com /v1/models` and `POST api.openai.com /v1/responses`, both
with `Authorization: Bearer {p}` over HTTP/2, and sent nothing to
`chatgpt.com`. Whether the model answer and tool calls work the same way
with a real key I could not test.

## What fake tokens show of the GitHub path list, and what is missing

Seen [tested]: `GET /user`, `POST /graphql`,
`GET /repos/{o}/{r}/actions/runs` on `api.github.com`;
`GET /{o}/{r}/info/refs?service=git-upload-pack|git-receive-pack` and
`POST /{o}/{r}/git-upload-pack` on `github.com`; and Copilot's
`/copilot_internal/{user,installation,managed_settings,team_customizations}`
and `/repos/github/copilot-cli/releases`.

Missing: every request after the first successful one. With a fake token,
each gh command stops at its first call, so the follow-up REST calls of
`gh pr create` (for example a fork check or a push), `gh pr view` with
comments, `gh run view --log` (which downloads from another host), `POST
/{o}/{r}/git-receive-pack`, and the Copilot model request were not seen.
Decision 8's allow list needs one run with a real, tightly scoped test
token, with the same addon, for: clone, fetch, push, `gh pr create`,
`gh pr view`, `gh pr checks`, `gh issue create`, `gh issue view`,
`gh run view --log`, and one Copilot prompt.

## Setup

`compose.yaml`: the proxy container is the client's gateway, as in the TLS
note's test.

```yaml
networks:
  lan: {ipam: {config: [{subnet: 10.232.0.0/24}]}}
  wan: {}
services:
  proxy:            # debian:trixie, python3-venv, iptables, mitmproxy==12.3.2
    build: proxy
    command: /start.sh
    cap_add: [NET_ADMIN]
    sysctls: {net.ipv4.ip_forward: "1"}
    networks: {wan: {}, lan: {ipv4_address: 10.232.0.2}}
    volumes: ["./addon:/addon:ro", "./logs:/logs", "cacert:/pub"]
  client:           # debian:trixie, gh, git, Node, the three npm packages
    build: client
    command: /start.sh
    cap_add: [NET_ADMIN]   # only so start.sh can set the route
    dns: [1.1.1.1]
    networks: {lan: {ipv4_address: 10.232.0.10}}
    volumes: ["cacert:/mitm-ca:ro"]
volumes:
  cacert: {}
```

The proxy's `start.sh` redirects TCP 80 and 443 from the LAN to mitmproxy
(`iptables -t nat -A PREROUTING -i $LAN -p tcp -m multiport --dports 80,443
-j REDIRECT --to-ports 8080`), rejects UDP 443, NATs the rest, runs
`mitmdump --mode transparent -s /addon/shapes.py` as its own user, and
copies only the CA certificate (not the key) to `/pub`. The client's
`start.sh` sets its default route to the proxy, copies the certificate to
`/usr/local/share/ca-certificates/`, runs `update-ca-certificates`, and adds
the four lines of the TLS note's section 4 to `/etc/environment`. Each test
ran as an unprivileged user with `env -i` plus those four variables and the
one fake credential.

The core of the addon `shapes.py`:

```python
AUTH = re.compile(r"token|key|auth|cookie|secret|session|signature", re.I)
PREFIX = re.compile(r"^((?:[A-Za-z]{2,12}[_-])+(?:[a-z0-9]{2,6}[_-])?)(?=.)")

def tok(v):   # "gho_<36 alnum>", "JWT(<a>.<b>.<c>)", never the value
    parts = v.split(".")
    if len(parts) == 3 and v.startswith("eyJ"):
        return "JWT(<%d>.<%d>.<%d>)" % tuple(len(p) for p in parts)
    m = PREFIX.match(v); pre = m.group(1) if m else ""
    return "%s<%d %s>" % (pre, len(v) - len(pre), cls(v[len(pre):]))

def shape(name, v):
    if name.lower() == "cookie":        # cookie names, value shapes
        return "; ".join(c.split("=", 1)[0].strip() + "=" + tok(c.split("=", 1)[-1])
                         for c in v.split(";") if c.strip())
    if " " in v:
        scheme, rest = v.split(" ", 1)
        if scheme.lower() == "basic":   # show the user name, not the password
            user, _, pw = base64.b64decode(rest).decode().partition(":")
            return "Basic base64(%s:%s)" % (user if len(user) < 24 else tok(user), tok(pw))
        return "%s %s" % (scheme, tok(rest))
    return tok(v)

def line(kind, f, extra=""):           # called from response(), websocket_start(), error()
    r = f.request
    auth = ['%s: "%s"' % (k, shape(k, v)) for k, v in r.headers.items(multi=True) if AUTH.search(k)]
    q = ",".join(k + ("=" + v if k == "service" else "") for k, v in r.query.items(multi=True))
    LOG.write("%s %s %s %s %s%s | auth: %s\n" % (kind, r.http_version, r.method,
              r.pretty_host, r.path.split("?", 1)[0], (" ?" + q if q else "") + extra,
              " ; ".join(auth) or "-"))
```

It also logs `tls_failed_client` events, the names (not values) of all
headers, and the values of a few headers that hold no secret
(`user-agent`, `anthropic-version`, `copilot-integration-id`, `upgrade`,
`openai-beta`). For the [tested, mocked] runs, a `request` hook answers
`GET api.github.com /copilot_internal/user` with a fake account when the
file `/addon/mock-copilot` exists.

Each fake value had a real prefix and length, and the rest was an obviously
fake filler. The scripts and the full shape log stayed in
the session scratchpad, not in this repository.

## Could not verify

- Every request after the first 401 of a real session: the GitHub path
  list for decision 8, Copilot's model request, Claude Code's requests
  after a valid key, Codex's requests after a valid key. Each needs a real
  test token.
- Copilot CLI after the account lookup: the mocked answer is my guess at
  the response format. Copilot CLI accepted it and used its endpoint, but
  a real answer may name other hosts.
- Whether `gh auth login` with a fine-grained token, or an `oauth_token`
  that gh can refresh, changes the forms: only `GH_TOKEN` and a stored
  `gho_` token were tried.
- One `TLS-FAIL` for `api.github.com` in some Copilot runs with the mocked
  account: some part of Copilot CLI ended a TLS handshake with the proxy.
  I could not tell which part, and every request in the table still went
  through the proxy.
- All runs on arm64. Header forms and paths should not depend on the CPU;
  #115 repeats the client checks on amd64.
- Whether these clients work with an HTTP/1.1-only proxy, as the TLS note's
  rule 8 wants: mitmproxy offered HTTP/2, and gh, git and Codex used it.

## What this changes in the two earlier notes

In [`tls-interception-proxy.md`](tls-interception-proxy.md):

- Section 6.3 and rule 27: Copilot CLI sends lowercase `bearer {p}` to
  `/copilot_internal/managed_settings`. Rule 27 listed lowercase `bearer`
  among the forms to refuse; for the GitHub secret it must be an accepted
  form, or Copilot's managed settings fail.
- Section 6.9: the GitHub entry's Basic user is `x-access-token` when the
  VM's token is in `GH_TOKEN`, else the account's login. The OpenAI entry
  needs `chatgpt.com` too, unless the base image uses the custom provider
  above.
- Decision 5: Codex's WebSocket can be turned off with a custom provider
  (tested), not on the built-in provider.
- Decision 8: most gh commands are `POST /graphql`, so a path policy on
  `api.github.com` sees little; push is visible on `github.com` as
  `service=git-receive-pack` and `git-receive-pack`.
- "Could not verify": the `Authorization` forms of gh and git, and the
  Basic user name, are now verified. The path list is still open.

In [`coding-agent-auth.md`](coding-agent-auth.md):

- Copilot CLI: the forms are `Bearer`, `bearer` and `token`; it sends the
  GitHub token itself to the Copilot API host, with no exchange; `ghp_` is
  refused before any request (verified).
- Codex: the WebSocket upgrade carries `Authorization: Bearer {p}`
  (verified); an API key also goes to `chatgpt.com`; `OPENAI_API_KEY` alone
  does not log `codex exec` in; `supports_websockets = false` works only on
  a custom provider.
- Claude Code: `x-api-key: {p}` verified, on eight paths of
  `api.anthropic.com`.
