# The real auth headers and paths of gh, git, Copilot CLI, Claude Code, Codex, opencode, Antigravity CLI, Junie, Warp and Pi

Date: 2026-12-16. Issue #111; Antigravity CLI, Junie, Warp and Pi added
for #187. Measures what
[`tls-interception-proxy.md`](tls-interception-proxy.md) (#103) and
[`coding-agent-auth.md`](coding-agent-auth.md) (#109) took from docs, source
code and strings in a binary. Related parts of the TLS note: section 6.3
(placeholders in exact listed forms), 6.9 (onboarding), decision 5
(WebSocket), decision 8 (path policy), rules 27 and 28.

## Question

When each client sends a credential, which header does it use, in which
exact form, to which hosts and paths? Does Copilot CLI exchange the GitHub
token for another token? Does Codex send its key on a WebSocket upgrade, and
can WebSocket be turned off? Do the clients still work when the proxy offers
only HTTP/1.1? Does Claude Code with Bedrock or Vertex AI really send no
cloud credential when told to skip auth, and what does it send to an LLM
gateway? How does opencode send each provider's key? (#187) What do
Antigravity CLI (`agy`), Junie, Warp and Pi send, for each credential kind
that works without a real login?

## How each claim is known

- **[tested]**: run on 2026-12-16 in Docker on the Mac (OrbStack, **arm64**),
  with fake credentials only. A Debian 13 client container sent all its TCP
  80 and 443 traffic through a mitmproxy 12.3.2 container in transparent
  mode, as in section 4 of the TLS note. The servers answered 401 to every
  fake credential, so each client stopped early. I had no real token.
- **[tested, mocked]**: the same, but mitmproxy itself answered one request
  with a fake account (see the Copilot CLI section). That request never
  reached GitHub. The same mechanism answered every request to
  `llm-gateway.test`, a name that exists only in the test setup, and (for
  #187) `POST oauth2.googleapis.com /token` with a made-up access token.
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
| opencode | v2.5.1 (GitHub release `opencode-linux-arm64.tar.gz`, commit `d98c6c1`; npm `opencode-ai` is behind, at 1.19.6) |
| Antigravity CLI (`agy`) | 1.5.32 (`cli_linux_arm64.tar.gz` from the installer's manifest, SHA-512 checked) |
| Junie CLI | 26.12.2, build 4327.4 (`junie-release-4327.4-linux-aarch64.zip`, SHA-256 checked; it brings its own Java 21) |
| Warp Agent CLI (`warp`) | v0.2026.12.09.08.19.stable_01 (`warp-tui-stable-linux-aarch64.tar.gz` from `releases.warp.dev`) |
| Pi | 1.10.0 (npm `@earendil-works/pi-coding-agent`; source tag `v1.10.0`, commit `23b38e6`) |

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
6. **An HTTP/1.1-only proxy changes nothing that was measured** [tested].
   With HTTP/2 off toward the client, every client above and opencode sent
   the same requests, to the same paths, with the same header forms. Codex
   still sent its WebSocket upgrade, as an HTTP/1.1 `GET`.
7. **Claude Code's skip-auth modes send no cloud credential** [tested].
   With `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1` the Bedrock requests carry no
   `Authorization`, no `X-Amz-Date` and no signature. With
   `CLAUDE_CODE_SKIP_VERTEX_AUTH=1` the Vertex AI requests carry no
   `Authorization` and no `x-goog-*` header. Without the skip variables,
   Claude Code looks for credentials (files, then the cloud metadata
   address `169.254.169.254`) and stops before any model request.
8. **With `ANTHROPIC_AUTH_TOKEN` and `ANTHROPIC_BASE_URL`, Claude Code sends
   `Authorization: Bearer {p}` to the gateway only, and no `x-api-key`**
   [tested]. `api.anthropic.com` still gets event logs, with no credential.
9. **opencode sends each key in the provider's own form** [tested]:
   `x-api-key` to Anthropic, `Bearer` to OpenAI (on a WebSocket upgrade
   too, unless its transport is set to `http`), and the `gho_` token itself
   as `Bearer` to the Copilot API, with no exchange. The only other host it
   contacts by itself is `models.opencode.ai`, with no credential.
10. **The full GitHub path list for a normal day is still missing.** It
   needs a real token, because each fake one stops at the first 401.
11. **Antigravity CLI sends a Gemini API key as `x-goog-api-key: {p}`**, to
   `generativelanguage.googleapis.com` or to the host in
   `GOOGLE_GEMINI_BASE_URL`, and to no other host [tested].
12. **Antigravity CLI accepts a token endpoint answer from the proxy**
   [tested, mocked]. With ADC, it posts the refresh token (or a signed JWT)
   to `oauth2.googleapis.com/token`. When mitmproxy answered with a made-up
   access token, `agy` sent that token as `Bearer` to
   `businessaicode.googleapis.com`, `www.googleapis.com` and
   `play.googleapis.com/log`. This is the idea in section 6.3 of
   `coding-agent-auth.md`, now shown for one client.
13. **Junie, Warp and Pi send their keys in one form each** [tested]: Junie
   `Authorization: Bearer {p}` to `ingrazzio-cloud-prod.labs.jb.gg`, Warp
   `authorization: Bearer {p}` to `app.warp.dev`, Pi each provider's own
   form. A Junie service account goes as `Basic` to JetBrains' token
   endpoint.
14. **None of the four opened a WebSocket, and HTTP/1.1-only changed
   nothing** [tested]. Junie and Pi use HTTP/1.1 even when HTTP/2 is offered.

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

## HTTP/1.1 only toward the client

mitmproxy ran with `--set http2=false`, so it offered only `http/1.1` in
ALPN to the client; this is what rule 8 of the TLS note wants. All runs
above were repeated, with the same fake credentials [tested]:

| Client | With HTTP/2 offered | With HTTP/1.1 only |
|---|---|---|
| gh | HTTP/2; same requests as in its table | HTTP/1.1; the same requests and `token {p}` |
| git | HTTP/2 | HTTP/1.1; the same paths, the same two Basic user names |
| Copilot CLI | HTTP/1.1 already | the same requests and forms, per token prefix and with the mocked account |
| Claude Code | HTTP/1.1 already | the same eight paths with `x-api-key: {p}` |
| Codex | HTTP/2 for HTTPS, HTTP/1.1 for the upgrade | HTTP/1.1 for all; the WebSocket upgrade, the fallback `POST`, `chatgpt.com` and the custom provider behave the same |
| opencode | HTTP/1.1 already | the same requests and forms (below) |
| Antigravity CLI (#187) | HTTP/2, except HTTP/1.1 to `businessaicode.googleapis.com` | HTTP/1.1 for all; the same requests and forms in cases b, c, f, g and a |
| Junie (#187) | HTTP/1.1 already | the same requests and forms |
| Warp (#187) | HTTP/2 | HTTP/1.1; the same requests and forms |
| Pi (#187) | HTTP/1.1 already | the same requests and forms |

The Codex upgrade got 401 from the server in both cases, because the key
was fake. So this shows that the upgrade goes through an HTTP/1.1-only proxy
with its header, not that a WebSocket session works after a `101`.

## Claude Code with Bedrock, Vertex AI and an LLM gateway

No AWS or Google credential existed anywhere in the container: no files, no
environment variables. Each run was `claude -p hi` under `strace`, to see
which credential files it opens [tested].

| Mode | Variables (fake values) | What happened |
|---|---|---|
| Bedrock, skip | `CLAUDE_CODE_USE_BEDROCK=1`, `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`, `AWS_REGION=us-east-1` | Started; sent the requests below with no credential; kept retrying on 403 until my 120-second timeout |
| Bedrock, no skip | the same without `SKIP` | Opened `~/.aws/config` and `~/.aws/credentials` (absent), tried `PUT 169.254.169.254 /latest/api/token` and `GET /latest/meta-data/iam/security-credentials/` 5 times each, then stopped: "Could not load AWS credentials". No Bedrock request |
| Vertex AI, skip | `CLAUDE_CODE_USE_VERTEX=1`, `CLAUDE_CODE_SKIP_VERTEX_AUTH=1`, `CLOUD_ML_REGION=us-east5`, `ANTHROPIC_VERTEX_PROJECT_ID=fake-project-000` | Started; sent the requests below with no credential; Google answered 401 |
| Vertex AI, no skip | the same without `SKIP` | Opened `~/.config/gcloud/application_default_credentials.json`, `active_config` and `configurations/config_default` (absent), tried `GET 169.254.169.254 /computeMetadata/v1/instance`, then stopped: "Could not load Google Cloud credentials". No Vertex request |
| Gateway | `ANTHROPIC_BASE_URL=https://llm-gateway.test`, `ANTHROPIC_AUTH_TOKEN` fake | Started; sent the requests below; kept retrying on the mocked 401 until my timeout |

In skip mode, Bedrock still opened `~/.aws/config` and `~/.aws/credentials`,
but sent nothing from them; Vertex AI opened no Google file.

Requests in the skip modes and the gateway mode:

| Mode | Request | Auth-related headers |
|---|---|---|
| Bedrock, skip | `GET bedrock.us-east-1.amazonaws.com /inference-profiles` | none; only the SDK's `x-amz-user-agent`, `amz-sdk-invocation-id`, `amz-sdk-request` |
| Bedrock, skip | `POST bedrock-runtime.us-east-1.amazonaws.com /model/us.anthropic.claude-opus-5-5/invoke-with-response-stream` | none |
| Bedrock, skip | `POST bedrock-runtime... /model/{id}/invoke` for seven older model IDs, one after another | none |
| Vertex AI, skip | `POST us-east5-aiplatform.googleapis.com /v1/projects/fake-project-000/locations/us-east5/publishers/anthropic/models/claude-opus-5-5:streamRawPredict` | none |
| Gateway | `HEAD llm-gateway.test /api/hello` | none |
| Gateway | `POST llm-gateway.test /v1/messages?beta=...` | `Authorization: Bearer gw-<72>`, no `x-api-key` |
| Gateway | `GET api.anthropic.com /api/directory/server-urls`, `POST api.anthropic.com /api/event_logging/v2/batch` | none |
| Gateway | `POST http-intake.logs.us5.datadoghq.com /api/v2/logs` | the built-in `DD-API-KEY` only |

So no credential and no signature leave the VM in the skip modes: no
`Authorization`, no `X-Amz-Date`, `X-Amz-Security-Token` or
`X-Amz-Content-Sha256`, no `x-goog-*` header. The header names of these
requests are the same as for the Anthropic API, minus `x-api-key`. A proxy
that signs for Bedrock must sign two hosts, `bedrock-runtime.{region}` and
`bedrock.{region}` (the inference profile list). The gateway token never
went to `api.anthropic.com`.

Without the skip variables, the AWS and Google SDKs ask the cloud metadata
address. In a fenice VM that address must stay unreachable, as rule 12 of
the TLS note already says for the proxy.

## opencode

opencode v2.5.1, `opencode run --standalone -m {model} "hi"`, each run with
empty opencode data, cache, config and state directories [tested]. All
requests went over HTTP/1.1, also when HTTP/2 was offered.

| Case | Credential | Requests with the credential |
|---|---|---|
| a. Anthropic, `anthropic/claude-sonnet-4-6` | `ANTHROPIC_API_KEY` | `POST api.anthropic.com /v1/messages?beta=...`, `x-api-key: {p}` |
| b. OpenAI, `openai/gpt-5.6` | `OPENAI_API_KEY` | `GET api.openai.com /v1/responses` with `Upgrade: websocket`, then `POST api.openai.com /v1/responses`, both `Authorization: Bearer {p}` |
| b2. the same, with `{"providers":{"openai":{"settings":{"transport":"http"}}}}` in `~/.config/opencode/opencode.json` | `OPENAI_API_KEY` | only `POST api.openai.com /v1/responses`, `Authorization: Bearer {p}`; no upgrade |
| c. Copilot, `github-copilot/claude-sonnet-4.6`, token stored in the legacy `auth.json` as `{"github-copilot": {"type": "oauth", "refresh": gho_..., "access": gho_..., "expires": 0}}` | `gho_` token | `GET api.github.com /copilot_internal/user`; `POST api.githubcopilot.com /responses` and `/v1/messages`; `GET api.githubcopilot.com /meta` and `/models`; all `Authorization: Bearer gho_<36>` |
| c2. the same with `COPILOT_GITHUB_TOKEN` instead of the file | `gho_` token | the same requests and form |
| c3. the file, with the mocked account lookup | `gho_` token | `GET api.individual.githubcopilot.com /meta` and `/models`, but `POST api.githubcopilot.com /responses` and `/v1/messages`; all `Bearer gho_<36>` |

opencode imported the legacy `auth.json` into its SQLite store on the first
start, as the migration in the source says; I did not run the device login.
The Copilot token itself goes to the Copilot API; no request asked for
another token. In c3, the model requests still went to the public
`api.githubcopilot.com`. The code says why: "The endpoint saved at login
serves requests until the first refresh reads the account's current one"
(`packages/core/src/plugin/provider/github-copilot.ts` L179-180) [code], and
my stored login had no saved endpoint. With a real Business or Enterprise
login the saved endpoint would differ.

opencode's default transport for OpenAI is WebSocket:
`transport: provider.settings?.transport ?? "websocket"`
(`packages/core/src/plugin/provider/openai.ts` L280) [code]. In case b it
tried one upgrade and then used `POST`.

Every request also carried `x-opencode-session`, `x-opencode-session-id`
and `x-session-affinity`, all with a `ses_` session ID; none is a credential.
The only host opencode contacted by itself was
`GET models.opencode.ai /experimental/v2.0/api.json`, with no credential.
I saw no share, telemetry or `opencode.ai` request.

## Antigravity CLI (`agy`)

Issue #187. Each run started with empty `~/.gemini`, `~/.config/antigravity`
and `~/.config/gcloud`, and ran `agy -p hi` [tested]. The container had no
D-Bus session, so `agy` used files instead of a keyring. The auto-updater
skipped itself because `/usr/local/bin` was not writable for the test user.

| Case | Setup (fake values) | Result |
|---|---|---|
| a. nothing | none | printed a Google sign-in URL and waited; no request with a credential |
| b. Gemini API key | `{"modelProvider":"gemini"}` in `~/.gemini/antigravity-cli/settings.json`, `GEMINI_API_KEY=AIzaSy<33>` | one model request, 400 "API key not valid" |
| c. key and custom endpoint | b plus `GOOGLE_GEMINI_BASE_URL=https://llm-gateway.test` | the same request to the mocked gateway, 401 |
| d. ADC, no file | `AGY_ADC_AUTH=true` | asked `169.254.169.254`, then "authentication required" |
| e. ADC, user file | d plus a fake `authorized_user` file in `~/.config/gcloud/application_default_credentials.json` | `POST oauth2.googleapis.com /token` -> 401, then stopped |
| f. ADC, user file, mocked token endpoint | e, and mitmproxy answers `/token` with a made-up `ya29.` token | requests below [tested, mocked] |
| g. ADC, service account, mocked token endpoint | d plus `GOOGLE_APPLICATION_CREDENTIALS` with a throwaway RSA key | the same as f [tested, mocked] |
| h. stored Google login | a `golang.org/x/oauth2` token JSON in `~/.gemini/antigravity-cli/antigravity-oauth-token` | not accepted ("Unknown auth method"); printed the sign-in URL |

Requests with a credential:

| Case | Request | HTTP | Auth-related headers |
|---|---|---|---|
| b | `POST generativelanguage.googleapis.com /v1beta/models/gemini-3.1-pro-preview:streamGenerateContent?alt` | 2 | `x-goog-api-key: <39>`, the key as a bare value |
| c | the same path on `llm-gateway.test` | 2 | `x-goog-api-key: <39>` |
| e | `POST oauth2.googleapis.com /token` (form body) | 2 | none in headers; the refresh token is in the body |
| f, g | `POST oauth2.googleapis.com /token` (mocked) | 2 | none in headers |
| f, g | `GET www.googleapis.com /oauth2/v2/userinfo` | 2 | `authorization: Bearer ya29.<160>` |
| f, g | `GET businessaicode.googleapis.com /v1beta:fetchDefaultConfig?vertexLocation` (4 to 6 times) | 1.1 | `Authorization: Bearer ya29.<160>`, `X-Goog-User-Project: fake-project-000` |
| f, g | `POST play.googleapis.com /log` | 2 | `authorization: Bearer ya29.<160>` |

Every run also sent `POST play.googleapis.com /log` (Clearcut telemetry)
with no credential, before it had a token. In f and g the same host got the
access token too. `businessaicode.googleapis.com` answered 401 to the
made-up token, so `agy` had no model list and stopped with "plan model not
specified". The user agent on that host names the mode:
`antigravity/cli/1.5.32 (...; auth_method=adc; datacollection_opt_in=false; telemetry_force_disabled=true)`.

The sign-in URL in a and h [tested]: `accounts.google.com/o/oauth2/auth`
with PKCE (`code_challenge_method=S256`), `access_type=offline`,
`prompt=consent`, client `1071006060591-tmhs....apps.googleusercontent.com`,
redirect `https://antigravity.google/oauth-callback`, and the scopes
`cloud-platform`, `userinfo.email`, `userinfo.profile`, `cclog`,
`experimentsandconfigs`, `aicode` and `openid`. Its log said "Using
file-based token storage because no D-Bus session bus detected"; `strace`
showed it looking for `~/.gemini/antigravity-cli/antigravity-oauth-token`,
the same name with `-unified-session`, and
`~/.config/antigravity/credential-user-scope`.

The only hosts `agy` contacted were the ones above. No request used
WebSocket.

## Junie, Warp and Pi

Issue #187. Each run started with empty state directories for the client
[tested].

**Junie CLI.** `junie --trust-project "say hi"` in an empty directory. Its
Java runtime does not read the system CA store, so the test added the
mitmproxy CA to a copy of its `cacerts` and set
`JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=...`. Every request went over
HTTP/1.1, also when HTTP/2 was offered.

| Case | Requests with the credential |
|---|---|
| no credential | none; "Cannot find authorization" |
| `JUNIE_API_KEY=perm-<64>` | `GET ingrazzio-cloud-prod.labs.jb.gg /auth/reset` -> 401, then `POST ingrazzio-cloud-prod.labs.jb.gg /v1/decisions` -> 401 (3 times), all `Authorization: Bearer perm-<64>` |
| `JUNIE_SERVICE_ACCOUNT_ID`, `JUNIE_SERVICE_ACCOUNT_SECRET` | `POST oauth.account.jetbrains.com /api/rest/oauth2/token` (form body) with `Authorization: Basic base64(fake-sa-0000:<32>)` -> 401 "invalid_client" |
| `--provider=anthropic --anthropic-api-key=... --model=claude-sonnet-4-6` | `POST api.anthropic.com /v1/messages` -> 401 (3 times), `x-api-key: {p}` |
| `JUNIE_ANTHROPIC_API_KEY` only, or `--anthropic-api-key` without `--provider` | no request with the key; "Cannot find authorization" |

The `/v1/decisions` requests also carry `grazie-agent`,
`jetbrains-llm-context`, `x-llm-model` and license headers
(`x-accept-eap-license`, `x-accept-release-license`); none of them looked
like a credential by name. Without a credential Junie still contacted
`resources.jetbrains.com` (usage statistics configuration),
`ingrazzio-cloud-prod.labs.jb.gg /api/feature-flags/ga` and
`junie.jetbrains.com /api/public/no-auth/update-info`, all without a
credential.

**Warp Agent CLI.** `warp` has no one-shot mode, so the test ran it in a
pseudo terminal (`script`), typed `hi` after 15 seconds, and stopped it after
35 seconds, with `WARP_TUI_DISABLE_AUTOUPDATE=1` and
`WARP_API_KEY=wk-<40>`.

| Request | HTTP | Auth header |
|---|---|---|
| `POST app.warp.dev /graphql/v2?op` | 2 | `authorization: Bearer wk-<40>` -> 401 |
| `POST app.warp.dev /api/v1/oauth/device/auth` | 2 | none (the CLI started a device login by itself after the 401) |
| `POST app.warp.dev /api/v1/oauth/token` (polled, form body) | 2 | none -> 400 |
| `POST warpianwzlfqdq.dataplane.rudderstack.com /v1/batch` | 2 | `Basic base64(<27>:)`, an analytics key built into the client, not the user's |

All requests carry `x-warp-client-id`, `x-warp-client-version` and
`x-warp-os-*` headers. BYOK was not run: it needs the key in the OS secret
store.

**Pi.** `pi --print --model {provider}/{model} "hi"` [tested]. All requests
went over HTTP/1.1, also when HTTP/2 was offered.

| Case | Request | Auth headers |
|---|---|---|
| `ANTHROPIC_API_KEY`, `anthropic/claude-sonnet-4-6` | `POST api.anthropic.com /v1/messages?beta` | `x-api-key: {p}` |
| `OPENAI_API_KEY`, `openai/gpt-5.6` | `POST api.openai.com /v1/responses` | `authorization: Bearer {p}`, plus `session-id: <36>`, a session UUID |
| `GEMINI_API_KEY`, `google/gemini-3.5-flash` | `POST generativelanguage.googleapis.com /v1beta/models/gemini-3.5-flash:streamGenerateContent?alt` | `x-goog-api-key: {p}` |

Pi sent nothing else: no request to `pi.dev`, no telemetry, and no
WebSocket upgrade for OpenAI. Subscription logins were not run, because
each needs a real account.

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

For the later cases the setup changed in four small ways. mitmproxy got
`--set http2=false` for the HTTP/1.1 runs, and `--set
connection_strategy=lazy` for the gateway runs, so it can answer
`llm-gateway.test` without dialing it. The client got
`extra_hosts: ["llm-gateway.test:10.232.0.2"]` and `strace`. opencode came
from its GitHub release tarball, copied into the running client.

For #187 the same containers ran again, with four more changes. A
`request` hook answers `POST oauth2.googleapis.com /token` (and
`www.googleapis.com /oauth2/v4/token`) with `{"access_token": "ya29.FAKE...",
"expires_in": 3599, "token_type": "Bearer"}` when the file
`/addon/mock-google-token` exists; that request never reaches Google. The
addon also prints the values of `content-type` and `x-goog-api-client`.
`agy`, Junie and Warp were copied into the running client from their
checked downloads, and Pi came from npm. Junie got a copy of its own
`cacerts` with the mitmproxy CA added. The service account key for case g
was a fresh RSA key made on the Mac for the test and deleted after.
Markers between runs were written from inside the proxy container, because
lines appended from the Mac side of the bind mount were sometimes lost.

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
- Whether a WebSocket session works through an HTTP/1.1-only proxy after a
  real `101`: the fake key got 401 before that.
- Whether Bedrock and Vertex AI accept a request that the proxy signed or
  gave a minted token: no proxy that signs was built, and there was no AWS
  or Google account.
- Two `TLS-FAIL` events for `api.githubcopilot.com` in the opencode Copilot
  run with HTTP/1.1 only; the requests in the table still went through.
- Antigravity CLI after a real login or with a real Google Cloud project:
  the model request, its host (`cloudcode-pa`, `businessaicode` or
  `aiplatform.googleapis.com`) and whether it uses gRPC or WebSocket. The
  made-up token stopped every run at `fetchDefaultConfig`. One HTTP/1.1
  run of case f waited for the timeout instead of stopping; a second run
  stopped as the others did.
- Whether Google accepts a token that the proxy minted for `agy`: no Google
  identity was used.
- Junie, Warp and Pi after the first 401, and their account logins.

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
- Decision 5: opencode also uses WebSocket for OpenAI by default; its
  `transport` setting `http` turns it off (tested).
- Section 6.9 table: the Bedrock and Vertex AI skip modes send no
  credential (verified); a proxy that signs for Bedrock must also cover
  `bedrock.{region}`.
- "Could not verify": the `Authorization` forms of gh and git, and the
  Basic user name, are now verified, and so is HTTP/1.1-only for these six
  clients. The path list is still open.
- (#187) Section 6.9 table: Antigravity CLI's Gemini key is a header swap
  (`x-goog-api-key`); its ADC mode is a proxy that mints and also answers
  `oauth2.googleapis.com/token`; its Google login stays in the VM. Junie
  and Warp API keys are header swaps.
- (#187) Decision 9: Antigravity CLI joins Claude and Gemini: its terms
  forbid option B.

In [`coding-agent-auth.md`](coding-agent-auth.md):

- Copilot CLI: the forms are `Bearer`, `bearer` and `token`; it sends the
  GitHub token itself to the Copilot API host, with no exchange; `ghp_` is
  refused before any request (verified).
- Codex: the WebSocket upgrade carries `Authorization: Bearer {p}`
  (verified); an API key also goes to `chatgpt.com`; `OPENAI_API_KEY` alone
  does not log `codex exec` in; `supports_websockets = false` works only on
  a custom provider.
- Claude Code: `x-api-key: {p}` verified, on eight paths of
  `api.anthropic.com`. The Bedrock and Vertex AI skip modes and the
  `ANTHROPIC_AUTH_TOKEN` gateway form are verified.
- opencode: the header forms and the Copilot route without exchange are
  verified; it uses WebSocket for OpenAI by default.
- (#187) Antigravity CLI, Junie, Warp and Pi: the new sections 6.4 to 6.8
  and 7 of that note rest on the runs above.
