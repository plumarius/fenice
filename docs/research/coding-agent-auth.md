# How coding agents authenticate, and which credentials a proxy can hold

Date: 2026-12-16. Builds on
[`tls-interception-proxy.md`](tls-interception-proxy.md) (branch
`docs/tls-interception-proxy`), sections 6.3 (placeholders only in a named
header, only in an exact listed form), 6.8 (what a hostile VM can still do
with the token) and 6.9 (onboarding, options A and B). Related parts of
PLAN.md: decision 14 (one GitHub token per VM, delivered over SSH) and
decision 16 (Claude Code `/login` in each VM).

## Question

Many developers reach coding agents through a company account. Which coding
agents do developers use, how does each agent authenticate in a company setting,
and for each kind of credential: can a placeholder-substituting proxy on the
Host hold the real secret, and what would onboarding look like?

The verdicts use five words:

| Verdict | Meaning |
|---|---|
| **header swap** | The proxy holds a fixed secret and swaps one header, as in section 6.3 of the TLS note |
| **proxy signs or mints** | The proxy must sign each request (AWS SigV4) or mint short-lived tokens itself (Google, Azure Entra) |
| **option A** | The proxy must rewrite token endpoint bodies (TLS note 6.9) |
| **option B** | fenice must own the login on the Host, and the VM must never refresh (TLS note 6.9) |
| **stays in VM** | The proxy cannot hold it |

## How each claim is known

- **[tested]**: run on 2026-12-16. Only downloads, `strings`, `grep` and
  `gh api`. I had no account or key for any product, logged in nowhere and
  sent no credential anywhere. The sections added for #187 (Antigravity
  CLI, Junie, Warp, Pi) also count runs in the Docker setup of
  [`auth-header-capture.md`](auth-header-capture.md) as [tested], with
  fake credentials only; [tested, mocked] means the proxy answered one
  request itself, as defined there.
- **[code]**: read in the source at the pinned tag or commit in the link.
- **[binary]**: the client is closed source, so I downloaded the shipped
  package at the named version and ran `strings` on it. This shows that a
  string exists in the program. It does not show how the program uses it,
  so it is weaker than [code].
- **[docs]**: from the vendor's official documentation, terms, blog or
  investor page, or an RFC.
- **(weak)**: seen only in a search result summary, or self-reported
  marketing. Not used for any verdict.

Client versions read:

| Client | Version | Released | Source |
|---|---|---|---|
| Claude Code | 2.1.348 | 2026-12-15 | closed; npm `@anthropic-ai/claude-code-linux-x64` (a Bun binary) |
| OpenAI Codex CLI | `rust-v0.178.0` (commit `1009efd`) | 2026-12-15 | [openai/codex](https://github.com/openai/codex/tree/rust-v0.178.0) |
| GitHub Copilot CLI | 1.0.127 | 2026-12-15 | closed; npm `@github/copilot-linux-x64` (auth code is a native Rust module) |
| Gemini CLI | v0.74.0 (commit `1f9ca72`) | 2026-12-15 | [google-gemini/gemini-cli](https://github.com/google-gemini/gemini-cli/tree/v0.74.0) |
| Cursor CLI | 2026.12.15-99da7c2 | 2026-12-15 | closed; Node bundle from `downloads.cursor.com` |
| Amazon Q Developer CLI | v1.19.7 (commit `cf39ab6`) | 2025-11-17, last release | [aws/amazon-q-developer-cli](https://github.com/aws/amazon-q-developer-cli/tree/cf39ab6297ee7654fcbeed253445d35fe5c92b07) |
| Kiro CLI | 3.11.0 | current stable | closed; binary from `prod.download.cli.kiro.dev` |
| opencode | v2.5.1 (commit `d98c6c1`) | 2026-12-09 | [anomalyco/opencode](https://github.com/anomalyco/opencode/tree/d98c6c183c72d0f9aa66108721b2a27c04936df2) |
| Aider | v0.86.0 (commit `a4be6cc`) | 2025-08-09, last release | [Aider-AI/aider](https://github.com/Aider-AI/aider/tree/a4be6ccd87ebaa59b361f3f028d116ce1761b626) |
| Goose | v1.63.0 (commit `b36eb94`) | 2026-12-10 | [block/goose](https://github.com/block/goose/tree/v1.63.0) |
| Antigravity CLI (`agy`) | 1.5.32 | served by the installer on 2026-12-16; the changelog lists 1.5.30 (2026-12-12) as the latest | closed; a Go binary, `cli_linux_arm64.tar.gz` from the manifest at `antigravity-cli-auto-updater-974169037036.us-central1.run.app`, SHA-512 checked |
| Junie CLI | 26.12.2 (build 4327.4) | 2026-12-15 | closed; a JVM app, `junie-release-4327.4-linux-aarch64.zip` from [JetBrains/junie releases](https://github.com/JetBrains/junie/releases/tag/4327.4), SHA-256 checked |
| Warp Agent CLI (`warp`) | v0.2026.12.09.08.19.stable_01 | 2026-12-09 | closed; a native binary from `releases.warp.dev` |
| Pi | v1.10.0 (commit `23b38e6`) | 2026-12-11 | [earendil-works/pi](https://github.com/earendil-works/pi/tree/v1.10.0), npm `@earendil-works/pi-coding-agent` |

Codex links below start with
`https://github.com/openai/codex/blob/rust-v0.178.0/codex-rs/`, and Gemini
CLI links with `https://github.com/google-gemini/gemini-cli/blob/v0.74.0/`.
Codex's documentation moved: `developers.openai.com/codex/...` now redirects
to `learn.chatgpt.com/docs/...` [tested].

## Result

1. **Every fixed API key fits a header swap.** Anthropic Console keys
   (`x-api-key: {p}`), OpenAI keys (`Authorization: Bearer {p}`), Gemini API
   keys (`x-goog-api-key: {p}`), Microsoft Foundry keys, Bedrock API keys,
   LLM gateway tokens, ChatGPT Business and Enterprise access tokens
   (`at-...`), and GitHub tokens for Copilot CLI. These can move behind the
   proxy first.
2. **The cloud routes that companies use need a proxy that signs or mints,
   and Claude Code already supports this.** With
   `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1` or `CLAUDE_CODE_SKIP_VERTEX_AUTH=1`,
   Claude Code sends requests with no cloud credential at all, for "gateways
   that sign requests themselves" [docs]. The proxy then adds a SigV4
   signature (Bedrock) or a Google access token it minted (Vertex AI). The
   VM holds no placeholder and no secret. A request log confirms that no
   credential and no signature leave the VM in these modes ([`auth-header-capture.md`](auth-header-capture.md),
   #111) [tested].
3. **Subscription logins do not fit, and for Claude and Gemini the terms
   forbid the workaround.** Claude Code and Codex logins use refresh tokens
   that rotate and travel in JSON bodies. Anthropic writes that "developers
   may not collect, store, or intermediate Claude.ai credentials or session
   tokens". Gemini CLI's terms page calls access to its backend "using
   third-party software, tools, or services (for example, using OpenClaw with
   Gemini CLI OAuth)" a violation. So option B is closed for Claude and
   Gemini, and option A would also have the proxy store real tokens. These
   logins stay in the VM, as in decision 16. Google's Antigravity terms say
   the same for Antigravity CLI (`agy`), which now serves most individual
   Google logins (section 6.8).
4. **OpenAI offers a sanctioned option B.** "Sign in with ChatGPT" (preview)
   lets an open-source app register its own OAuth client, refresh tokens
   itself, and run Codex with the access token as a plain `Bearer` value.
   The docs name "a self-hosted VM" as an agent host. This is the one
   subscription login that fenice could hold on the Host within the terms.
5. **Company plans (Claude Team and Enterprise, ChatGPT Business and
   Enterprise, Copilot Business and Enterprise) do not change the login.**
   The developer still logs in with a browser or device code. The company
   adds SSO in the browser and policy on the client (allowed organization,
   allowed login method). The exception: ChatGPT Business and Enterprise
   admins can issue fixed Codex access tokens, which fit a header swap.
6. **Codex uses WebSocket by default, and the auth header is on the
   upgrade request.** The TLS note's decision 5 refuses WebSocket in v1.
   Either the proxy swaps the header on the upgrade, or the VM turns
   WebSocket off for Codex. Both facts are now measured, and turning
   WebSocket off works only on a custom provider ([`auth-header-capture.md`](auth-header-capture.md), #111) [tested].
7. **Placeholders must look real.** Copilot CLI checks the token prefix
   (it refuses `ghp_` before any request, measured in
   [`auth-header-capture.md`](auth-header-capture.md)). Codex and Cursor parse the access token as a JWT and
   read `exp`. So each credential kind needs a placeholder of the right shape,
   not one fixed string.
8. **What companies use** (primary sources only): in the Stack Overflow
   Developer Survey 2026, of 12,255 respondents who answered, 65.5% used
   Claude Code in the past year, 58.7% GitHub Copilot, 29.5% OpenAI Codex,
   25.5% Cursor, 14.6% Gemini Code Assist, 13.6% opencode and 3.9% Amazon Q
   Developer. The sample is self-selected. Vendor numbers agree on the order
   of the first three but are not comparable.
9. **Antigravity CLI fits the proxy for keys and cloud identities, not for
   Google logins** (#187). A Gemini API key goes as `x-goog-api-key: {p}`
   to `generativelanguage.googleapis.com`: a header swap. With
   Application Default Credentials, `agy` first posts the ADC refresh token
   or a signed JWT to `oauth2.googleapis.com/token`. When the proxy answered
   that endpoint itself with a made-up access token, `agy` used it as
   `Authorization: Bearer {p}` on three hosts. So the narrow token endpoint
   idea of section 6.3 works for `agy` [tested, mocked]. The Google login
   stays in the VM: Antigravity's terms forbid using its OAuth tokens
   outside the official runtime.
10. **Junie, Warp and Pi each have a CLI agent that runs over SSH** (#187).
   Their own keys fit a header swap: Junie's API key and Warp's API key go
   as `Authorization: Bearer {p}` to one vendor host each, and Pi sends each
   provider's key in that provider's own form [tested]. Their account
   logins stay in the VM. Warp's own-key mode (BYOK) sends the provider key
   through Warp's servers, so a placeholder cannot work there [docs].

---

## 1. Which agents companies use

Only primary sources. None of this is market share.

**Stack Overflow Developer Survey 2026**
([AI data](https://survey.stackoverflow.co/2026/ai/data)) [docs]. 30,903
responses, collected 2026-06-23 to 2026-08-05 through Stack Overflow's own
channels, so the sample selects itself.

"Do you currently use AI tools or AI agents in your role at work?" (n=17,464):
65.9% use "AI coding assistants or coding agents", 17.8% use "Internal AI
tools built by my company", 17.2% use none.

"Have you used any of the following coding agents or assistants in the past
year?" (n=12,255):

| Tool | Share |
|---|---|
| Claude Code | 65.5% |
| GitHub Copilot | 58.7% |
| OpenAI Codex | 29.5% |
| Cursor | 25.5% |
| Google Antigravity | 16.0% |
| Gemini Code Assist | 14.6% |
| Open Code (opencode) | 13.6% |
| JetBrains AI | 12.8% |
| Windsurf | 6.5% |
| Cline | 4.5% |
| Amazon Q Developer | 3.9% |
| Aider | 2.1% |

The question does not separate work from personal use, and it does not ask
about the CLI separately from the IDE plugin. Gemini CLI and Kiro are not
listed.

**Vendor numbers** (each vendor measures something different):

- Anthropic, 2026-02-12: Claude Code "run-rate revenue has grown to over
  $2.5 billion", "Business subscriptions to Claude Code have quadrupled since
  the start of 2026", and "enterprise use has grown to represent over half of
  all Claude Code revenue"
  ([Series G post](https://www.anthropic.com/news/anthropic-raises-30-billion-series-g-funding-380-billion-post-money-valuation)) [docs].
  Stripe "Deployed Claude Code to 1,370 engineers", with "an enterprise binary
  version of Claude Code" that is "pre-configured with the rules, the tokens,
  the authentication" ([customer story](https://claude.com/customers/stripe)) [docs].
- OpenAI, 2026-06-02: "Codex now has more than 5 million weekly active users"
  ([post](https://openai.com/index/codex-for-knowledge-work/)) [docs]. The
  2026-04-21 post names Virgin Atlantic, Ramp, Notion, Cisco and Rakuten
  ([post](https://openai.com/index/scaling-codex-to-enterprises-worldwide/)) [docs].
- Microsoft, FY26 Q4 call, 2026-07-29: "GitHub Copilot now has 50 million
  users" ([investor page](https://www.microsoft.com/en-us/investor/events/fy-2026/earnings-fy-2026-q4)) [docs].
  This counts all of Copilot, not the CLI.
- Google, 2026-05-19: Gemini CLI has "our community of millions of users"
  ([post](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)) [docs].
  The same post moves free and Google AI Pro and Ultra users to Antigravity
  CLI on 2026-06-18. Gemini CLI now serves Gemini Code Assist Standard and
  Enterprise and paid API keys ([README](https://github.com/google-gemini/gemini-cli/blob/v0.74.0/README.md)) [code].
- Cursor: "passed $1B in annualized revenue" and "Over 70% of the Fortune
  500" (weak: search summaries of cursor.com blog posts). All
  `cursor.com/docs/cli/*` pages now redirect to `docs.grok.com` [tested].

**Reading:** Claude Code, Copilot and Codex are the three to support. opencode
is worth supporting because it reuses the same credentials. Gemini CLI is
now mainly for Google Cloud customers with Code Assist licenses. Google
Antigravity (16.0%) is ahead of Gemini Code Assist, and its CLI, `agy`, now
takes the individual Google logins that Gemini CLI had (section 6.4).

---

## 2. Comparison

One row per credential kind. "Hosts" are the hosts that receive the secret.

### 2.1 Claude Code

| Credential | Stored where | Hosts and header | Refresh | Verdict |
|---|---|---|---|---|
| `/login`, Pro, Max, Team, Enterprise | Keychain (macOS), `~/.claude/.credentials.json` (Linux) | `api.anthropic.com`: `Authorization: Bearer {access}` plus `anthropic-beta: oauth-2025-04-20` | `platform.claude.com/v1/oauth/token`, JSON bodies, refresh token rotates and works once | option B, forbidden by terms -> **stays in VM** |
| `claude setup-token` | env `CLAUDE_CODE_OAUTH_TOKEN` | `api.anthropic.com`: `Authorization: Bearer {p}` | none, valid one year | technically **header swap**; terms risk (section 3.9) |
| Console API key | env `ANTHROPIC_API_KEY`, or saved with the login | `api.anthropic.com`: `x-api-key: {p}` | none | **header swap** |
| `ANTHROPIC_AUTH_TOKEN` (gateway) | env | `ANTHROPIC_BASE_URL` host: `Authorization: Bearer {p}` | none | **header swap** |
| `apiKeyHelper` output | a command's stdout | both `x-api-key: {p}` and `Authorization: Bearer {p}` | reruns every 5 min and on 401 | **header swap** (two headers) |
| Bedrock, IAM or SSO | AWS chain (`~/.aws`, env, SSO) | `bedrock-runtime.{region}.amazonaws.com`, SigV4 | AWS SDK | **proxy signs** (with `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`) |
| Bedrock API key | env `AWS_BEARER_TOKEN_BEDROCK` | `bedrock-runtime...`: `Authorization` | none (up to 12 h or a set date) | **header swap** |
| Vertex AI | ADC | `aiplatform.googleapis.com`: `Authorization: Bearer ya29...` | Google token endpoint | **proxy mints** (with `CLAUDE_CODE_SKIP_VERTEX_AUTH=1`) |
| Foundry API key | env `ANTHROPIC_FOUNDRY_API_KEY` | `{resource}.services.ai.azure.com`: `x-api-key: {p}` | none | **header swap** |
| Foundry Entra ID | Azure chain (`az login`) | same host: `Authorization: Bearer` | Azure SDK | **proxy mints** (with `CLAUDE_CODE_SKIP_FOUNDRY_AUTH=1`) |
| Claude apps gateway session | client, pinned per host | company's gateway | JWT, silent refresh | **stays in VM** (pinned; the gateway already holds the real secret) |

### 2.2 OpenAI Codex CLI

| Credential | Stored where | Hosts and header | Refresh | Verdict |
|---|---|---|---|---|
| Sign in with ChatGPT (Codex's own client) | `~/.codex/auth.json` or keyring "Codex Auth" | `chatgpt.com/backend-api/codex`: `Authorization: Bearer {access}`, `chatgpt-account-id: {uuid}`; HTTP and WebSocket | `auth.openai.com/oauth/token`, JSON bodies, rotates, reuse detected | **option B** (no explicit terms clause; undocumented) |
| Sign in with ChatGPT for open-source apps (own client) | the app | `api.openai.com/v1/responses`: `Authorization: Bearer {p}` | the app refreshes; 1 h access, 30-day rotating refresh | **option B, sanctioned**, then header swap |
| API key | `auth.json` or env `CODEX_API_KEY` | `api.openai.com/v1`: `Authorization: Bearer {p}` | none | **header swap** |
| Access token `at-...` (Business, Enterprise) | env `CODEX_ACCESS_TOKEN` or `auth.json` | `auth.openai.com` (whoami) and `chatgpt.com`: `Authorization: Bearer {p}` | none (1 to 90 days) | **header swap** |
| Agent identity JWT | `auth.json` | `Authorization: AgentAssertion ...`, Ed25519 signed per request | none | **proxy signs**, or stays in VM |
| Azure OpenAI key (`model_providers`) | env named by `env_key` | `{name}.openai.azure.com`: `Authorization: Bearer {p}` (or `api-key: {p}` via `env_http_headers`) | none | **header swap** |
| Azure Entra, via `auth` command | a command's stdout | same | command reruns | **proxy mints** |

### 2.3 GitHub Copilot CLI

| Credential | Stored where | Hosts and header | Refresh | Verdict |
|---|---|---|---|---|
| OAuth `gho_` from `/login` (Individual, Business, Enterprise) | keychain service `copilot-cli`, else `~/.copilot/config.json` | `api.github.com`, `api.{individual,business,enterprise}.githubcopilot.com`: `Authorization: Bearer {p}`, also `bearer {p}` and `token {p}` on some `api.github.com` paths (measured, [`auth-header-capture.md`](auth-header-capture.md)) | none; revoked after a year unused | **header swap** |
| Fine-grained PAT `github_pat_` with "Copilot Requests" | env `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN` | same | none, fixed expiry | **header swap** |
| GitHub App user token `ghu_` | env only | same | 8 h, refresh outside the CLI | **header swap** if the Host refreshes |

### 2.4 Gemini CLI

| Credential | Stored where | Hosts and header | Refresh | Verdict |
|---|---|---|---|---|
| Login with Google (Code Assist Standard, Enterprise) | `~/.gemini/oauth_creds.json` | `cloudcode-pa.googleapis.com`: `Authorization: Bearer ya29...` | `oauth2.googleapis.com/token`, form body | proxy mints, but forbidden by terms -> **stays in VM** |
| Gemini API key | env `GEMINI_API_KEY` or keychain | `generativelanguage.googleapis.com`: `x-goog-api-key: {p}` | none | **header swap** |
| Vertex AI express key | env `GOOGLE_API_KEY` | `aiplatform.googleapis.com`: `x-goog-api-key: {p}` | none | **header swap** |
| Vertex AI with ADC or service account | ADC file | `{region}-aiplatform.googleapis.com`: `Authorization: Bearer ya29...` | client refreshes with body | **proxy mints**, but no clean way to stop the client refreshing (section 6.3) |

### 2.5 Antigravity CLI (`agy`)

| Credential | Stored where | Hosts and header | Refresh | Verdict |
|---|---|---|---|---|
| Google login: personal Free, Pro, Ultra; Workspace; Gemini Team plans; Gemini Enterprise; BYOID through Workforce Identity Federation | OS keyring; with no D-Bus, files in `~/.gemini/antigravity-cli/` | not measured (needs a real login); the binary names `cloudcode-pa.googleapis.com` and `businessaicode.googleapis.com` | `oauth2.googleapis.com/token`, Antigravity's own OAuth client | forbidden by terms -> **stays in VM** |
| Gemini API key (`modelProvider: "gemini"` plus env `GEMINI_API_KEY`) | env only | `generativelanguage.googleapis.com` (or `GOOGLE_GEMINI_BASE_URL`): `x-goog-api-key: {p}` | none | **header swap** |
| ADC (`AGY_ADC_AUTH=true`), user or service account, for a Google Cloud project or Gemini Enterprise | ADC file | `businessaicode.googleapis.com`, `www.googleapis.com`, `play.googleapis.com`: `Authorization: Bearer {p}`, plus `X-Goog-User-Project` | client posts the refresh token or a signed JWT to `oauth2.googleapis.com/token` | **proxy mints, and answers the token endpoint** (tested with a mock, section 6.7) |

### 2.6 Other agents (brief)

| Agent and credential | Header | Verdict |
|---|---|---|
| Cursor CLI browser login | `api2.cursor.sh`: `Authorization: Bearer`, refresh bound to a DPoP key | **stays in VM** |
| Cursor CLI `CURSOR_API_KEY` | `Authorization: Bearer {p}` on the exchange call only; a short-lived token comes back in the body | header swap for the key; the short-lived token still reaches the VM |
| Amazon Q CLI, Builder ID or Identity Center | `q.{region}.amazonaws.com`: `Authorization: Bearer` | **option B** (terms not found) |
| Amazon Q CLI SigV4 mode | SigV4 | **proxy signs** |
| Kiro CLI `KIRO_API_KEY` | not verified | probably **header swap** |
| opencode, API keys and Copilot provider | same as the provider's own | **header swap** |
| Aider (provider keys through LiteLLM) | same as the provider's own | **header swap** |
| Goose (provider keys) | same as the provider's own | **header swap** |
| Amp `AMP_API_KEY` | not verified | probably **header swap** |
| Junie CLI JetBrains Account login | not measured | **stays in VM** |
| Junie CLI API key `JUNIE_API_KEY` | `ingrazzio-cloud-prod.labs.jb.gg`: `Authorization: Bearer {p}` | **header swap** |
| Junie CLI service account | `oauth.account.jetbrains.com`: `Basic base64(id:secret)`; an OAuth token endpoint, so a short-lived token should come back in the body (not seen) | header swap for the secret; the short-lived token would still reach the VM |
| Junie CLI own provider keys (BYOK) | same as the provider's own | **header swap** |
| Warp Agent CLI account login (device code) | `app.warp.dev` OAuth device flow | **stays in VM** |
| Warp Agent CLI `WARP_API_KEY` | `app.warp.dev`: `authorization: Bearer {p}` | **header swap** |
| Warp Agent CLI own provider keys (BYOK) | the key goes to Warp's servers with the prompt | **stays in VM** |
| Pi, provider API keys | same as the provider's own | **header swap** |
| Pi, subscription logins (ChatGPT, Copilot, Google AI Ultra, others) | per provider | as for that provider; Google AI Ultra refresh is bound to a DPoP key -> **stays in VM** |

The sections below give the evidence for each row.

---

## 3. Claude Code

Claude Code 2.1.348 ships as a Bun-compiled binary. Its JavaScript is
compiled to bytecode, so only string literals are readable. Docs are at
`code.claude.com/docs/en/`, and each page has a `.md` copy.

### 3.1 Subscription `/login` (Pro, Max, Ultra, Team, Enterprise)

**Storage.** "Credentials go to the macOS Keychain"; on Linux,
`~/.claude/.credentials.json` with mode 0600; `CLAUDE_CONFIG_DIR` moves both
([authentication](https://code.claude.com/docs/en/authentication#credential-management)) [docs].
The binary contains the field names `claudeAiOauth`, `refreshToken`,
`expiresAt` and `subscriptionType` [binary]. The layout below is from those
names; I could not read the structure itself:

```json
{"claudeAiOauth": {
  "accessToken": "sk-ant-oat01-FAKE",
  "refreshToken": "sk-ant-ort01-FAKE",
  "expiresAt": 1767225600000,
  "scopes": ["user:inference", "user:profile", "user:sessions:claude_code"],
  "subscriptionType": "max"}}
```

**Hosts and headers.** Model calls go to `api.anthropic.com/v1/messages`:

```
POST /v1/messages HTTP/1.1
Host: api.anthropic.com
Authorization: Bearer sk-ant-oat01-FAKE
anthropic-beta: oauth-2025-04-20,...
anthropic-version: 2023-06-01
```

The docs say the `anthropic-beta` header "also carries an OAuth capability
that the upstream requires, and stripping it fails those requests with
`401`" ([gateway protocol](https://code.claude.com/docs/en/llm-gateway-protocol#request-headers)) [docs].
The value `oauth-2025-04-20` is in the binary [binary]. The client sends it
itself, so it does not stop a header swap. The binary also holds paths under
`api.anthropic.com/api/oauth/` (`profile`, `usage`,
`claude_cli/create_api_key`, and others) [binary], so the token likely
reaches those too.

**Refresh.** "OAuth token exchange, refresh, and revocation also go to
[`platform.claude.com`] for claude.ai accounts"
([network-config](https://code.claude.com/docs/en/network-config#network-access-requirements)) [docs].
The binary contains `https://platform.claude.com/v1/oauth/token` and the
message "CLAUDE_CODE_CUSTOM_OAUTH_URL is not an approved endpoint." [binary],
so the token host cannot be moved by configuration. The refresh token
rotates: "A refresh token works once, because the exchange replaces it"
([env-vars](https://code.claude.com/docs/en/env-vars), entry
`CLAUDE_CODE_OAUTH_REFRESH_TOKEN`) [docs]. Reuse revokes the login: "Before
v2.1.211, waking the machine from sleep could cause two sessions to renew
with the same token, which revoked the saved login"
([troubleshooting](https://code.claude.com/docs/en/troubleshoot-install#not-logged-in-or-token-expired)) [docs].
The login also has a fixed end: "Using Claude Code doesn't extend the login"
([authentication](https://code.claude.com/docs/en/authentication#check-when-a-stored-login-ends)) [docs].
On a 401 the client refreshes and retries
([errors](https://code.claude.com/docs/en/errors)) [docs].

**Account headers.** The binary contains `x-organization-uuid` and
`anthropic-organization` [binary]. I could not see whether model requests
send them. No signing.

**Verdict: stays in VM.** Technically this is option B (or A): the access
token is a plain `Bearer` value, but the client holds a rotating refresh
token and would refresh after any 401. Anthropic's terms forbid fenice from
holding it (section 3.9).

### 3.2 Claude for Teams and Enterprise

"Team members install Claude Code and log in with their claude.ai accounts"
([authentication](https://code.claude.com/docs/en/authentication#claude-for-teams-or-enterprise)) [docs].
SSO happens in the browser on claude.ai. The CLI flow and the tokens are the
same as in 3.1. Admin controls live in managed settings
([settings reference](https://code.claude.com/docs/en/settings-reference)) [docs]:

```json
{
  "forceLoginMethod": "claudeai",
  "forceLoginOrgUUID": "00000000-0000-0000-0000-000000000000"
}
```

Under `forceLoginOrgUUID` or `forceLoginMethod`, sessions that use
`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `apiKeyHelper` are "blocked at
startup" [docs]. So if a company's managed settings reach the VM, a
placeholder API key does not even start. The settings file is in the VM's
`/etc`, which fenice writes; server-managed settings are fetched only after
a claude.ai login [docs].

### 3.3 Console API key

```
ANTHROPIC_API_KEY=sk-ant-api03-FAKE
->
x-api-key: sk-ant-api03-FAKE
```

The key is "Sent as the `X-Api-Key` header"
([authentication](https://code.claude.com/docs/en/authentication#authentication-precedence)) [docs].
A request log confirms `x-api-key: {p}`, a bare value, on `/v1/messages`
and seven other paths of `api.anthropic.com`, including
`/api/event_logging/v2/batch` ([`auth-header-capture.md`](auth-header-capture.md), #111) [tested].
No refresh, no account header, no signing. **Verdict: header swap.** The
terms allow it: "This does not restrict how customers provision and manage
their own API keys or third-party inference provider credentials -- for
example, configuring an API key in a development environment, secrets
manager, or machine image for use by the customer's own authorized users"
([legal and compliance](https://code.claude.com/docs/en/legal-and-compliance#authentication-and-credential-use)) [docs]
(the page has a dash where I wrote "--").

### 3.4 `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL` and LLM gateways

`ANTHROPIC_AUTH_TOKEN` is a "Custom value for the `Authorization` header (the
value you set here will be prefixed with `Bearer `)"
([env-vars](https://code.claude.com/docs/en/env-vars)) [docs]. It goes to
`ANTHROPIC_BASE_URL` if set, else to `api.anthropic.com`. A request log
confirms `Authorization: Bearer {p}` to the gateway, with no `x-api-key`;
`api.anthropic.com` still got event logs, but without the token
([`auth-header-capture.md`](auth-header-capture.md)) [tested]. A company LLM
gateway (LiteLLM or a company's own) usually issues such a token. Gateways
must forward `anthropic-beta` and `anthropic-version` unchanged
([gateway protocol](https://code.claude.com/docs/en/llm-gateway-protocol)) [docs].
**Verdict: header swap**, with the gateway's host in the secret's host list.

`ANTHROPIC_CUSTOM_HEADERS` (newline-separated `Name: Value`) can carry any
other gateway header [docs]; each one is a separate swap rule.

### 3.5 `apiKeyHelper`

A shell command whose output Claude Code "sends ... as both the `X-Api-Key`
and `Authorization: Bearer` headers"
([settings reference](https://code.claude.com/docs/en/settings-reference#apikeyhelper)) [docs].
It reruns after 5 minutes (`CLAUDE_CODE_API_KEY_HELPER_TTL_MS`), on 401 or
403, and when its output is an expired JWT [docs]. A helper that prints a
fixed placeholder works:

```json
{"apiKeyHelper": "echo fenice-placeholder-gateway-1"}
```

**Verdict: header swap**, with one rule for each of the two headers.

### 3.6 Amazon Bedrock

Bedrock with IAM or SSO credentials uses the AWS SDK chain (`~/.aws`,
`AWS_ACCESS_KEY_ID`, `AWS_PROFILE` with `aws sso login`, and the settings
`awsAuthRefresh` and `awsCredentialExport`)
([Bedrock](https://code.claude.com/docs/en/amazon-bedrock#2-configure-aws-credentials)) [docs].
Requests to `bedrock-runtime.{region}.amazonaws.com` carry a SigV4 signature
over the headers and the body hash, so a header swap breaks the signature.

Claude Code supports a proxy that signs. With `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`
it sends unsigned requests (verified in [`auth-header-capture.md`](auth-header-capture.md): no
`Authorization` and no `X-Amz-*` signature, to
`bedrock-runtime.{region}` and to `GET bedrock.{region} /inference-profiles`)
[tested], and `ANTHROPIC_BEDROCK_BASE_URL` can point them at
a gateway [docs]. The docs describe the related
`CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH` as "for gateways that sign requests
themselves" [docs]. In the VM:

```
CLAUDE_CODE_USE_BEDROCK=1
CLAUDE_CODE_SKIP_BEDROCK_AUTH=1
AWS_REGION=us-east-1
```

The proxy then signs each request to `bedrock-runtime.us-east-1.amazonaws.com`
with credentials it holds (for example an IAM role or SSO session on the
Host). **Verdict: proxy signs.** The VM holds no AWS secret and no
placeholder.

Bedrock API keys are different. `AWS_BEARER_TOKEN_BEDROCK` is "a bearer token
that authenticates your requests in place of AWS credentials". Claude Code
"sends that Amazon Bedrock API key as the `Authorization` header"
([gateway connect](https://code.claude.com/docs/en/llm-gateway-connect#amazon-bedrock)) [docs].
**Verdict: header swap.**

### 3.7 Google Vertex AI and Microsoft Foundry

Vertex AI uses ADC (`gcloud auth application-default login` or
`GOOGLE_APPLICATION_CREDENTIALS`) and `ANTHROPIC_VERTEX_PROJECT_ID`
([Vertex AI](https://code.claude.com/docs/en/google-vertex-ai#3-configure-gcp-credentials)) [docs].
The access token is a short-lived `Bearer ya29...` value. With
`CLAUDE_CODE_SKIP_VERTEX_AUTH=1` Claude Code sends no Google credential [docs]
(verified for `POST {region}-aiplatform.googleapis.com .../:streamRawPredict`
in [`auth-header-capture.md`](auth-header-capture.md) [tested]).
**Verdict: proxy mints**: the Host holds the service account or ADC, mints
access tokens, and adds `Authorization: Bearer {token}` to requests to
`aiplatform.googleapis.com`.

Microsoft Foundry exists (`CLAUDE_CODE_USE_FOUNDRY=1`, base URL such as
`https://{resource}.services.ai.azure.com/anthropic`)
([Foundry](https://code.claude.com/docs/en/microsoft-foundry)) [docs]:

- `ANTHROPIC_FOUNDRY_API_KEY` is "sent to the gateway as the `x-api-key`
  header": **header swap**.
- `ANTHROPIC_FOUNDRY_AUTH_TOKEN` (v2.1.203 and later) is sent as
  `Authorization: Bearer`: **header swap**, but an Entra token expires, so
  the Host must replace it.
- The Azure credential chain (`az login`): **proxy mints**, with
  `CLAUDE_CODE_SKIP_FOUNDRY_AUTH=1`, which "preserves the `Authorization`
  header you supply" [docs].

### 3.8 `claude setup-token`

It runs the `/login` browser flow and prints a "one-year OAuth token" that
the user puts in `CLAUDE_CODE_OAUTH_TOKEN`
([authentication](https://code.claude.com/docs/en/authentication#generate-a-long-lived-token)) [docs].
"Unless you run /login, Claude Code uses the token you set for the whole
session. To replace an expired token, generate a new one and restart"
([env-vars](https://code.claude.com/docs/en/env-vars)) [docs]. There is no
refresh token, and nothing travels in a body. The binary says
"env-var and setup-token sessions default to user:inference only" [binary].
It obeys `forceLoginMethod` but not `forceLoginOrgUUID`, so a user "can mint a
token in a different organization" [docs].

```
CLAUDE_CODE_OAUTH_TOKEN=fenice-placeholder-claude-1
->
Authorization: Bearer sk-ant-oat01-FAKE
```

**Verdict: technically header swap.** PLAN.md decision 16 rejected
setup-token because "it would put a one-year secret that cannot be renewed in
every VM". Behind the proxy the secret would stay on the Host, so that reason
goes away. The terms risk in 3.9 remains. I did not check whether the client
checks the token's prefix locally; if it does, the placeholder must start
with `sk-ant-oat01-`.

### 3.9 Anthropic's terms on subscription tokens

From [legal and compliance](https://code.claude.com/docs/en/legal-and-compliance#authentication-and-credential-use) [docs]:

> OAuth authentication is intended exclusively for purchasers of Claude
> Free, Pro, Max, Ultra, Team, and Enterprise subscription plans and is
> designed to support ordinary use of Claude Code and other native Anthropic
> applications.

> Anthropic does not permit third-party developers to offer Claude.ai login
> into their own applications, or to route requests through Free, Pro, Max,
> or Ultra plan credentials on behalf of their users. Moreover, developers
> may not collect, store, or intermediate Claude.ai credentials or session
> tokens

and, after a dash, "sign-in to a Claude account must complete through
Anthropic's own flow." The same page allows the fenice model as long as the
login happens in the client:

> Nor does it prevent an end user from signing in to the unmodified Claude
> Code binary with their own Claude subscription, including where a platform
> hosts Claude Code as described under *Can customers offer Claude Code in
> their products?* above.

That section also says: "Claude Code must be installed and run as published
by Anthropic, and customers may not remove, disable, or restrict any
authentication method built into it" [docs]. The Consumer Terms (effective
2025-10-08) add: "You may not share your Account login information, Anthropic
API key, or Account credentials with anyone else"
([consumer terms](https://www.anthropic.com/legal/consumer-terms)) [docs].

My reading (interpretation, not legal advice): option B makes fenice
"collect, store, or intermediate" claude.ai tokens, and option A does too,
because the proxy would hold the real tokens. A setup-token held on the Host
is also a stored claude.ai token. fenice runs on hardware its user owns,
which may matter, but the text makes no exception for it. Anthropic shows it
enforces this: opencode issue
[#7410](https://github.com/anomalyco/opencode/issues/7410) (2026-01-09)
reports Claude Max logins failing in opencode, later issues quote the server
error "This credential is only authorized for use with Claude Code and cannot
be used for other API requests." ([#10982](https://github.com/anomalyco/opencode/issues/10982)),
and opencode PR [#18186](https://github.com/anomalyco/opencode/pull/18186)
"anthropic legal requests" (merged 2026-03-19) removed its Anthropic OAuth
plugin [docs]. opencode v2.5.1 now runs the real `claude` binary through the
Agent SDK for subscription use
([query-options.ts](https://github.com/anomalyco/opencode/blob/d98c6c183c72d0f9aa66108721b2a27c04936df2/packages/core/src/plugin/provider/claude-agent/claude/query-options.ts)) [code].

---

## 4. OpenAI Codex CLI

Two facts apply to every Codex credential:

- **Custom CA.** "If your network uses a corporate TLS proxy or private root
  CA, set CODEX_CA_CERTIFICATE to a PEM bundle before logging in. When
  CODEX_CA_CERTIFICATE is unset, Codex falls back to SSL_CERT_FILE"
  ([auth](https://learn.chatgpt.com/docs/auth)) [docs]. This matches the TLS
  note's per-tool settings in section 4.
- **WebSocket.** The built-in OpenAI provider has `supports_websockets: true`
  ([model-provider-info/src/lib.rs](https://github.com/openai/codex/blob/rust-v0.178.0/codex-rs/model-provider-info/src/lib.rs) L580-625) [code],
  and the upgrade request carries the auth headers
  (`codex-api/src/endpoint/responses_websocket.rs` L781) [code]. A
  request log confirms `Authorization: Bearer {p}` on the upgrade, and
  shows that `supports_websockets = false` works only on a custom provider;
  the built-in `openai` provider ignores it ([`auth-header-capture.md`](auth-header-capture.md), #111) [tested].

The base URL depends on the login: a ChatGPT login or access token uses
`https://chatgpt.com/backend-api/codex`, an API key uses
`https://api.openai.com/v1` (`model-provider-info/src/lib.rs` L486-500) [code].
But with an API key and no `base_url`, the models list goes to
`chatgpt.com/backend-api/codex/models` with the same `Bearer` key
(`model-provider/src/models_endpoint.rs` L231-242) [code] [tested in
[`auth-header-capture.md`](auth-header-capture.md)].

### 4.1 Sign in with ChatGPT (Plus, Pro, Business, Enterprise, Edu)

**Storage.** `~/.codex/auth.json`, or the OS keyring (service "Codex Auth")
when `cli_auth_credentials_store = "keyring"` (`login/src/auth/storage.rs`
L61-87, L425-439) [code]:

```json
{
  "auth_mode": "chatgpt",
  "OPENAI_API_KEY": null,
  "tokens": {
    "id_token": "eyJhbGciOi.FAKE.FAKE",
    "access_token": "eyJhbGciOi.FAKE.FAKE",
    "refresh_token": "rt_FAKE",
    "account_id": "00000000-0000-0000-0000-000000000000"
  },
  "last_refresh": "2026-12-16T10:00:00Z"
}
```

At login Codex also tries to exchange the `id_token` for a Platform API key
(RFC 8693 token exchange at `auth.openai.com/oauth/token`) and stores it as
`OPENAI_API_KEY` (`login/src/server.rs` L524-528, L1150-1180) [code]. So
the file can hold a second secret.

The login is PKCE against `https://auth.openai.com` with client ID
`app_EMoamEEZ73f0CkXaXp7hrann` (`login/src/auth/manager.rs` L2022) [code].
`codex login --device-auth` uses a device code instead
(`login/src/device_code_auth.rs`) [code]; a workspace admin must enable it
[docs].

**Hosts and headers** (`model-provider/src/bearer_auth_provider.rs` L34-46) [code]:

```
GET /backend-api/codex/responses HTTP/1.1
Host: chatgpt.com
Authorization: Bearer eyJhbGciOi.FAKE.FAKE
chatgpt-account-id: 00000000-0000-0000-0000-000000000000
originator: codex_cli_rs
Upgrade: websocket
```

`chatgpt-account-id` is the workspace UUID, not a secret.

**Refresh.** `POST https://auth.openai.com/oauth/token` with a JSON body
(`login/src/auth/manager.rs` L1940-1950, `login/src/oauth/client.rs`
L97-135) [code]:

```json
{"client_id": "app_EMoamEEZ73f0CkXaXp7hrann", "grant_type": "refresh_token", "refresh_token": "rt_FAKE"}
```

The response body holds new `id_token`, `access_token` and `refresh_token`
values. Codex refreshes when the access token's JWT `exp` is less than 5
minutes away, when `last_refresh` is older than 8 days if `exp` cannot be
read, and after a 401 (`manager.rs` L252-253, L3910-3928;
`model-provider/src/auth.rs` L262) [code]. The refresh token rotates: the
code handles `refresh_token_reused` (`manager.rs` L255-257) [code], and the
docs say "Do not share the same file across concurrent jobs or multiple
machines" ([CI/CD auth](https://learn.chatgpt.com/docs/auth/ci-cd-auth.md)) [docs].

**Verdict: option B.** Codex decodes the JWTs without checking signatures
(`login/src/token_data.rs` L161-192) [code], so fenice could write an
`auth.json` with a fake access token whose `exp` is years away. Codex would
then never refresh on its own, and the proxy would swap `Authorization` on
`chatgpt.com`. A 401 would still make Codex post the fake refresh token to
`auth.openai.com`, so the proxy must answer that call itself. The Host would
refresh with Codex's own client ID, which the docs do not describe. The CI
doc says: "the supported CI/CD strategy is not "call the refresh API
yourself." It is "run Codex and persist the updated `auth.json`.""
([CI/CD auth](https://learn.chatgpt.com/docs/auth/ci-cd-auth.md)) [docs].
I found no sentence that forbids this outright (section 4.6).

### 4.2 Sign in with ChatGPT for open-source apps (a sanctioned option B)

OpenAI documents a way for open-source and self-hosted tools to use a user's
ChatGPT plan through their own OAuth client
([Sign in with ChatGPT, full text](https://developers.openai.com/siwc/llms-full.txt)) [docs]:

- The app registers itself at sign-in with `client_id=dynamic_agent_client`
  and gets an issued `client_id`. "This direct flow needs neither a client
  secret nor a partner API key."
- Scopes `openid profile email offline_access resource.invoke chatgpt.tokens.use.direct`,
  token endpoint `https://auth.openai.com/api/accounts/oauth/token`.
- "Access tokens are valid for one hour (`expires_in: 3600`)." Refresh tokens
  last 30 days, and each refresh returns a new one.
- The doc gives the example of "a laptop installation or a self-hosted VM" as
  an agent host: one issued `client_id` can serve several hosts, each with
  its own `ext_agent_host_id`.
- To run Codex with it, the app sets a custom provider and "Codex sends the
  user's OAuth access token as `Authorization: Bearer <access_token>` on
  requests to `/v1/responses`":

```toml
[model_providers.chatgpt-plan]
name = "ChatGPT plan"
base_url = "https://api.openai.com/v1"
env_key = "ACCESS_TOKEN"
wire_api = "responses"
requires_openai_auth = false
supports_websockets = false
```

Limits: preview only; Responses API only; no hosted tools; "Host-specific
usage attribution and revocation of ChatGPT plan access for transferred
sessions are not yet available." Workspace admins must allow plan use in
other services [docs]. The partner list names opencode among "Open-source
integrations" ([Sign in with ChatGPT](https://learn.chatgpt.com/docs/sign-in-with-chatgpt.md)) [docs].

**Verdict: option B within the terms, then header swap.** The Host owns the
login and the refresh; the VM gets `ACCESS_TOKEN=fenice-placeholder-openai-1`
and never sees a real token. WebSocket is off in this setup.

### 4.3 API key

```
printenv OPENAI_API_KEY | codex login --with-api-key
```

stores `{"auth_mode":"apikey","OPENAI_API_KEY":"sk-proj-FAKE"}` in
`auth.json` (`login/src/auth/manager.rs` L1155-1170) [code]. `CODEX_API_KEY`
in the environment wins for `codex exec` (L1701-1708) [code].
`OPENAI_API_KEY` alone does not log `codex exec` in: it stops with "Not
logged in" ([`auth-header-capture.md`](auth-header-capture.md)) [tested]. It goes to
`api.openai.com/v1` as `Authorization: Bearer {key}`; `OPENAI_ORGANIZATION`
and `OPENAI_PROJECT` add optional, non-secret headers [code]. "API keys are
still the recommended default for automation"
([auth](https://learn.chatgpt.com/docs/auth)) [docs]. **Verdict: header swap.**

### 4.4 Access tokens for ChatGPT Business and Enterprise

Admins create them at `chatgpt.com/admin/access-tokens`, valid for 1 to 90
days ([access tokens](https://learn.chatgpt.com/docs/enterprise/access-tokens.md)) [docs].
"Access tokens are intended for trusted scripts, schedulers, and private CI
runners" ([auth](https://learn.chatgpt.com/docs/auth)) [docs]. The client
reads `CODEX_ACCESS_TOKEN` or `codex login --with-access-token` and checks the
`at-` prefix (`login/src/auth/access_token.rs` L1-14) [code]. It calls
`GET https://auth.openai.com/api/accounts/v1/user-auth-credential/whoami`,
then `chatgpt.com/backend-api/codex`, both with `Authorization: Bearer at-...`
(`login/src/auth/personal_access_token.rs` L92-100) [code]. No refresh.
**Verdict: header swap** on two hosts, with a placeholder that starts with
`at-`.

Admin controls: `forced_login_method` and `forced_chatgpt_workspace_id` in
`config.toml`, and `allowed_login_methods` and `allowed_chatgpt_workspaces`
in `/etc/codex/requirements.toml`. "If the active credentials don't match the
configured restrictions, Codex logs the user out and exits"
([auth](https://learn.chatgpt.com/docs/auth),
[managed configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration.md)) [docs].

### 4.5 Azure OpenAI and custom providers

From [advanced config](https://learn.chatgpt.com/docs/config-file/config-advanced) [docs]:

```toml
[model_providers.azure]
name = "Azure"
base_url = "https://YOUR_PROJECT_NAME.openai.azure.com/openai"
env_key = "AZURE_OPENAI_API_KEY"
query_params = { api-version = "2025-04-01-preview" }
wire_api = "responses"
```

The value of `env_key` is always sent as `Authorization: Bearer {value}`
(`model-provider/src/auth.rs` L448-460) [code]. `env_http_headers` sends an
environment variable in any named header, for example
`{ "api-key" = "AZURE_OPENAI_API_KEY" }` [code]. Codex has no Entra ID code;
a provider's `auth` command (with `refresh_interval_ms`) can print a token
from `az account get-access-token` [docs]. **Verdicts:** an Azure key is a
**header swap**; an Entra token is **proxy mints** (the VM's command prints a
placeholder). Codex's built-in Bedrock and Vertex providers use the AWS chain
and `gcloud`, so they are **proxy signs or mints** [docs].

### 4.6 OpenAI's terms

I found no sentence that allows or forbids reusing Codex's own client ID from
another program. The general clauses:

- "You may not share your account credentials or make your account available
  to anyone else and are responsible for all activities that occur under your
  account." ([Terms of Use](https://openai.com/policies/terms-of-use/), effective 2026-01-01) [docs]
- "Customer will not share Account access credentials or individual login
  credentials between multiple users." ([Services Agreement](https://openai.com/policies/services-agreement/), section 3.1) [docs]

The Sign in with ChatGPT program (4.2) is the documented route, so fenice
should use it rather than Codex's own client ID.

---

## 5. GitHub Copilot CLI

Copilot CLI 1.0.127 has no published source: `github/copilot-cli` holds a
README, a changelog and an install script [tested]. Its auth code is a native
Rust module, so most details below are [binary].

**Login and storage.** `/login` or `copilot login` runs a browser flow, or a
device code flow on a remote machine. "By default, the CLI stores your OAuth
token in your operating system's keychain under the service name
`copilot-cli`"; without a keychain it offers `~/.copilot/config.json`
([authenticate](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/authenticate-copilot-cli)) [docs].
The CLI looks in this order: `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`,
`GITHUB_TOKEN`, the stored OAuth token, then `gh auth token` [docs]. It
accepts `gho_` (OAuth), `github_pat_` (fine-grained) and `ghu_` (GitHub App
user, environment only) [docs]. A fine-grained token needs the "Copilot
Requests" permission, which "is only available on user-owned fine-grained
personal access tokens" [docs]. The binary refuses classic tokens: "Classic
personal access tokens (ghp_) are not supported." [binary]

**Hosts and headers.** The CLI calls `api.github.com/copilot_internal/user`,
which returns the account's API endpoint [binary]. Copilot Business uses
`*.business.githubcopilot.com`, Enterprise `*.enterprise.githubcopilot.com`
([network access](https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/manage-access/manage-network-access)) [docs].
GHE.com data residency uses `copilot-api.{tenant}.ghe.com` [binary]. The
string `copilot_internal/v2/token` is absent from every file in the package
[tested], so the CLI seems to send the GitHub token itself to the Copilot
API, not a short-lived Copilot token. A request log confirms this, with a
fake account answer from the proxy: the GitHub token went as
`Authorization: Bearer {p}` to the host the account lookup named, and no
request asked for another token. On `api.github.com` it also sends
lowercase `bearer {p}` (to `/copilot_internal/managed_settings`) and
`token {p}` (to its update check)
([`auth-header-capture.md`](auth-header-capture.md), #111) [tested]. Headers such as `Copilot-Integration-Id`, `Editor-Version`
and `X-GitHub-Api-Version` are in the binary [binary]; none holds a secret.

**Refresh.** OAuth and fine-grained tokens do not refresh. GitHub revokes an
OAuth token "when the token hasn't been used in one year"
([token expiration](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation)) [docs].

**Verdict: header swap**, with the host list `api.github.com`,
`api.githubcopilot.com` and the plan's `*.githubcopilot.com` host, and the
forms `Bearer {p}` and `token {p}`. The placeholder must pass the prefix
check, for example `gho_` followed by 36 letters and digits. This is the
same kind of secret as decision 14's GitHub token, and the TLS note's `gh`
entry already lists those forms. Two differences: Copilot needs a user-owned
token (decision 14 uses a machine account for `plumarius` repositories), and
it needs the "Copilot Requests" permission. Git over HTTPS sends
`Authorization: Basic base64(user:token)`, which the TLS note's exact Basic
form already covers.

**Organization policy.** "you cannot use GitHub Copilot CLI if your
organization owner or enterprise administrator has disabled it"
([README](https://github.com/github/copilot-cli/blob/main/README.md)) [docs].

**Terms.** I found no published sentence about using Copilot tokens from
other clients. The GitHub Terms of Service say "You may not share API tokens
to exceed GitHub's rate limitations"
([section H](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service)) [docs].
With the proxy, the official client makes every call, so this does not
matter for fenice. GitHub supports opencode as a Copilot client (weak: a
changelog title, "GitHub Copilot now supports OpenCode", 2026-01-16).

---

## 6. Gemini CLI and Antigravity CLI

### 6.1 Login with Google (Code Assist Standard and Enterprise)

**Storage.** `~/.gemini/oauth_creds.json`, mode 0600
([oauth2.ts](https://github.com/google-gemini/gemini-cli/blob/v0.74.0/packages/core/src/code_assist/oauth2.ts),
`cacheCredentials`) [code]:

```json
{"access_token": "ya29.FAKE", "refresh_token": "1//0gFAKE",
 "token_type": "Bearer", "expiry_date": 1797000000000,
 "scope": "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile openid"}
```

The client ID and an "installed app" client secret are in the source
(oauth2.ts L76-92) [code]. A company account needs `GOOGLE_CLOUD_PROJECT`, or
the CLI stops with "This account requires setting the GOOGLE_CLOUD_PROJECT or
GOOGLE_CLOUD_PROJECT_ID env var." (`code_assist/setup.ts` L30-35) [code]. The
project ID travels in the request body, not a header [code].

**Hosts and headers.** `https://cloudcode-pa.googleapis.com/v1internal:generateContent`
and similar, with `Authorization: Bearer ya29...`
(`code_assist/server.ts` L73-74) [code].

**Refresh.** google-auth-library 10.9.0 posts a form body with
`refresh_token`, `client_id` and `client_secret` to
`https://oauth2.googleapis.com/token`, 5 minutes before expiry [code]. Google
does not document rotation; it lists other ways a refresh token stops
working, such as "a limit of 100 refresh tokens per Google Account per OAuth
2.0 client ID" ([OAuth 2.0](https://developers.google.com/identity/protocols/oauth2)) [docs].

**A clean way to stop the VM refreshing.** With `GOOGLE_GENAI_USE_GCA=true`
and `GOOGLE_CLOUD_ACCESS_TOKEN` set, the CLI uses that token with no refresh
token and no expiry (oauth2.ts L156-166) [code]. So the VM could run with a
placeholder there while the Host mints real tokens.

**Verdict: stays in VM.** Technically **proxy mints**, but the Host would
refresh with Gemini CLI's own OAuth client. The terms page says
([tos-privacy.md](https://github.com/google-gemini/gemini-cli/blob/v0.74.0/docs/resources/tos-privacy.md) L10-14) [code]:

> Directly accessing the services powering Gemini CLI (for example, the
> Gemini Code Assist service) using third-party software, tools, or services
> (for example, using OpenClaw with Gemini CLI OAuth) is a violation of
> applicable terms and policies. Such actions may be grounds for suspension
> or termination of your account.

### 6.2 Gemini API key and Vertex AI

- `GEMINI_API_KEY` goes to `generativelanguage.googleapis.com` as
  `x-goog-api-key: {key}` (`@google/genai` 1.30.0, constant
  `GOOGLE_API_KEY_HEADER`; `packages/core/src/core/contentGenerator.ts` L296-312) [code].
  **Verdict: header swap.**
- Vertex AI express mode (`GOOGLE_API_KEY`) uses the same header to
  `aiplatform.googleapis.com` [code]. **Verdict: header swap.**
- Vertex AI with ADC or a service account sends `Authorization: Bearer ya29...`
  to `{location}-aiplatform.googleapis.com` [code]. The Host could mint the
  token, but the CLI has no variable for a fixed Vertex access token. A
  placeholder ADC file makes the client refresh with the placeholder in a
  body. **Verdict: proxy mints, only if the proxy also answers the token
  endpoint** (section 6.3).

### 6.3 An idea for Vertex AI, not verified

The proxy could answer `POST oauth2.googleapis.com/token` itself for that VM
and return a placeholder access token, without calling Google. The client
then sends `Authorization: Bearer {placeholder}` to Vertex AI, and the proxy
swaps in a token it minted. This is a narrow form of option A: the proxy
never forwards a body, it only answers one endpoint. Not tested for Gemini
CLI; the same idea could cover Codex's refresh after a 401 (section 4.1).
It works for Antigravity CLI with a mocked answer (section 6.7).

### 6.4 Antigravity CLI (`agy`): what it is and which credentials it takes

Google moved Gemini CLI's free, Google AI Pro and Ultra users to Antigravity
CLI on 2026-06-18
([post](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)) [docs].
The command is `agy`. It is closed source: a 334 MB Go binary that the
install script fetches from a manifest and checks with SHA-512 [tested].
Docs are at `antigravity.google/docs/`, and each page has a `.md` copy
[tested]. The [Authenticate](https://antigravity.google/docs/install.md)
page lists four ways to sign in the CLI [docs]:

- **Continue with Google**: a personal Google Account (Free, Pro or Ultra),
  a Google Workspace or Cloud Identity account, a Gemini Team plan, a
  Gemini Enterprise license, or "Other billing options" -> "Pay As You Go"
  on a Google Cloud project.
- **Use Advanced SSO**: BYOID through Workforce Identity Federation, with
  the provider path that an administrator gives.
- **A Gemini API key**: `"modelProvider": "gemini"` in
  `~/.gemini/antigravity-cli/settings.json` plus `GEMINI_API_KEY` in the
  environment. "Only setting a `GEMINI_API_KEY` environment variable on its
  own has no effect." `GOOGLE_GEMINI_BASE_URL` points the requests to
  another Gemini-compatible endpoint.
- **Application Default Credentials**: `AGY_ADC_AUTH=true`, with the project
  from `quota_project_id` in the ADC file or `GOOGLE_CLOUD_QUOTA_PROJECT`,
  and the location from `GOOGLE_CLOUD_LOCATION`
  ([Enterprise authentication](https://antigravity.google/docs/business/authentication.md)) [docs].

Company plans do not add a credential kind. Workspace pay-as-you-go, Gemini
Team plans and the Gemini Admin Console use "Continue with Google"; Google
Cloud console deployments use the same login, Workforce Identity Federation
or ADC [docs]. Google Cloud API keys for the Agent Platform (Vertex AI
express mode) are documented for the Python SDK only, not for the CLI
[docs].

Over SSH, `agy` prints a sign-in URL and asks for the code that the browser
shows (`agy login --no-browser`) [docs]. So it runs in a VM over SSH.

### 6.5 `agy`: Google login

**The OAuth request** [tested]. With no saved session, `agy -p hi` printed
this URL (state and challenge left out):

```
https://accounts.google.com/o/oauth2/auth?access_type=offline
  &client_id=1071006060591-tmhs....apps.googleusercontent.com
  &code_challenge_method=S256&prompt=consent
  &redirect_uri=https://antigravity.google/oauth-callback
  &scope=cloud-platform userinfo.email userinfo.profile cclog
         experimentsandconfigs aicode openid
```

So the login is PKCE with Antigravity's own OAuth client, and it asks for
`cloud-platform`, a broad Google Cloud scope. The binary also holds
installed-app client secrets (`GOCSPX-...`) and the token endpoint
`https://oauth2.googleapis.com/token` [binary].

**Storage.** The docs name the OS keyring: Apple Keychain (item "Antigravity
CLI"), Linux Secret Service over D-Bus, or Windows Credential Manager
([troubleshooting](https://antigravity.google/docs/cli/troubleshooting.md)) [docs].
In a container with no D-Bus session, the log said "Using file-based token
storage because no D-Bus session bus detected", and `strace` showed reads of
`~/.gemini/antigravity-cli/antigravity-oauth-token`,
`~/.gemini/antigravity-cli/antigravity-oauth-token-unified-session` and
`~/.config/antigravity/credential-user-scope` [tested]. A plain
`golang.org/x/oauth2` token in the first file was not accepted ("Unknown
auth method"), so the format is private. I did not study it further.

**Hosts.** The model request after a real login was not seen. The binary
holds `cloudcode-pa.googleapis.com` with `v1internal` methods (the Code
Assist backend that Gemini CLI uses) and `businessaicode.googleapis.com`
[binary].

**Verdict: stays in VM.** The Antigravity terms forbid it (section 6.8).
Technically it would be **proxy mints** or **option B**, with fenice
refreshing through Antigravity's OAuth client.

### 6.6 `agy`: Gemini API key

With a fake key, `modelProvider: "gemini"` and nothing else, `agy -p hi`
sent [tested]:

```
POST generativelanguage.googleapis.com /v1beta/models/gemini-3.1-pro-preview:streamGenerateContent?alt=...
x-goog-api-key: {p}
user-agent: google-genai-sdk/1.83.0 gl-go/...
```

and stopped with "API key not valid". With
`GOOGLE_GEMINI_BASE_URL=https://llm-gateway.test`, the same request with
the same header went to that host instead [tested]. The log said
"ChainedAuth: authenticated via gemini_api_key", and no other request
carried the key. **Verdict: header swap**, the same entry as Gemini CLI's
key.

### 6.7 `agy`: Application Default Credentials

With `AGY_ADC_AUTH=true` and no ADC file, `agy` asked the metadata address
`169.254.169.254` and stopped with "authentication required" [tested].

With a fake `authorized_user` ADC file, `agy` posted to
`oauth2.googleapis.com/token` (a form body, which holds the refresh
token), got 401 and stopped. No model request was made [tested].

Then mitmproxy answered `POST oauth2.googleapis.com/token` itself with a
made-up access token (`ya29.` plus filler, `expires_in` 3599), without
calling Google. This is the idea of section 6.3. `agy` accepted it and sent
it as a plain `Bearer` value [tested, mocked]:

| Request | Auth headers |
|---|---|
| `GET www.googleapis.com /oauth2/v2/userinfo` | `authorization: Bearer {p}` |
| `GET businessaicode.googleapis.com /v1beta:fetchDefaultConfig?vertexLocation=...` | `Authorization: Bearer {p}`, `X-Goog-User-Project: {project}` |
| `POST play.googleapis.com /log` (telemetry) | `authorization: Bearer {p}` |

The same happened with a service account key file in
`GOOGLE_APPLICATION_CREDENTIALS` (a throwaway RSA key made for the test):
`agy` posted a signed JWT to the same token endpoint, accepted the mocked
answer, and sent the same three requests [tested, mocked]. The
`fetchDefaultConfig` call answered 401, so `agy` had no model list and
stopped with "plan model not specified". The model request itself was not
seen; the docs say a project's requests go to `aiplatform.googleapis.com`
([Gemini API](https://antigravity.google/docs/gemini-api.md)) [docs].

The binary has no variable for a fixed access token: no
`GOOGLE_CLOUD_ACCESS_TOKEN` as in Gemini CLI [binary].

**Verdict: proxy mints, and answers the token endpoint.** The VM holds a
placeholder ADC file. The proxy answers the token endpoint for that VM with
a placeholder access token and never forwards the body. On the listed
hosts it swaps the placeholder `Bearer` for a token it minted from a
Google identity on the Host. The token also goes to `www.googleapis.com`
and to `play.googleapis.com/log`, so the entry must either list them or
strip the header there. These credentials are Google Cloud credentials
under the Google Cloud Terms of Service, not Antigravity login tokens
([Plans](https://antigravity.google/docs/plans.md)) [docs].

### 6.8 Google's terms for Antigravity

The [Antigravity Terms of Service](https://antigravity.google/terms) say
[docs]:

> Do not abuse, harm, interfere with, or disrupt the Service. This
> includes, but is not limited to: (a) using entitlements or credentials
> (such as OAuth tokens) provided by the Antigravity service directly
> within third-party software, tools, or services outside the official
> Antigravity runtime; (b) modifying or bypassing the Antigravity runtime,
> or repurposing the Antigravity harness to act as a raw model proxy for an
> external agent loop or inference backend; or (c) sharing, pooling, or
> reselling individual entitlements across multiple users. However, running
> the unmodified Antigravity harness through its supported interfaces [...]
> is permitted. Violations may result in suspension of your Antigravity
> access with an appeal path for re-enablement.

The [FAQ](https://antigravity.google/docs/faq.md) repeats it and adds that
running "the unmodified Antigravity CLI in headless mode (`agy -p`)" is
permitted [docs]. So `agy` inside a VM is fine, and its login stays there.
A proxy on the Host that holds or refreshes the login's tokens would be
software outside the official runtime using those tokens.

Google AI Ultra has one sanctioned path for other apps: a pilot "through
January 9, 2027" for seven listed apps, among them OpenCode and Pi. Google
warns: "Using your subscription in unlisted apps, unofficial plugins, or
proxies may result in permanent loss of access to this feature", and
"Google binds each connection session to the machine where you start
setup" ([Google AI Ultra in other apps](https://aistudio.google.com/docs/google-ai-plan-in-other-apps)) [docs].
So it does not open option B for fenice either.

---

## 7. Other agents

**Cursor CLI** (2026.12.15). All `cursor.com/docs/cli` pages redirect to
`docs.grok.com`, which documents a different CLI [tested], so these facts are
from the shipped bundle [binary]. The login stores `accessToken`,
`refreshToken` and `dpopKey` in `~/.config/cursor/auth.json` (Linux) or the OS
secret store. Calls go to `https://api2.cursor.sh` with
`authorization: Bearer {access}`. Refresh is `POST {api}/oauth/token` with a
JSON body, and DPoP (RFC 9449) proofs bind it to a P-256 key in the client:
"Cannot refresh a session_rt_ family credential without its DPoP signer".
**Verdict: stays in VM.** `CURSOR_API_KEY` is posted as `Bearer` to
`/auth/exchange_user_api_key`, which returns an access token in the response
body. The proxy could hold the key, but a short-lived real token still
reaches the VM.

**Amazon Q Developer CLI** (v1.19.7, no longer maintained; renamed Kiro CLI
on 2025-11-17, [doc history](https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/doc-history.html)) [docs].
Builder ID and IAM Identity Center tokens are in SQLite at
`~/.local/share/amazon-q/data.sqlite3`, key `codewhisperer:odic:token`
([builder_id.rs](https://github.com/aws/amazon-q-developer-cli/blob/cf39ab6297ee7654fcbeed253445d35fe5c92b07/crates/chat-cli/src/auth/builder_id.rs) L291-304) [code].
Calls to `q.us-east-1.amazonaws.com` use `Authorization: Bearer` [code].
Refresh uses SSO OIDC CreateToken with `clientSecret` and `refreshToken` in a
JSON body ([CreateToken](https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html)) [docs],
and the client checks expiry only locally (L80-84) [code]. **Verdict:
option B** (a placeholder row with a far `expires_at`); I found no AWS terms
on it. With `AMAZON_Q_SIGV4` set it uses SigV4: **proxy signs**.

**Kiro CLI** (3.11.0, closed source). `KIRO_API_KEY` (`ksk_...`) exists for
paid plans ([headless](https://kiro.dev/docs/cli/headless/)) [docs]. The
binary holds `runtime.us-east-1.kiro.dev` and `x-kiro-token-type` [binary].
The header form is not verified. **Verdict: probably header swap.**

**opencode** (v2.5.1). Credentials are in SQLite at
`~/.local/share/opencode/opencode.db`, table `credential`, imported from the
old `auth.json`
([migration](https://github.com/anomalyco/opencode/blob/d98c6c183c72d0f9aa66108721b2a27c04936df2/packages/core/src/database/migration/20260805200742_import_legacy_credentials.ts)) [code].
Keys also come from the usual environment variables. Its Copilot provider
sends the long-lived `gho_` token as `Authorization: Bearer` to the
account's Copilot API host, with no exchange
(`github-copilot.ts` L520-536) [code]. **Verdict: header swap** for keys and
for Copilot. A request log of v2.5.1 confirms `x-api-key` for Anthropic,
`Bearer` for OpenAI, and the `gho_` token as `Bearer` to
`api.githubcopilot.com` after `api.github.com/copilot_internal/user`, with
no exchange ([`auth-header-capture.md`](auth-header-capture.md)) [tested]. It also showed two things the
code reading missed: opencode uses WebSocket for OpenAI by default (the
`transport` setting `http` turns it off), and a stored Copilot login with
no saved endpoint sends model requests to the public
`api.githubcopilot.com`, not the account's host. The only other host it
contacts is `models.opencode.ai`, with no credential. Anthropic subscriptions go through the real `claude` binary
(section 3.9).

**Aider** (v0.86.0). Provider keys through LiteLLM, from the environment,
`.env`, `.aider.conf.yml` or `--api-key provider=KEY`
([args.py](https://github.com/Aider-AI/aider/blob/a4be6ccd87ebaa59b361f3f028d116ce1761b626/aider/args.py) L67-112) [code].
**Verdict: header swap.**

**Goose** (v1.63.0). Secrets from the environment, the keyring (service
`goose`), or `~/.config/goose/secrets.yaml`
([base.rs](https://github.com/block/goose/blob/v1.63.0/crates/goose/src/config/base.rs)) [code].
**Verdict: header swap** for provider keys. Its Copilot provider exchanges the
GitHub token at `api.github.com/copilot_internal/v2/token` for a short-lived
token that comes back in the body [code].

**Cline CLI** (v3.0.76) saves provider keys with `cline auth -p <provider> -k <key>`
([CLI reference](https://docs.cline.bot/cli/cli-reference)) [docs]: header
swap. **Amp**: `AMP_API_KEY` takes an access token or a service account key
([CLI docs](https://ampcode.com/docs/cli)) [docs]; host and header not
verified.

**Junie, Warp and Pi** (#187). The question first was: is there a CLI agent
that runs inside a VM over SSH and carries a credential? For all three the
answer is yes, so each gets a short entry. The header forms are measured in
[`auth-header-capture.md`](auth-header-capture.md) [tested].

**JetBrains Junie CLI** (26.12.2, closed source, a JVM app). Install with
`curl -fsSL https://junie.jetbrains.com/install.sh | bash`; it runs headless
with `junie --auth="$JUNIE_API_KEY" "task"`
([headless](https://junie.jetbrains.com/docs/junie-headless.html)) [docs].
Credentials [docs]:

- A JetBrains Account login in the browser. Not measured; I treat it as
  **stays in VM**, like the other account logins.
- A Junie API key (`JUNIE_API_KEY` or `--auth`), made at
  `junie.jetbrains.com/cli`. It went as `Authorization: Bearer {p}` to
  `ingrazzio-cloud-prod.labs.jb.gg` (`/auth/reset`, `/v1/decisions`)
  [tested]. **Verdict: header swap.** The jar has `IngrazzioAccessToken`
  classes [binary], so a real key may be exchanged for another token after
  the first call; the fake key stopped at 401 before that.
- A JetBrains Console service account (`JUNIE_SERVICE_ACCOUNT_ID` and
  `JUNIE_SERVICE_ACCOUNT_SECRET`), "used in memory for the current run only"
  [docs]. Junie posts them as `Basic base64(id:secret)` to
  `oauth.account.jetbrains.com/api/rest/oauth2/token` [tested]. The proxy
  could hold the secret, but the access token that this endpoint returns
  would reach the VM, as with Cursor's API key. The fake secret got 401, so
  the answer was not seen.
- Own provider keys (BYOK): `JUNIE_ANTHROPIC_API_KEY`,
  `JUNIE_OPENAI_API_KEY`, `JUNIE_GOOGLE_API_KEY` and others, or a LiteLLM
  URL ([environment variables](https://junie.jetbrains.com/docs/environment-variables.html)) [docs].
  An Anthropic key went as `x-api-key: {p}` to `api.anthropic.com`, but only
  with `--provider` and `--model` set; the key alone gave "Cannot find
  authorization" [tested]. **Verdict: header swap.**

**Warp Agent CLI** (`warp`, v0.2026.12.09, closed source). It is separate
from the Warp terminal app and runs on Linux
([quickstart](https://docs.warp.dev/agents/cli/quickstart/)) [docs]. It has
no one-shot mode; it is a TUI [tested]. Credentials [docs]:

- A Warp account login with a device code. The CLI started this flow by
  itself after a fake API key failed: `POST app.warp.dev
  /api/v1/oauth/device/auth`, then polling `/api/v1/oauth/token` with form
  bodies [tested]. **Verdict: stays in VM.**
- A Warp API key (`WARP_API_KEY` or `--api-key`), personal or agent, with an
  expiry that defaults to 90 days
  ([API keys](https://docs.warp.dev/agents/cli/oz-cli/api-keys/)) [docs]. It
  went as `authorization: Bearer {p}` to `app.warp.dev /graphql/v2`
  [tested]. **Verdict: header swap.**
- Own provider keys (BYOK) for OpenAI, Anthropic and Google, in the
  device's secure storage. "When you select a provider model with a key
  icon, your prompt, context, and key pass through Warp's servers to that
  provider"
  ([BYOK](https://docs.warp.dev/agents/inference/bring-your-own-api-key/)) [docs].
  So the key travels to `app.warp.dev`, not as a header to the provider,
  and a placeholder cannot be swapped. **Verdict: stays in VM.**

All model requests go through Warp's servers, so `app.warp.dev` is the
only credential host.

**Pi** (v1.10.0, open source, MIT). A CLI agent with a print mode
(`pi --print`) and an RPC mode
([cli.md](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/cli.md)) [code].
Keys come from the usual environment variables or from
`~/.pi/agent/auth.json`, which "can contain API keys and OAuth tokens"
([providers.md](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/providers.md)) [code].
A key in `auth.json` can be a command prefixed with `!`, whose output Pi
caches for the process [code]. Measured: `x-api-key: {p}` to Anthropic,
`Authorization: Bearer {p}` to OpenAI, `x-goog-api-key: {p}` to Gemini
[tested]. **Verdict: header swap** for provider keys. Pi also signs in to
subscriptions: ChatGPT (with Codex's own OAuth client, or the dynamic "Sign
in with ChatGPT" client), GitHub Copilot, Google AI Ultra, xAI, Kimi and
Meta ([subscriptions.md](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/subscriptions.md)) [code].
These follow the provider's verdict above. The Google AI Ultra refresh
token is bound to a DPoP key "created on this machine"
(`packages/ai/src/auth/oauth/google-ai-ultra.ts` L1-5) [code], so it
**stays in VM**.

---

## 8. Onboarding, by kind

**A fixed key** (the TLS note's 6.9 flow, unchanged). The secret store gets
one entry per credential. New entries from this research:

```
anthropic-key:   hosts [api.anthropic.com]                     header x-api-key      forms ["{p}"]
anthropic-gw:    hosts [llm.example.internal]                  header Authorization  forms ["Bearer {p}"]
openai-key:      hosts [api.openai.com]                        header Authorization  forms ["Bearer {p}"]
codex-at:        hosts [auth.openai.com, chatgpt.com]          header Authorization  forms ["Bearer {p}"]
gemini-key:      hosts [generativelanguage.googleapis.com]     header x-goog-api-key forms ["{p}"]
bedrock-key:     hosts [bedrock-runtime.us-east-1.amazonaws.com] header Authorization forms ["Bearer {p}"]
copilot:         hosts [api.github.com, api.githubcopilot.com, api.business.githubcopilot.com]
                                                               header Authorization  forms ["Bearer {p}", "token {p}"]
```

with placeholders of the right shape: `codex-at` needs `at-...`, `copilot`
needs `gho_` plus 36 characters. The `gemini-key` entry also serves
Antigravity CLI and Pi. Junie's and Warp's own keys add two entries
(#187):

```
junie-key:       hosts [ingrazzio-cloud-prod.labs.jb.gg]       header Authorization  forms ["Bearer {p}"]
warp-key:        hosts [app.warp.dev]                          header Authorization  forms ["Bearer {p}"]
```

**A cloud identity** (Bedrock with IAM or SSO, Vertex AI with ADC, Foundry
with Entra). This is a new kind of entry: no placeholder, and the proxy adds
the credential instead of swapping it.

```
bedrock: hosts [bedrock-runtime.us-east-1.amazonaws.com] action sigv4 service bedrock region us-east-1 creds <Host AWS profile>
vertex:  hosts [us-east5-aiplatform.googleapis.com]      action bearer-mint source <Host service account>
```

```
$ fenice token fowl --bedrock --aws-profile company-sso
```

The VM gets `CLAUDE_CODE_USE_BEDROCK=1` and `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`.
The proxy must remove any `Authorization`, `X-Amz-*` headers the VM sent, and
for SigV4 it must hash the whole body before signing (or sign with
`UNSIGNED-PAYLOAD`, which I did not check that Bedrock accepts).

Antigravity CLI has no skip mode, so its ADC entry also needs the token
endpoint answer of section 6.7:

```
agy-adc: hosts [businessaicode.googleapis.com, aiplatform.googleapis.com, www.googleapis.com]
         action bearer-mint source <Host service account>
         answer POST oauth2.googleapis.com/token with a placeholder access token
         strip Authorization on [play.googleapis.com]
```

The VM gets `AGY_ADC_AUTH=true` and a placeholder ADC file.

**A subscription login.** Stays in the VM (decision 16) for Claude Code,
Gemini CLI, Antigravity CLI, Cursor, and the Junie and Warp account
logins. For Codex, fenice could register as a Sign in with
ChatGPT client and run the login on the Mac or the Host:

```
$ fenice login fowl --chatgpt
Open https://auth.openai.com/api/accounts/authorize?... and sign in.
```

The Host keeps the refresh token, refreshes each hour, and the VM gets the
provider block from 4.2 with `ACCESS_TOKEN=fenice-placeholder-openai-1`.

---

## Could not verify

- Claude Code: the exact layout of `.credentials.json` and the Keychain entry
  name; the access token and login lifetimes (not documented); the exact
  refresh body; whether model requests send `x-organization-uuid`; whether
  the client checks the prefix of `CLAUDE_CODE_OAUTH_TOKEN`. The binary holds
  bytecode, so only strings were readable.
- Whether a Bedrock API key goes as `Authorization: Bearer {key}` or a bare
  value. Claude Code's docs say only "the `Authorization` header".
- Whether Bedrock accepts SigV4 with `UNSIGNED-PAYLOAD` for streaming calls.
- Codex: token lifetimes for Codex's own client; whether `chatgpt.com` checks
  any header besides `Authorization` and `chatgpt-account-id`; whether a
  far-expiry placeholder `auth.json` triggers other calls that need a real
  token (connectors, cloud tasks); whether Azure accepts an API key as
  `Authorization: Bearer`.
- Copilot CLI: the layout of
  `~/.copilot/config.json`; the value of `Copilot-Integration-Id`.
- Gemini: the access token lifetime (about one hour, from memory); whether
  the token endpoint idea in section 6.3 works with google-auth-library.
- Cursor: official docs (they redirect), token lifetimes, whether API calls
  carry DPoP proofs, terms. Whether Cursor is now part of SpaceX and renamed
  Grok Build is weak (blogs only); the redirect itself is [tested].
- Kiro: header form for `KIRO_API_KEY`, storage path. AWS, Kiro and Cursor
  terms about tokens outside their clients: not found.
- Amp and Cline: storage, hosts and headers of their own account logins.
- Antigravity CLI: the host, path and header of model requests after a real
  Google login (the binary names `cloudcode-pa.googleapis.com` and
  `businessaicode.googleapis.com`); the format of the stored login; the
  access token lifetime; the model request in ADC mode (the docs say
  `aiplatform.googleapis.com`); whether a real Google Cloud project answers
  `fetchDefaultConfig` with a model list; Workforce Identity Federation;
  whether WebSocket is used (the binary has WebSocket code, for example for
  voice and Remote Control, but no measured run opened one).
- Junie: where the JetBrains Account login is stored (a third-party issue
  says the OS keychain, service `junie-cli`, or
  `~/.junie/secure_credentials.json`; not checked); whether a real API key
  is exchanged for another token after `/auth/reset`; the real API key
  format (my fake used `perm-`).
- Warp: where the account login is stored; whether BYOK sends the provider
  key in a body or a header to `app.warp.dev` (the docs only say it passes
  through Warp's servers).
- JetBrains and Warp terms about using their tokens outside their own
  clients: not checked.
- Adoption: JetBrains Developer Ecosystem 2026 per-tool numbers (the pages
  refused automated reading); Microsoft's earlier Copilot counts (20 million,
  26 million, 4.7 million paid) were seen only in search summaries.
- Only fake credentials were sent. [`auth-header-capture.md`](auth-header-capture.md) measured the
  header forms of Copilot CLI, Claude Code with a key, a gateway token,
  Bedrock and Vertex AI skip modes, Codex with a key, and opencode, and
  (#187) Antigravity CLI with a Gemini key and with ADC, Junie, Warp and Pi;
  every other header form above still needs a request log from a test VM
  (rule 22 of the TLS note) before fenice depends on it.

## What this means for fenice

**Support first, behind the proxy, as header swaps:**

1. GitHub tokens (already planned in the TLS note), which also cover Copilot
   CLI and opencode's Copilot provider.
2. Anthropic Console API keys (`x-api-key`) and gateway tokens
   (`ANTHROPIC_AUTH_TOKEN`). These are what a company that runs an LLM
   gateway hands out.
3. OpenAI API keys and Codex access tokens (`at-`) for ChatGPT Business and
   Enterprise.
4. Gemini API keys, Foundry keys and Bedrock API keys: the same code, more
   entries. The Gemini key entry also covers Antigravity CLI and Pi; Junie
   and Warp API keys are two more entries.

**Next, as a proxy that signs or mints:** Bedrock with SigV4 and Vertex AI
with minted tokens, using Claude Code's `SKIP_*_AUTH` variables. Companies
that buy Claude through their cloud do it this way, and it keeps every cloud
secret off the VM without placeholders. It needs the AWS SigV4 signer and
Google's token source in the proxy, which is more code than a header swap.
Antigravity CLI with ADC needs one more piece: the proxy answers
`oauth2.googleapis.com/token` for that VM (section 6.7).

**Stays in the VM:** Claude Code `/login` (all plans, including Team and
Enterprise), Gemini CLI's and Antigravity CLI's Google login, Cursor's
login, the Junie and Warp account logins, Warp's own provider keys, and
Claude apps gateway sessions. For Claude, Gemini and Antigravity, the terms
forbid fenice holding the tokens.

**Open decisions in section 9 of the TLS note that this affects:**

- **Decision 9 (subscription logins).** Answer it per provider instead of
  once. Claude Code: keep in the VM (decision 16); options A and B both make
  fenice store claude.ai tokens, which Anthropic's terms forbid. Gemini CLI
  and Antigravity CLI: keep in the VM for the same reason (section 6.8).
  Codex: option B is possible within the
  terms through Sign in with ChatGPT (preview), and is worth a prototype
  after the fixed keys. Decision 16's reason against `claude setup-token`
  (a one-year secret in every VM) goes away behind the proxy, but the terms
  risk stays; ask Anthropic before using it.
- **Decision 5 (WebSocket).** Codex uses WebSocket by default and sends the
  credential on the upgrade request. Refusing WebSocket means setting
  `supports_websockets = false` for Codex in the base image, on a custom
  provider, because the built-in one ignores it. With that, Codex reached
  `api.openai.com` over plain HTTPS ([`auth-header-capture.md`](auth-header-capture.md)); whether a
  whole session works needs a real key. Allowing it means swapping headers on the upgrade.
- **Decision 2 (credentials on the Host).** The list grows from one GitHub
  token to model keys and cloud identities. An AWS role or a Google service
  account on the Host is broader than a model key, so scope it to model
  calls only (for example `bedrock:InvokeModel*`).
- **Decision 8 (path policy).** The confused deputy of TLS note 6.8 applies
  to model credentials too. A claude.ai token with the `org:create_api_key`
  scope reaches `/api/oauth/claude_cli/create_api_key`, and Codex's login
  exchanges an `id_token` for an API key. Neither is held by the proxy under
  this recommendation, but any future option B must refuse such paths. An
  admin-scoped cloud credential could create new keys the same way.
- **Decision 1 (which hosts).** The credential host list grows with the
  providers above, including per-plan Copilot hosts and per-region cloud
  hosts. Name Constraints must cover each one.
- **A new rule for the TLS note's section 10:** each placeholder has the
  shape its client checks (`gho_` plus 36 characters, `at-` prefix, a JWT
  with a far `exp`), with a test that the client starts with it.
