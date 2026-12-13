# q-ring threat model

This document states plainly what q-ring protects, what it does not, and
where the residual risk lives. It is written for the skeptical reader:
if a claim here does not match the code, that is a bug — report it via
[SECURITY.md](../SECURITY.md).

Telemetry and data-handling posture is covered separately in
[PRIVACY.md](../PRIVACY.md) (short version: local-first, no cloud, no
telemetry).

## Assets

- **Secret values** — API keys, tokens, passwords, connection strings,
  stored in the OS vault (macOS Keychain, Linux Secret Service, Windows
  Credential Vault) via `@napi-rs/keyring`.
- **q-ring state on disk** under `~/.config/q-ring/`: the hash-chained
  audit log (`audit.jsonl`), encrypted agent memory
  (`agent-memory.enc`), and the entanglement / approvals / hooks
  registries. Created `0600` (files) / `0700` (directory).
- **Policy and approvals** — `.q-ring.json` per-project policy and
  HMAC-signed approval grants.
- **Teleport bundles** — AES-256-GCM-encrypted secret bundles in
  transit between machines.

## Trust boundaries

```
┌─────────────────────────────── your machine ───────────────────────────────┐
│                                                                            │
│  OS keychain  ◄──►  q-ring process (CLI / MCP server)  ◄──►  MCP client    │
│  (vendor's          policy · approvals · audit ·             (Cursor,      │
│   security          redaction · TTL/decay                     Claude Code, │
│   model)                    │                                 Kiro, …)     │
│                             ▼                                              │
│                     child processes (`qring exec`)                         │
└────────────────────────────────────────────────────────────────────────────┘
```

- **The OS keychain** is trusted. q-ring inherits the vendor's security
  model (user-session unlock, per-user isolation). q-ring does not try
  to improve on it, only to avoid ever writing values outside it.
- **The q-ring process** is trusted. It holds secret values in memory
  while servicing a request. Enforcement (policy, approvals, audit)
  happens here — server-side of the MCP boundary — so a client cannot
  opt out of it.
- **The MCP client is semi-trusted and is the primary threat.** An
  agent can be steered by prompt injection, a compromised extension, or
  a malicious tool description. q-ring's job is to make the client's
  access *governed, observable, and revocable* — not to assume the
  client is well-behaved.
- **Child processes** run with whatever secrets you inject. Exec
  profiles constrain which commands run; redaction filters known values
  from captured output. Neither is a sandbox (see below).

### v0.16 additions to the boundary picture

- **A wrapped MCP server (`qring mcp wrap`) is an untrusted child.** The
  airlock spawns it with a stripped environment and audits every tool
  call crossing it (arguments excluded — they may contain secrets), but
  it is **not a sandbox**: the wrapped process still runs unconfined as
  your user and can read the filesystem, the network, and the OS
  keychain directly, like any local process (attacker 2). What the
  airlock buys you is the removal of the laziest exfil path
  (`process.env`) and a tamper-evident record of everything the agent
  asked the wrapped server to do. Tool descriptions pass through
  unmodified — a poisoned description reaches the host exactly as it
  would without the airlock. Over HTTP, `wrap` refuses to send a bearer
  token or `Authorization` header over plain `http://` to a non-loopback
  host; `--allow-insecure-auth` overrides that, and the override is audited.
- **v0.17.5 narrows that.** Results (tool output, resource contents,
  prompt messages) are scrubbed of secret *values the ring knows about*
  before they reach the transcript, and `policy.wrap` gates which wrapped
  tools may run, how often, and which need an operator approval. Both are
  boundary controls at the protocol edge, not confinement: redaction is
  exact-match against known values (an encoded or split secret slips
  through), and a denied tool is refused, not removed from the child.
- **Canary honeytokens are an asset whose value is secrecy of
  *identity*, not of value.** The stored value is worthless noise; what
  must not leak is *which keys are canaries*. Accordingly: canaries
  carry no identifying description by default, `meta.canary` is never
  projected through MCP tool responses, canary trip events are filtered
  out of MCP-facing `audit_log`/`export_audit` (an agent must not learn
  which tripwires fired), bulk `export` and `delete` trip them like
  reads, and disarming is CLI-only. Reviewing trips is an
  operator-terminal activity: `qring canary list`,
  `qring audit --action canary`. The `qring://canaries` MCP resource is
  dark by default and lists canaries only when the operator launches the
  server with `QRING_MCP_EXPOSE_CANARIES=1` — a deliberate trade of
  tripwire secrecy for agent visibility, never the default.
- **The per-agent audit label (`clientInfo` name@version) is
  client-supplied and trivially spoofable.** It is sanitized (printable
  ASCII, capped) and used exclusively as attribution metadata in the
  audit chain; it never feeds policy, approvals, or any authorization
  decision, and a hostile client lying about its identity gains nothing
  beyond mislabeling its own audit trail.

## Attackers considered

1. **A prompt-injected or otherwise misbehaving MCP agent** trying to
   read secrets it should not, write over protected keys, or leak
   values into the transcript.
2. **Another local process running as you** reading q-ring's files or
   probing its local dashboard.
3. **Someone with the disk but not your session** (stolen laptop,
   backup, CI artifact) reading state at rest.
4. **A malicious teleport bundle** crafted to plant or overwrite keys
   on unpack.
5. **A network attacker** reachable only if you point q-ring at them —
   e.g. an SSRF attempt via a hook or validation URL.

Explicitly *not* considered: an attacker with root, or arbitrary code
execution in your user session outside q-ring. They can read the
keychain the same way q-ring does; no local tool changes that.

## Mitigations by surface

**MCP tool access (the agent boundary)**

- Secrets are exposed as *tools*, never as MCP resources — the agent
  must intend each read; keys cannot leak via a resource listing.
- Key-level allow/deny policy in `.q-ring.json`, enforced in the
  server. Since v0.14 the policy schema is strict and **fails closed**:
  a malformed policy raises an error instead of silently allowing.
- Sensitive reads can require **human approval**. Approvals are
  HMAC-signed and bound to the resolved project identity
  (`q-ring:project:<hash>`), so a grant in project A does not satisfy
  project B (v0.14).
  The signing key lives in the OS keyring (`qring-approvals`), not in a
  file beside the registry; without a keyring q-ring falls back to a
  `0600` file, warns once, and `qring doctor` flags it. Verification
  accepts both keys, so a grant made from a keyring-less shell (SSH,
  tmux with no session bus) verifies on the desktop too: the keyring
  protects the key only when every context that grants approvals has it.
- Bulk paths (`export_secrets`, `teleport_pack`) and entanglement
  writes go through the same key-level policy checks — entanglement
  can no longer be used as a policy-bypass write primitive (v0.14).
- TTL/decay expires access instead of letting grants persist.

**Audit**

- Every access is appended to a hash-chained JSONL log. `audit:verify`
  checks the chain against a keyed anchor — an HMAC of the head line
  under a random key held in the OS keyring, stored outside the log —
  making both rewrites and truncation tamper-evident (v0.14). Hosts
  without a keyring degrade to per-line integrity checks and say so.
- Audit entries record events *about* secrets, never secret values.
- `detect_anomalies` flags unusual access patterns over the log.

**`qring exec` / `qring run`**

- `qring run` is the least-privilege path: it injects only the keys the
  project declares (the `.q-ring.json` manifest plus `qring://` refs in
  .env files), not the whole scope. `qring://` refs are committable
  pointers — the value never appears in the file.

- Secrets are injected into the child's environment, not echoed to the
  shell. Captured stdout/stderr is piped through a redaction transform
  that masks known secret values (UTF-8-safe across chunk boundaries
  since v0.14), their base64 / hex / URL / JSON-encoded forms (values
  up to 256 chars), and any run of 16+ consecutive characters of the
  credential-bearing parts of one (parts up to 1024 chars; for a URL
  the userinfo, for a JWT the signature, for PEM the body, for JSON
  the string values under credential-named keys and any PEM value,
  read the same way; repeated-character runs never count), as `[QRING:REDACTED:<KEY_NAME>]`. The MCP airlock
  scrubs wrapped-server results with the same engine, but for whole
  values and their encoded forms only (see below), and fails closed:
  if the redaction set cannot be built, or no secret values could be
  listed at all, results are withheld, and `exec` refuses to spawn. A
  single secret that cannot be read (a template naming a missing key,
  a failing JIT provider) is left out of the set.
- **Why exec slices and the airlock does not.** Slice matching
  extends a hit while the text still follows the secret and stops at
  the first char that does not, so it reveals, for any text the caller
  chose, whether that text continues the secret. In the airlock the
  caller is the agent, and many wrapped tools echo their input (echo,
  write-then-read, a search that repeats the query): sending lines of
  "known 16-char prefix + candidate char" and seeing which one comes
  back as a token recovers an unknown secret one char per call. The
  airlock therefore matches only whole values and their encoded
  forms, which answer nothing short of "this is the entire secret".
  In `exec` / `run` the child process already holds the secrets in
  its environment and can print any piece of them, including pieces
  under 16 chars, so the oracle adds no exposure there; slicing only
  adds protection against accidental truncation (a debug print of the
  first 20 chars, a cut-off log line).
- Profiles gate what may run: `restricted` denies network tools *and*
  interpreters/shells (`python`, `node`, `sh`, …), because
  `python -c '…'` is a network tool. `ci` and `unrestricted` widen
  this deliberately. There are three built-in profiles (`restricted`,
  `ci`, `unrestricted`); the project tunes them through `policy.exec`
  (`allowCommands`, `denyCommands`, `maxRuntimeSeconds`, `mcpMaxProfile`).
- For an MCP caller, what `exec_with_secrets` injects is bounded in tiers:
  - when `.q-ring.json` declares `secrets`, only those keys (read from the
    pinned policy root), so a key an agent planted with `set_secret` is
    inert unless the operator declared it;
  - without a manifest, only credential-shaped names (`…_KEY`, `…_TOKEN`,
    `…_SECRET`, `…_URL`, `…_DSN`, ...), with the skipped names listed in
    the result. A planted hook variable that no denylist knows yet
    (`GOAUTH`, `MAVEN_OPTS`, ...) is still left out.
- Secrets whose *names* steer what a program runs (`NODE_OPTIONS`,
  `LD_PRELOAD`, `PATH`, the `GIT_*`, `SSH_*`, `MAKE*`, `CARGO_*`,
  `PYTHON*` and similar families, `PAGER`, `EDITOR`, `HOME`, proxies and
  TLS trust stores, ...) are never injected over MCP, and from the CLI
  only when named with `--keys`. This denylist is best effort (programs
  keep adding hook variables); it is the CLI operator's guard rail, not
  the agent boundary. A key that is not a plain identifier
  (`BASH_FUNC_ls%%`, which bash imports as a function) is never injected
  at all. Credentials inside those families (`NPM_TOKEN`,
  `CARGO_REGISTRY_TOKEN`, ...) are still injected.
- **This is not a sandbox, `restricted` included.** An allowed binary can
  still do anything an allowed binary can do, and a caller who controls
  its arguments can get code execution through the binary itself
  (`git -c core.pager=…`, `make -f …`, `npm run …`). The name denylist
  closes the environment-variable route only. The `restricted` deny list is
  matched against the binary that would really run (resolved through `PATH`
  and symlinks, version suffixes counted, `env`, `busybox`, `nice`, `nohup`
  and `timeout` unwrapped), so renaming or wrapping `python3` no longer
  helps. Wrappers it does not know (`stdbuf`, `setsid`, `sudo`, `find -exec`)
  and shells it does not list (`ash`, `mksh`, `yash`) are caught only by the
  command-line regex, so the statement above stands. Redaction is best-effort
  against *known* values — it cannot mask a secret the child encrypts,
  compresses, or re-encodes in a form other than the ones above, or
  prints fewer than 16 characters of. Values over 256 chars are not
  matched in encoded form, and credential parts longer than 1024
  characters (a whole opaque value counts as one part) are not sliced;
  their values are still matched verbatim. A service-account JSON or a
  large PEM key still slices, because its parts (PEM lines, token
  fields) are short.

**At rest**

- Secret values live only in the OS vault. q-ring's own files hold
  metadata, the audit log, and encrypted agent memory — created
  `0600`/`0700`, with a best-effort tightening pass for files created
  by older versions.
- Agent memory is encrypted under a keyring-held key, else a PBKDF2 key
  from `QRING_MEMORY_PASSPHRASE`, else **writes fail closed** — there
  is no fallback to a machine-derivable key (v0.14).
- On hosts with no OS keyring (headless Linux, containers, CI), the
  opt-in file backend (`QRING_BACKEND=file`, v0.15) stores secrets in
  an AES-256-GCM file keyed by PBKDF2 from `QRING_FILE_PASSPHRASE`.
  It is explicit-only — a missing keyring never falls back to it
  silently — and fails closed without the passphrase.
- **Known limitation of env-based passphrases.** q-ring strips
  `QRING_FILE_PASSPHRASE` and `QRING_MEMORY_PASSPHRASE` from the
  environment of every child it starts, but on Linux a child running as
  the same user can still read the parent's original environment block
  from `/proc/<ppid>/environ` (removing a variable from a running
  process does not scrub it). Anything run under `qring exec` / `qring
  run` on a file-backend host can therefore recover the passphrase. Until
  a file- or keyring-held passphrase lands (planned for 0.20), run
  untrusted commands from a shell that does not hold the passphrase.
- Shell hooks and the JIT `http` and `aws-sts` helpers start without those
  two variables, and the audit log records a shell hook's exit status only,
  never its stdout, stderr or command.
- Corrupt registry files are moved aside to `<name>.corrupt-<ts>` and
  never silently overwritten.

**Ephemeral and shared secrets**

- Tunnels are in-memory only, destroyed by TTL or read count; they
  never touch disk.
- Teleport bundles are AES-256-GCM under a user-supplied passphrase;
  passphrase strength and channel choice are the user's responsibility.
  `--dry-run` shows what an unpack would write before it writes.

**Local services and outbound requests**

- The status dashboard binds to `127.0.0.1` and requires a per-launch
  random bearer token on every route — localhost binding alone is not
  treated as authentication on shared hosts.
- Hook and validation URLs are SSRF-guarded against private, loopback,
  and link-local ranges, including DNS-rebinding.
- `qring push` (v0.15) deliberately exports manifest secrets to GitHub
  Actions / Vercel / Cloudflare through each platform's own
  authenticated CLI — q-ring never holds platform tokens, values travel
  over the child's stdin (never argv, which is world-readable via
  `/proc`), and every pushed key lands in the audit chain.
- Validation providers are contacted only when you explicitly configure
  and invoke them; keys are sent in headers, never URLs.
- Otherwise the CLI and MCP server make **no network calls of their
  own** — no telemetry, no update pings.

## Where plaintext can appear

Being explicit, because this is where hand-waving usually hides:

- **In q-ring's process memory** while servicing a request.
- **In a child process's environment** during `qring exec` — that is
  the feature.
- **In the MCP transcript, if policy allows the read.** A permitted
  `get_secret` returns the value to the client; that is also the
  feature. Use policy/approvals to decide *which* keys may do this.
- **In a generated `.env`** if you run `env:generate` — deliberate,
  user-invoked, and on you to clean up.
- **In an unpacked teleport bundle** on the receiving machine.
- **On the destination platform after `qring push`** — once a value
  lands in GitHub/Vercel/Cloudflare, that platform's security model
  governs it, not q-ring's.

## The exfiltration question, answered honestly

*"If the agent can read a secret and also has a network tool, can a
prompt injection exfiltrate it?"* — **Yes, in principle.** Once a value
is returned to a client that also holds an egress channel (HTTP tool,
interpreter, even `git push`), no local secrets manager can retract it.
q-ring's position is defense-in-depth around that irreducible fact:

- make every read **intentional** (tools, not resources),
- make sensitive reads **gated** (policy, project-bound approvals),
- make all reads **observable** (tamper-evident audit, anomaly
  detection),
- make access **expiring** (TTL/decay, tunnels),
- and keep values **out of ambient context** (exec-with-redaction
  instead of pasting keys into prompts or `.env` files).

If a key must never reach an agent, deny it at the key level and use
`qring exec` so the value only ever enters a child process — the agent
sees redacted output, not the secret.

## Out of scope

- An attacker with root or with arbitrary code execution as your user.
- Guaranteeing a client never leaks a value it was *permitted* to read.
- Team sync, RBAC, and hosted audit — q-ring is per-machine by design;
  cross-machine transfer is the manual teleport flow.
- Compliance certification. The audit log is local and tamper-evident,
  not "immutable in the cloud."

## Hardening recommendations for production keys

- Deny production keys to MCP tools entirely in `.q-ring.json`; expose
  them only through `qring exec` with the `restricted` profile, or
  `qring run` so only the declared manifest is injected.
- Require approval for anything you would rotate if it leaked.
- Run `qring doctor` after upgrading — it flags pre-v0.14 approvals
  that lack a project binding.
- Verify the audit chain (`qring audit:verify`) on a schedule, and keep
  `QRING_MEMORY_PASSPHRASE` set on headless/CI hosts where no OS
  keyring is available.

## History and disclosure

v0.14.0 was a hardening release from an internal adversarial audit;
every finding is documented in the [CHANGELOG](../CHANGELOG.md)
`Security` sections (house style: fix first, then disclose there).
Report new findings via [SECURITY.md](../SECURITY.md) — private
reporting, 48-hour acknowledgement.
