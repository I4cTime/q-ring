# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.20.0] — 2026-12-13

### Added
- **`policy.exec.mcpMaxProfile`: a ceiling on the exec profile an MCP caller
  may pick.** Set it in `.q-ring.json` to `"restricted"`, `"ci"` or
  `"unrestricted"`; profiles order `restricted` < `ci` < `unrestricted`. MCP
  `exec_with_secrets` refuses a `profile` above the ceiling with a plain text
  `Policy Denied:` message and writes a `policy_deny` audit event. The ceiling
  only caps: a call that omits `profile` still runs `restricted`, whatever the
  ceiling. When the key is omitted nothing changes: the MCP caller may still
  choose any profile. The CLI is not bound: `qring exec --profile` and
  `qring run` are operator surfaces and ignore the ceiling. An older q-ring fails closed on the unknown
  key (it refuses to load the policy), so add `mcpMaxProfile` only once every
  machine that reads the file runs 0.20. Refs #144.
- **`qring mcp wrap --allow-insecure-auth`.** Opts in to sending a bearer token
  or `Authorization` header over plain `http://` to a non-loopback host, which
  `wrap` now refuses by default (see Security). The opt-in is recorded in the
  audit log. Refs #154.

### Security
- **The `restricted` exec profile matches the real binary, not the typed
  name.** The deny list used to be tested against the command line text, so
  `env python3`, `/usr/bin/../bin/python3`, a symlink named `ls` pointing at
  `python3`, `python3.12` or a busybox applet slipped past `python`. Matching
  now goes through `resolveCommandTarget` (`src/core/exec.ts`), which unwraps
  `env`, `busybox`, `nice`, `nohup` and `timeout` (up to four deep), resolves
  the name through `PATH` and symlinks, counts version suffixes as the same
  command, and treats multi-call binaries (`busybox`, `toybox`, mise shims) by
  their `argv[0]`. The deny list gained `python2`, `pypy`, `pypy3`, `nodejs`,
  `deno`, `bun`, `luajit`, `tclsh`, `gawk`, `mawk`, `nawk`, `csh`, `tcsh`,
  `pwsh`, `powershell`, `xargs` and `busybox`. This is still not a sandbox:
  wrappers it does not know (`stdbuf`, `setsid`, `ionice`, `chrt`, `sudo`,
  `find -exec`) and shells it does not list (`ash`, `mksh`, `yash`) are caught
  only by the older command-line pattern check. The threat model no longer
  says custom exec profiles live in `.q-ring.json`; that feature never
  existed, and only the three built-in profiles are available. Refs #152.
- **`qring mcp wrap` refuses a bearer token over plain http.** A
  `--auth-secret` or an `Authorization` header sent to an `http://` URL on a
  non-loopback host now fails at startup unless `--allow-insecure-auth` is
  given; loopback (`localhost`, `127.0.0.0/8`, `::1`) stays allowed. Header
  values containing CR or LF are rejected, which closes header injection
  through `--header` or a secret value. The audit log now labels the session
  with the URL origin only, so userinfo and query strings (often tokens) no
  longer land in the audit log. Refs #154.
- **Patched transitive advisories in the shipped package.** The lockfile now
  resolves `cross-spawn` to 7.1.2 (one critical and two high advisories:
  command and argument injection on Windows when spawning batch files,
  GHSA-w3gc-668g-rf8f and siblings) and `@hono/node-server` to 2.1.11 (two
  moderate: backslash path parsing, unhandled `ECONNRESET` during a WebSocket
  upgrade). Both arrive through `@modelcontextprotocol/sdk`; q-ring's own code
  did not change. The pnpm overrides pin `cross-spawn >=7.1.1 <8` and
  `@hono/node-server >=2.1.6` so a future install cannot slide back, and the
  development-only `minimatch` is held at `>=11.0.8` for its two moderate
  ReDoS advisories. `pnpm audit` is clean.
- **Agent-started dashboard honours the key policy.** The dashboard that
  `status_dashboard` starts for an agent used to list every key name,
  entanglement, approval, audit event, session, anomaly and manifest name,
  including the ones `policy.mcp` hides from `list_secrets`. `collectSnapshot`
  now has an agent view that filters all seven by `deniedKeys`, `readableKeys`
  and `deniedTags`. The operator's `qring dashboard` is unchanged, and a
  corrupt policy fails closed. Refs #157.
- **`agent_scan`, `health_check` and `detect_anomalies` filter hidden keys.**
  `runHealthScan` with the MCP source filters the listing before it builds
  counts, warnings and rotation suggestions, so an expired or stale key the
  policy hides is no longer named. `detectAnomalies` drops reads of hidden
  keys before a finding is built. The CLI daemon (`qring agent --once`) is
  unchanged. Refs #155.
- **`verify_audit_chain` over MCP returns the agent view.** Counts and
  `brokenAt` are computed over the events the agent may see, `canary` and
  `canary_alert` lines are excluded, and `brokenEvent` is never returned. The
  CLI `qring audit:verify` and `qring doctor` keep the raw result. Refs #150.
- **`diff_environments` and `promote_secret` honour the approval gate.** Over
  MCP, a `requiresApproval` key with no live grant is reported as
  `approval-required` in the diff and refused in promote with the same Access
  Denied text as `get_secret`; both outcomes are audited. This closes an
  equality oracle: comparing two environments no longer reveals whether a
  gated value matches another. The new diff status is additive and ships under
  the stability contract's security exception. Refs #149.
- **Shell hooks and the JIT helpers no longer see q-ring's passphrases, and
  the audit log no longer records what a hook printed.** A shell hook, the
  `http` JIT helper and the `aws-sts` JIT helper used to start with q-ring's
  whole environment, so a hook command (or anything it ran) could read
  `QRING_FILE_PASSPHRASE` and `QRING_MEMORY_PASSPHRASE`. They now spawn with
  `withoutQringCredentials(process.env)`, which drops both. The audit detail
  for a shell hook is now only its exit status, `hook:<id> ok` or
  `hook:<id> fail (exit n | timeout | signal SIG | output limit | spawn
  error)`; it never holds stdout, stderr or the command line. The output
  returned to the CLI caller is stripped of control characters and capped at
  1024 characters. Refs #153.
- **The approval HMAC key moved from a file to the OS keyring.** The key that
  signs approval grants lived in the `0600` file `.approval-key` beside the
  registry, so any process running as your user could read it and forge a
  grant. It is now the keyring entry `qring-approvals` / `hmac-key`, stored
  through the same backend as the audit anchor key, as defence in depth: a
  process that can read your files no longer gets the signing key with them.
  An existing `.approval-key` is imported on first use, read back from the
  keyring, then deleted, so grants made before the upgrade keep verifying.
  On a host without a keyring the file path still works and prints one line
  to stderr, `q-ring: approval key: OS keyring unavailable, using
  <configDir>/.approval-key (grants can be forged by any process running as
  this user)`. A shell without a keyring (SSH, or tmux with no session bus)
  still signs with the file, and such grants verify everywhere, because
  verification accepts both the keyring key and the file key. The defence in
  depth therefore holds only when every context that grants approvals has the
  keyring. Refs #151.

### Changed
- **`qring doctor` checks the approval key.** The new `approval key` check is
  ok when the key is "in OS keyring", warns when it still depends on the file
  (keyring unavailable, a file not yet migrated, or a key file next to a
  keyring key, left by a keyring-less shell, whose grants still verify), and
  fails when the file exists but cannot be read.
- **Node.js floor raised to 24.** `engines.node` is now `>=24` (it was `>=18`
  since the first release). Node 18 and 20 are end of life, the HTTP transport's
  `@hono/node-server` already needed 20, and Claude Desktop runs MCP bundles on
  its built-in Node 24, so the old floor had stopped being true. The build now
  targets `node24`, the MCPB manifest declares `runtimes.node >=24`, the
  Homebrew formula depends on `node@24`, CI tests Node 24 on Linux, macOS and
  Windows plus Node 26 on Linux, and `qring doctor` fails its "node runtime"
  check below 24. If you run q-ring on Node 20 or 22, upgrade Node before
  taking 0.20; nothing else changes. This is the last floor move before 1.0;
  after 1.0 only a major raises it (see `docs/stability.md`).
- **Dependencies.** `commander` 15.1.0; `tsup` 9 for the build (needs the new
  floor); the bundled status-dashboard client is rebuilt on Preact 11.2.0
  (development group bump, no behaviour change).

### Deprecated
- **`totalEvents` and `validEvents` in the MCP `verify_audit_chain`
  response.** Both are now computed over agent-visible events only and stay
  for compatibility; use `valid` and `brokenAt` instead. Removed in 1.0. There
  is no stderr warning: a response field has no caller to warn.

## [0.19.2] — 2026-11-14

### Added
- **`qring doctor` checks the keyring storage format.** The new "keyring
  storage format" check warns on Linux when the default GNOME keyring is the
  passwordless plain text kind, lists keys still stored in the at-risk form
  and keys that are already empty (set them again). `qring doctor --fix`
  rewrites the at-risk entries in the safe form in one pass, without
  printing values or counting a read. The check reads only the first 16
  bytes of the keyring file and covers global scope and the current project.
- **Lost keys are marked.** `qring list`, `list --json` and MCP
  `list_secrets` flag a key whose stored value is empty (`emptyStored`), and
  MCP `exec_with_secrets` names the keys it skipped for that reason.

### Fixed
- **Secrets with quotes, backslashes or newlines were lost in a passwordless
  GNOME keyring.** That keyring stores values as plain text and reads them
  back with escape processing, so an entry whose value, description or tag
  held a quote, backslash, newline or control character came back empty
  after the daemon reloaded its file, and a newline could make the daemon
  reject the whole file. On Linux, such an envelope is now stored in a
  backslash-free form (`{"v":1,"enc":"b64",...}`); other envelopes are
  unchanged and every platform reads both forms. Reading a key whose stored
  value is empty now fails with an error that points to `qring doctor`
  instead of silently rewriting an empty envelope; such a key counts as
  absent for `has`, `import --skip-existing` and `lint --fix`, so those
  store the value again. Upgrade every q-ring install on the machine
  together (CLI, MCP server, pinned scripts) and restart MCP servers that
  were already running: an older version reads the safe form as a plain
  value and rewrites the entry around it, losing its metadata.

## [0.19.1] — 2026-11-12

### Added
- **Canary card on the status dashboard.** The page `qring status` serves
  now shows the planted canaries in the site's three states: none planted
  (one line on what a canary is and the `qring canary plant <KEY>` hint),
  armed (each key with a pulsing dot) and tripped in the last 24 hours (a
  danger border and "Tripped by <source>" with the time). The snapshot behind
  it gains a `canaries` field (`key`, `scope`, `plantedAt`, `trips`,
  `lastTripAt`, `lastTripBy`), built from the canary flags in the vault and
  the `canary` events in the audit window. A dashboard started by an MCP
  agent (`status_dashboard`) gets an empty `canaries` array and does not
  render the card, the same way its audit feed already drops canary events
  (#164).

### Changed
- **Status dashboard wears the Quantum skin.** The browser UI behind
  `qring status` now reads as the same product as the redesigned site: the
  palette, radii and motion come from one constant, `DASHBOARD_TOKENS` in
  `src/core/dashboard-tokens.ts`, which mirrors the site's `globals.css` and
  renders the page's `:root` block, and no other dashboard file holds a
  colour literal (a test checks). Cards are flat (bg-card, 1 px border,
  16 px radius) with no blobs, glass blur or entrance animation; the cyan to
  violet gradient and glow are kept for the brand mark. The KPI strip is a
  row of tiles like the site's stats, the Audit Log card carries the chain
  status pill (`intact`, or `broken at #n`) and a console-style feed, and the
  Policy card shows each rule's mode as a chip. The layout is responsive at
  768 px and 480 px with no horizontal overflow, and pulses and transitions
  stop under `prefers-reduced-motion`. Binding, the per-launch token, the
  CSP and the self-contained page are unchanged (#164).
- **The npm propagation waits are now 15 minutes.** Both waits in
  `publish.yml` and the one in `update-homebrew.yml` allowed 5 minutes;
  0.19.0 needed about 6 and both jobs had to be re-run (#160).

### Removed
- **Smithery publishing is gone from the release pipeline.** Smithery shut
  down its API and accounts on 2026-10-31, so the publish job could only
  fail with a 403. `scripts/smithery-publish.mjs`, the `publish:smithery`
  script, the listing metadata re-apply and the Smithery deploy payload from
  `scripts/build-mcpb.mjs` are removed, along with the README badge. The
  MCPB bundle is still built and attached to every GitHub release for
  Claude Desktop; the `publish.yml` job is now `mcpb` and the dispatch input
  `smithery_only` is now `mcpb_only` (#160).

## [0.19.0] — 2026-11-05

### Added
- **Redaction catches encoded and sliced secrets, and names the key.** The
  shared engine behind `qring exec`, `qring run` and the MCP airlock
  (`src/core/redaction.ts`) now also matches each secret's base64 (standard
  and URL-safe, any alignment), hex, URL-encoded and JSON-escaped forms, and
  any run of 16 or more characters of its credential part: the `user:password`
  of a connection string, the path and query of a webhook URL, the signature
  of a JWT, the body lines of a PEM, the string values of a JSON credential,
  the whole value otherwise. Every hit is replaced by
  `[QRING:REDACTED:<KEY>]`; `[QRING:REDACTED]` stays the fallback when the
  key is unknown. Limits: encoded forms for values up to 256 characters,
  slices for credential parts up to 1024 characters, repeated-character runs
  are not sliced. Inside a JSON credential only values under secret-like key
  names (key, token, password, private, refresh, ...) or PEM values are
  sliced. The airlock matches whole values and their encoded forms but does
  not slice: tool results are agent-shaped text, and a sliced match would
  let an agent read a secret out one character per call through any tool
  that echoes its input (see the threat model). Streaming output now flushes
  as soon as it is written instead of lagging by the longest secret (#121,
  #122, #123).
- **MCP resources for introspection, zero new tools.** `qring://policy` (the
  project's policy as the agent may see it), `qring://rotation` (the
  `rotate:due` list, most overdue first) and `qring://canaries` join
  `qring://sessions`. Canaries are hidden unless the server starts with
  `QRING_MCP_EXPOSE_CANARIES=1`: which keys are canaries is the thing the
  feature protects. The tool count stays at 46 (#131).
- **Claude Code plugin: always-on rules.** The plugin has no rules component
  and does not load a plugin-root CLAUDE.md, so the secret-hygiene and
  q-ring-workflow rules now arrive through the SessionStart hook on startup,
  `/clear` and compaction (not on `resume`, where the transcript already has
  them). Ready-made copies ship under `claude-code-plugin/rules/` for
  `~/.claude/rules/`. Both are generated from the Cursor rules by
  `plugin:gen-skills`, and CI fails on drift (#127).
- **The 1.0 stability contract.** `docs/stability.md` lists what is frozen as
  of 0.19 (the CLI, the 46 tool schemas, resource URIs, the `.q-ring.json`
  policy format, the ring format, environment variables, exit codes, both
  redaction tokens), what stays experimental, the semver promise from 1.0,
  the deprecation policy and the support window (#134).
- **Audit pass 2 report**: `docs/audits/2026-11-audit-pass-2.md`, with
  forty fixed findings (see Security), the surfaces examined and found
  sound, and the design items carried to 0.20 as issues #144 to #157 (#133).
- `QRING_ALLOW_PRIVATE_HOOKS` is the canonical name of the private-address
  override (the old `Q_RING_` spelling still works, see Deprecated).
  `QRING_SILENCE_DEPRECATIONS=1` silences deprecation warnings.

### Changed
- The redaction token names the key: `[QRING:REDACTED:DATABASE_URL]`. Match
  the `[QRING:REDACTED` prefix if you grep for it.
- The airlock withholds a tool result as an error when no redaction set can
  be built, and `qring exec` / `qring run` refuse to spawn in that case,
  instead of passing output through unredacted. A single unreadable secret
  (for example a template naming a missing key) is skipped with a
  counts-only note; it no longer disables redaction for every other secret.
- A corrupt `.q-ring.json` (not valid JSON, not an object, unreadable) now
  fails closed everywhere policy is enforced, and the diagnostic surfaces
  report it instead of crashing: `qring doctor` (which also honours
  `--project-path` now), `qring policy` (exit 1, `{ policyError }` with
  `--json`), `qring status` and the dashboard, the MCP `check_policy` tool,
  and every MCP resource.
- `qring ci:validate --json` exits 1 when a secret fails, as documented.
  `qring mcp approvals` honours the root `--json` flag.
- Shell and signal hooks registered over MCP start disabled; arm one with
  `qring hook enable <id>`.
- With a `readableKeys` allowlist, MCP writes are limited to those keys too.
- `qring exec` / `qring run` refuse an unknown `--profile` name.
- `exec_with_secrets` over MCP injects only the keys the project manifest
  declares, or, without a manifest, only credential-shaped names
  (`MY_CONFIG` and `LOG_LEVEL` are skipped and listed by name in the
  result). Declare the keys you need under `secrets` in `.q-ring.json`. The
  CLI is unchanged.

### Deprecated
Each prints one `q-ring: deprecated:` line on stderr per process and is
removed in 1.0 (details and replacements in `docs/stability.md`):
- `qring approve <key> --list`: use `qring approvals`.
- The bare `--json` shapes of `context`, `ci:validate` and `policy`: 1.0
  moves them to the `{ ok, data }` wrapper the other commands use.
- Teleport v1 bundles without an `iter` field (made before 0.12.0).
- Agent memory stores under the pre-0.14 machine-derived key.
- `QRING_CANARY_ALERTS_PATH`: use `QRING_CONFIG_DIR`.
- `Q_RING_ALLOW_PRIVATE_HOOKS`: use `QRING_ALLOW_PRIVATE_HOOKS`.

### Fixed
- **A stale policy could be served.** The `.q-ring.json` cache was keyed on
  mtime alone, and `clearPolicyCache` did not clear it, so two writes inside
  one millisecond (Windows) returned the previous policy. Both caches now key
  on the file's content, per path (#132).
- `qring://canaries` tied a re-planted canary to its predecessor's trip and
  deletion events; events now count only when they follow the current
  plant, and project, team and org canaries no longer inherit another
  project's same-key events.
- The Claude Code SessionStart hook built its JSON with `printf %b`, which
  mangled backslashes; it now uses `jq`.

### Security
Fixed, then disclosed, house style since 0.12.0. All were found in the
internal audit pass 2 (`docs/audits/2026-11-audit-pass-2.md`, findings C1 to
C40) or on the way to it; none was reported from outside.
- **`policy.mcp.deniedTags` is enforced.** The tag rule was validated but
  never evaluated, so a secret carrying a denied tag stayed readable,
  listable, exportable and deletable over MCP (C3).
- **MCP writes respect key policy.** `set_secret`, `teleport_unpack`,
  `import_dotenv`, `generate_secret --saveAs`, `promote_secret`,
  `rotate_secret` and `lint_files --fix` could overwrite a key that policy
  denies (C4).
- **MCP shell and signal hooks start disabled.** `register_hook` could plant
  a persistent shell command outside exec policy, or a signal hook able to
  SIGKILL any of the user's processes (C8).
- **Exec never injects process-control variables.** A secret named after a
  variable that steers what a program runs turned an allowlisted command into
  arbitrary code execution: `NODE_OPTIONS`, `LD_PRELOAD`, `PATH`,
  `GIT_EXTERNAL_DIFF` inside `git diff`, `MAKEFLAGS` inside `make`, and so
  on. Whole families are now denied (`GIT_*`, `SSH_*`, `MAKE*`,
  `CARGO_*`/`RUSTC*`, the interpreter start-up variables, `LD_*`/`DYLD_*`,
  the package managers) along with `PAGER`, `EDITOR`, `HOME`, `KUBECONFIG`
  and similar. Credentials inside a family (`NPM_TOKEN`,
  `CARGO_REGISTRY_TOKEN`, `SSH_PRIVATE_KEY`) still inject. These names are
  never injected over MCP, and from the CLI only when named with `--keys`.
  Exec profiles are not a sandbox: a caller who controls an allowed binary's
  arguments can still run code through it (C12, C18).
- **A corrupt `.q-ring.json` meant "no policy".** A file that exists but is
  not valid JSON used to read as absent, so every deny rule was dropped. It
  now fails closed.
- **Canary identity no longer leaks** through `prevHash` gaps in MCP
  `export_audit`, `qring://sessions/{id}` and the dashboard an agent starts
  with `status_dashboard` (C5, C32), through `policy_deny` events when an
  alert channel is SSRF-blocked (C6), or through silent reads in
  `ci_validate_secrets`, which now audits each read and trips canaries (C7).
- **`canary plant --force` starts fresh.** It no longer inherits the replaced
  secret's stats or settings, and never copies the fake value into entangled
  real secrets (C2).
- **q-ring's master keys stay out of child processes.**
  `QRING_FILE_PASSPHRASE` and `QRING_MEMORY_PASSPHRASE` are stripped from
  exec and run children, `--inherit-env` wrapped servers and push CLIs,
  whatever their letter case (C9, C39).
- **Airlock redaction covers errors, progress and URIs**, not only results
  (C10).
- **`qring push` refuses values that would inject variables** into fly or
  netlify (C11).
- **Unknown exec profiles are an error**; `--profile <typo>` used to run
  unrestricted (C1).
- **Teleport bundles reject control characters** in key names, scopes and
  recipient ids (C13).
- **The file backend writes atomically**; a failed write can no longer
  destroy the store (C14).
- **Wrap tool-name globs match across newlines**, and the airlock rate
  limiter tracks at most 1024 tool names (C15).
- **SSRF-blocked hook URLs are logged as scheme and host only** (C16).
- **Environment names are looked up by own property**, so `constructor` and
  similar names never resolve to prototype members (C17).
- **Entanglement honours `deniedTags`** in both directions: MCP writes do not
  propagate into a tag-denied key, and `entangle_secrets` refuses links that
  touch one (C19).
- **Bulk MCP writers no longer abort halfway.** `import_dotenv`,
  `teleport_unpack` and `lint_files --fix` check every key first, write the
  allowed ones and list the protected ones as skipped with a reason
  (`importDotenv` gains `skippedByPolicy`). `lint --fix` leaves a file
  byte-identical when none of its fixes applied and keeps each line's own
  line ending when it rewrites one (C20 to C22, C31, C34).
- **`agent_scan` auto-rotation over MCP honours the MCP write policy.**
  Protected keys are never rotated and are reported in `rotationSkipped`
  (C23).
- **Blocked canary alert deliveries are no longer counted as trips.** They
  are recorded as `canary_alert` and hidden from agents (C24).
- **A delete across scopes checks every copy first**, so a policy denial
  deletes nothing (C25, C26).
- **Exec never injects bash functions or network-hijack variables.** A key
  that is not a plain identifier, such as `BASH_FUNC_ls%%` (which bash
  imports as a function, also as `/bin/sh`), is never injected. Proxy and TLS
  trust-store variables (`HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`
  and similar) and the pip, composer, gem, bundler, nix, dotnet and OpenSSL
  families are denied like the other process-control names, as are the
  `TAR_OPTIONS`, `CFLAGS`/`LDFLAGS`, `CGO_*`, `GOAUTH`, `MAVEN_OPTS`-style
  JVM options, `RSYNC_RSH`, `KUBECTL_EXTERNAL_DIFF` and the
  uv/poetry/conda/gcloud/gh families. A key whose name is not a plain
  environment variable name, such as `stripe-key`, is no longer injected by
  exec or run (which now applies the same rule to manifest keys and `.env`
  names); rename it (C27, C36, C37).
- **Over MCP, exec injects only the keys the project manifest declares.**
  When `.q-ring.json` lists secrets, `exec_with_secrets` injects that set
  (intersected with `keys` when given), read from the pinned project root
  rather than a caller-chosen path, the same least-privilege set `qring run`
  uses, so a key an agent planted with `set_secret` is inert unless the
  operator declared it. Without a manifest the tool injects only
  credential-shaped names (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`,
  `*_URL`, `*_DSN` and similar) and lists what it skipped, by name, in its
  result; declare a manifest to lift that rule. The denylist above stays as
  defence in depth on every path; for the CLI operator path, where the
  operator chooses the keys, it is best effort and cannot be complete (C36,
  C40).
- **`get_project_context` and agent-started dashboards no longer show canary
  records.** A tripped canary's key no longer appears in their recent
  activity (C28).
- **An MCP write cannot shadow a protected secret from another scope.** A
  project-scope write is refused when a global (or any other resolvable)
  copy of the key is denied by key or tag policy (C29).
- **Entangled secrets share deny tags.** When one side of an entanglement
  carries a tag that `policy.mcp.deniedTags` lists, at link time or on any
  later write, the partner takes the tag too, so a link made before a secret
  was tagged can no longer keep copying its value into a key an agent can
  read (C33).
- **Re-setting a secret keeps its tags and description.** `qring set KEY
  value` without `--tags` used to drop the existing tags, so rotating a
  protected value from the CLI silently removed its `prod` tag and the
  deniedTags protection with it. `--clear-tags` (and `clearTags` on
  `set_secret`) removes them on purpose; combining it with new tags is
  refused on both paths (C35, C38).
- **Known limitation, documented, not fixed:** on Linux a child of exec or
  run can read the parent's original environment block through
  `/proc/<ppid>/environ`, passphrases included. A file- or keyring-held
  passphrase is planned for 0.20 (q-ring#156).

## [0.18.0] — 2026-09-27

### Added
- **Environment promotion.** `qring diff staging prod` compares two
  environments key by key — same / different / missing on one side /
  single-value — without printing a value, and exits 1 on drift so it works
  as a CI gate. `qring promote KEY --from staging --to prod` copies one
  superposition state into another through the normal write path (policy,
  audit, hooks), is a no-op when the target already matches, and asks (or
  needs `--force`) before overwriting a different value. MCP: `diff_environments`,
  `promote_secret` (46 tools).
- **Three more push targets.** `qring push fly --app`, `qring push railway
  --service --railway-env`, `qring push netlify --site` on the existing
  push architecture: each platform's own authenticated CLI, values over
  stdin (`flyctl secrets import`, `railway variable set --stdin`) or, for
  Netlify's import-only CLI, a `0600` temp file inside a private temp dir
  that is removed even when the CLI fails — never argv.
- **Rotation reminders.** Every secret now records when its value last
  changed (`rotatedAt`, set by `set`, `rotate` and auto-rotation alike).
  `qring set KEY --rotate-every 90` schedules a reminder: the secret turns
  *due soon* inside the last 20% of the interval (or 7 days, whichever is
  shorter) and *overdue* past it. `qring inspect` shows the status,
  `qring rotate:due [--all] [--json]` lists what needs attention most-overdue
  first, the dashboard gains a "Rotate soon" card, KPI and health pill, and
  `set_secret` / `inspect_secret` carry `rotateEveryDays` / `rotation`.
- **Teleport v2: recipient packs.** `qring teleport keygen` mints an X25519
  identity (private key in the OS keyring, never a file) and prints a
  `qring1…` recipient string; `qring teleport identity` shows it again.
  `qring teleport pack --to <recipient…>` encrypts a scoped secret set to any
  number of recipients — a random content key under AES-256-GCM, wrapped per
  recipient with HKDF-SHA256 over an ephemeral X25519 agreement, `node:crypto`
  only — so a teammate unpacks with nothing but their own keyring. `unpack`
  detects v1 vs v2; `--dry-run` shows the addressed recipient ids and whether
  you are one. MCP: `teleport_pack` accepts `recipients` (exactly one of
  passphrase / recipients), `teleport_unpack` needs no passphrase for v2.
  Passphrase bundles keep working unchanged.

### Fixed
- **Registries never race or leak into your real config from tests.** Hooks,
  entanglement, canary webhooks, approvals, agent memory and observer state
  resolve their directory through the new `QRING_CONFIG_DIR` (default
  unchanged: `~/.config/q-ring`); the test suite gives every worker its own,
  which ends the intermittent "registry was corrupt" CI failure.
- **A locked or unreachable OS keyring now says so.** `@napi-rs/keyring` 2.x
  throws where 1.x returned "not found"; q-ring translates those into a
  `BackendUnavailableError` that explains how to unlock or switch to the
  file backend.

### Changed
- Dependencies: `@napi-rs/keyring` 2.1, vitest 5, minor dev bumps.

## [0.17.6] — 2026-09-16

### Fixed
- **Canary values can no longer read as placeholders.** CSPRNG noise
  occasionally spelled a placeholder marker (`xxx` turns up in a 74-char body
  roughly once every few hundred draws), and `scan` would then report the
  planted canary as a placeholder instead of a secret. Every canary format
  now regenerates until the value passes the same heuristic `scan` uses.
- Test suite: the canary alert registry's `0600` mode assertion is skipped
  on Windows, where `chmod` is a no-op — the Windows compat job had been
  failing on it since 0.17.5.

### Security
- Dependency floors: hono ≥ 4.13.5 (three moderate advisories in the
  transitive MCP transport dependency). In-range bumps: zod 4.6.5, @types/node
  26.6.1, eslint 10.10.0, typescript-eslint 8.70.0.

## [0.17.5] — 2026-09-11

The "watchtower" release — see everything. Finishes the v0.16 airlock and
canary MVPs and turns the per-agent audit label into a session view.

### Added
- **Wrap policy.** `.q-ring.json` gains a `policy.wrap` block for the
  airlock: `allowTools` / `denyTools` (with `*` globs; deny wins),
  `approveTools` (allowed only while a `qring mcp approve <tool>` grant is
  live), `rateLimit` plus per-tool `toolRateLimits` (sliding windows), and
  `redactResults`. Denied tools are hidden from `tools/list` and refused on
  call with a `policy_deny` audit event; an unparseable policy fails closed,
  like the rest of the engine. New CLI: `qring mcp approve <tool> [--for]
  [--reason] [--revoke]` and `qring mcp approvals`, bound per project the
  same way secret approvals are.
- **Wrap v2.** The airlock now proxies **resources** (list, templates, read,
  subscribe) and **prompts** (list, get), relays `list_changed` / `updated`
  notifications, and advertises exactly the capabilities the wrapped server
  has — a resources-only server is no longer refused. `--url` wraps a remote
  Streamable HTTP MCP server (`--header` for extra headers, `--auth-secret
  KEY` to send a q-ring secret as a Bearer token — an audited read). Known
  secret values are **redacted from results** — tool output, structured
  content, resource contents, prompt messages — before they reach the
  transcript, closing the airlock's obvious exfil hole; `--no-redact` or
  `wrap.redactResults: false` opts out. Resource URIs are audited; prompt
  arguments, like tool arguments, never are.
- **Canary v2.** Honeytokens now imitate thirteen real issuer shapes —
  `aws`, `aws-secret`, `github`, `github-pat` (fine-grained), `openai`,
  `openai-project`, `anthropic`, `stripe`, `gitlab`, `slack`, `google`,
  `npm`, `generic` — each checked against the provider's real token regex.
  Trips can page you: `qring canary alert add --discord|--slack|--ntfy|--url`
  registers webhook channels (`list`, `remove`, `enable`, `disable`, `test`
  manage them); every trip still lands in the audit chain first, then fans
  out to desktop notify and webhooks under one per-key throttle, SSRF-guarded
  and never carrying the fake value. `qring canary plant KEY --push github`
  (or `vercel` / `cloudflare`) plants a tripwire and seeds it into a
  deployment platform's secrets in one step, without reading it back.
- **Agent session timeline.** v0.16's per-agent audit label is now rendered
  as sessions: one timeline per MCP client process (pid + `clientInfo`
  label), and one per airlock session (grouped by its correlation id, with
  the wrapped command as the label). Each session carries its window, event
  and denial counts, and the key names touched — never values. Three
  surfaces: an expandable **Agent Sessions (24h)** card on the status
  dashboard, `qring audit:sessions [--agent] [--since 24h|7d] [-v]`, and two
  MCP **resources** (not tools, per the standing rule) — `qring://sessions`
  lists summaries and `qring://sessions/{id}` reads one timeline. The
  resources strip canary trips before summarising, so a honeytoken is never
  discoverable from the agent side, and they go dark when `.q-ring.json`
  policy denies the `audit_log` tool — one switch for audit visibility.

### Changed
- `qring mcp wrap` no longer requires a tools capability on the wrapped
  server; it needs at least one of tools, resources, or prompts.

## [0.17.0] — 2026-09-11

### Added
- **MCP tool annotations.** All 44 tools now advertise the MCP behavior
  hints (`readOnlyHint`, `destructiveHint`, `idempotentHint`,
  `openWorldHint`) from a single table in `src/mcp/tool-annotations.ts`, so
  hosts can auto-approve the 27 read-only tools and confirm the destructive
  or open-world ones (`delete_secret`, `rotate_secret`, `exec_with_secrets`,
  …). A test lists tools over a real MCP session and checks every tool has
  every hint, that the table and the registry match, and that anything whose
  description says "read-only" is annotated that way. Directories that score
  annotations (Smithery, Glama) pick them up on the next publish.

### Fixed
- **Claude Code plugin always-on rules.** A plugin install never loaded the
  plugin-root `CLAUDE.md` (`claude plugin validate` warned it is ignored), so
  `/plugin install qring@q-ring` shipped the commands, agents, and skills but
  none of the secret-hygiene rules. They now ship as a generated
  `secret-hygiene-rules` skill built from the Cursor rules, and `CLAUDE.md`
  moved to `claude-code-plugin/memory/` for the project-copy install path.
  The validator passes clean.
- **README MCP config paths.** Kiro reads `.kiro/settings/mcp.json`, not
  `.kiro/mcp.json`; Claude Code reads a project `.mcp.json` (or
  `claude mcp add`), not Claude Desktop's `claude_desktop_config.json`.
- **Keychain-first descriptions everywhere.** `server.json` (MCP Registry),
  `package.json` (npm), and the Cursor and Claude plugin manifests now lead
  with "OS keychain secrets for AI coding agents, over MCP" like the README
  and the Smithery listing — directories that ingest those strings had shelved
  q-ring next to quantum-computing servers.
- **Smithery listing now shows q-ring's tools.** Bundle publishes went
  through the `smithery` CLI, which can only forward manifest metadata —
  and the MCPB manifest cannot express tool schemas (smithery-ai/cli#787)
  — so the listing sat at "No capabilities found" with Capability Quality
  0/40. `scripts/build-mcpb.mjs` now captures the vendored server's live
  `tools/list` and `scripts/smithery-publish.mjs` publishes the bundle
  through the registry API with that server card attached. `publish.yml`
  gained a `smithery_only` dispatch input to republish without touching
  npm or the MCP Registry.

## [0.16.2] — 2026-09-03

Hardening pass over the v0.16 surface, driven by an internal full-repo
review (five parallel audits: security, MCP protocol, code quality, tests,
docs). Fix-then-disclose, house style.

### Security
- **Canaries no longer self-identify.** Planted honeytokens carried a
  "Canary honeytoken (…)" description readable via `inspect_secret`,
  letting an agent enumerate every tripwire without touching one — and
  with no audit trail. Canaries now carry no description by default
  (`--description` adds an operator-chosen cover story).
- **Bulk export now trips canaries.** `export_secrets` / `qring export`
  read values around `getSecret`, harvesting every canary silently — the
  exact ring-sweep scenario canaries exist to catch. Exports now fire the
  trip per included canary, and the `export` audit event names the
  exported keys instead of just the format.
- **Canary trip records are operator-only.** MCP `audit_log` and
  `export_audit` no longer expose `canary` events (an agent could query
  which tripwires had fired — honeytoken counter-intelligence); review
  trips with `qring canary list` / `qring audit --action canary`.
  Deleting a canary via MCP now also fires a trip-level alert instead of
  a routine `delete` line.
- **Audit render hardening.** Control characters are stripped from
  `key`/`detail`/`scope`/`env` at write time (a wrapped server's tool
  names and error messages flow into audit details — ANSI escapes could
  rewrite the operator's terminal on `qring audit`); CSV export now uses
  RFC 4180 quoting with a spreadsheet formula-injection guard; Linux
  desktop notifications escape Pango markup.
- **Dependency floors**: fast-uri ≥3.1.6 (GHSA host-confusion) and
  qs ≥6.16.0 (DoS) via root overrides — our own previous qs pin (6.15.2)
  was inside the vulnerable range.

### Fixed
- **Airlock protocol fidelity** (`qring mcp wrap`): long-running tools no
  longer die at the SDK's 60s default — the host's own timeout governs,
  with a configurable airlock ceiling (`QRING_WRAP_TIMEOUT_MS`, default
  10 min, reset on progress); progress notifications are relayed under
  the host's own token; downstream JSON-RPC errors pass through as
  protocol errors instead of being rewritten into `isError` results;
  `tools/list_changed` is relayed and the downstream's `instructions`
  survive the proxy; a single malformed stdin line no longer tears down
  the session; and shutdown awaits the SDK's staged child termination
  (stdin-EOF → SIGTERM → SIGKILL) — plus SIGTERM/SIGINT handling — so
  wrapped servers that ignore stdin EOF are no longer orphaned. Wrapping
  a server with no tools capability now fails at startup with a clear
  message.
- **Per-agent identity is now visible**: the `agent` label appears in
  `qring audit` output and the MCP `audit_log` line format, and is
  filterable via `qring audit --agent <label>` / the tool's `agent`
  param (0.16.0 shipped the field but no surface rendered it). The MCP
  `audit_log` action filter also gained the previously missing
  `approve`/`revoke`/`policy_deny`/`rotate`/`push` verbs.
- **Test-suite isolation**: the file-lock directory now honors
  `QRING_LOCK_DIR`/`QRING_AUDIT_DIR`, so test runs (and any isolated
  environment) no longer contend on the real lock dir with live MCP
  servers — the root cause of a rare full-suite flake (held lock → 5s
  audit stalls) — and a global vitest setup keeps test audit events out
  of the developer's real `~/.config/q-ring/audit.jsonl`. Dropped audit
  writes now leave a stderr trace under `QRING_DEBUG`.

### Added
- **`qring canary disarm <key>`** — clears the canary flag so reads stop
  alarming (the flag deliberately survives ordinary overwrites so an
  agent can't launder a tripwire away; `qring set` over a canary now
  warns and points here). `canary plant` gained `--json` and
  `--description`; the plant-over-real-secret guard moved into the core
  (`force`), scope-exact, so programmatic callers get it too.
- Threat model updated with the v0.16 boundary picture (wrapped servers
  are untrusted children, **the airlock is not a sandbox**, canary
  identity secrecy, agent-label spoofability), and the bundled
  security-auditor plugin persona now reviews airlock sessions.

### Changed
- Dependency refresh, absorbing the open Dependabot queue:
  @modelcontextprotocol/sdk 1.30.0, TypeScript 6.0.3 (tsconfig now lists
  `types: ["node"]` explicitly — TS6 no longer auto-includes @types),
  eslint 10.9 / typescript-eslint 8.69 / vitest 4.1.11 / esbuild 0.28.2 /
  prettier 3.9.6 / preact 10.29.8 / @types/node 26.4, and
  actions/setup-node v7 across workflows.

## [0.16.1] — 2026-08-18

### Changed
- **Richer MCP Registry listing** — `server.json` now carries the optional
  metadata the registry renders: `title`, `websiteUrl` (qring.i4c.studio),
  brand icons (192/512 PNG), an `npx` runtime hint, and the three
  install-relevant environment variables (`QRING_BACKEND`,
  `QRING_FILE_PASSPHRASE`, `QRING_FILE_BACKEND_PATH`) so MCP clients and
  directories like PulseMCP can render a proper config form instead of a
  bare package name. No runtime changes.

## [0.16.0] — 2026-08-17

This is the "moat" release: q-ring stops being only a vault and starts being a
tripwire. Fake credentials that alarm on read, an airlock to put between your
agent and any third-party MCP server, and per-agent attribution in the audit
chain. All new commands are CLI-only; the MCP tool count is still 44.

### Added
- **Canary honeytokens** (`qring canary plant <key>`, `qring canary list`).
  Plants a fake credential that stores and reads like a real secret — the
  reader gets the fake value back with no tell — while every read fires a
  desktop alert and lands in the tamper-evident audit chain as a new `canary`
  action. Values are CSPRNG noise in realistic provider shapes (`aws` matches
  `AKIA[A-Z0-9]{16}`; also `github`, `openai`, `anthropic`, `stripe`,
  `generic`), planted via `--format`, or `--value` for a bring-your-own token.
  Planting refuses to overwrite a real secret without `--force`; alerts are
  throttled per key (30s) but audit events never are; silent internal reads
  (dashboard polling) don't trip.
- **MCP airlock** (`qring mcp wrap -- <server command>`). Runs a third-party
  MCP server as a child and re-exposes it over stdio with q-ring in the
  middle: the wrapped server is spawned with the SDK's minimal safe
  environment instead of the parent env (opt out with `--inherit-env`), and
  every tool call crossing the airlock is a `wrap` audit event carrying a
  per-session correlation id — tool *arguments* are deliberately never
  logged, since they may contain secrets. Tools-only proxy: `tools/list` and
  `tools/call` forward verbatim; downstream failures surface as `isError`
  results, and the session ends cleanly when either side hangs up.
- **Per-agent identity in the audit chain.** MCP sessions stamp subsequent
  audit events with the client's `clientInfo` (`name@version`) captured at
  the initialize handshake; `qring audit` output, queries, and CSV exports
  carry the new `agent` field. The label is client-supplied and trivially
  spoofable, so it is attribution metadata only — it never feeds policy,
  approvals, or any authorization decision. Labels are sanitized (printable
  ASCII, 128 chars) before they touch the log.

## [0.15.0] — 2026-08-05

This is the "bridges" release: q-ring now reaches outward — into your .env
files, your editors, and your deployment platforms — without ever letting a
secret value leave the ring unencrypted or unaudited. All new commands are
CLI-only; the MCP tool count is unchanged (deliberately — 44 tools is already
tool-selection saturation).

### Added
- **`qring://` secret references.** A committable pointer that goes in a .env
  file instead of the value: `qring://project/KEY`, `qring://global/KEY`,
  `qring:///KEY` (auto scope: project → global), `?env=` to pin an
  environment. The key lives in the path, never the host — URL hosts are
  case-insensitive and WHATWG parsers lowercase them, which would silently
  corrupt env-var keys; the key-in-host mistake is rejected with a corrective
  error, and malformed refs fail loudly instead of leaking a literal
  `qring://…` string into a child process.
- **`qring run -- <cmd>`** — least-privilege sibling of `exec`. Injects only
  what the project declares (the `.q-ring.json` secrets manifest plus
  `qring://` refs found in .env files) rather than the whole scope. Missing
  required keys fail fast before spawn; output goes through the same
  redaction transform as `exec`; `--dry-run` shows the injection plan.
- **`qring setup <cursor|kiro|claude>`** — merges the q-ring MCP server entry
  into the editor's MCP config non-destructively (other servers preserved; a
  diverging q-ring entry requires `--force`). The kiro entry ships the same
  read-only autoApprove list as the bundled Power; `setup claude --global`
  points at `claude mcp add` instead of touching harness-managed state.
- **`qring push <github|vercel|cloudflare>`** — pushes manifest secrets to
  GitHub Actions / Vercel envs / Cloudflare Workers through each platform's
  own authenticated CLI (`gh` / `vercel` / `wrangler`). q-ring never holds
  platform tokens; values travel over the child's stdin, never argv (argv is
  world-readable via /proc). Each pushed key lands in the audit chain as a
  new `push` action.
- **AI-stack liveness providers**: anthropic, openrouter, google-ai (Gemini),
  groq, huggingface, plus explicit-only elevenlabs and vercel (no safe public
  key prefix). Keys are only ever sent in headers, never URLs.
- **Encrypted file backend** (`QRING_BACKEND=file`) for hosts with no OS
  keyring (headless Linux, containers, CI): AES-256-GCM store at
  `~/.config/q-ring/file-backend.enc` (0600), keyed by PBKDF2(210k) from
  `QRING_FILE_PASSPHRASE`. Explicit-only — a missing OS keyring never falls
  back to it silently — and fail-closed without the passphrase, consistent
  with the v0.14 no-machine-derivable-keys rule. Secrets, the audit anchor,
  and the agent-memory key all route through it.
- **Approval notifications.** An MCP read blocked on `requiresApproval` now
  raises a best-effort desktop notification (Linux `notify-send`, macOS
  `osascript`) naming the key and the exact `qring approve` command.
  Throttled per key (5 min) so agent retry loops can't spam; disable with
  `QRING_NOTIFY=off`.
- **Public threat model** (`docs/threat-model.md`): assets, trust boundaries,
  attackers considered, per-surface mitigations, where plaintext can appear,
  an honest answer to the agent-exfiltration question, explicit non-goals, and
  hardening recommendations for production keys. Linked from the README
  Security section and SECURITY.md.

### Changed
- **Smithery publishing is now part of the release pipeline.** A `smithery`
  job in `publish.yml` (downstream of the npm/MCP publish, never blocking it)
  waits for npm to serve the release, builds the cross-platform MCPB bundle,
  attaches it to the GitHub release, publishes it to `i4ctime/q-ring`, and
  re-applies the listing metadata that bundle publishes reset. New
  `pnpm run build:mcpb` script for the manual path.

### Fixed
- **`withFileLock` swallowed exceptions from its critical section.** An error
  thrown inside the locked callback was caught by the lock-acquisition retry
  loop and resurfaced ~8s later as a bogus "could not acquire lock" timeout
  instead of propagating (affected throwing JIT/audit callbacks).
- **Anthropic/OpenRouter keys no longer misdetect as OpenAI.** Provider
  auto-detection registered OpenAI's bare `sk-` prefix first, shadowing
  `sk-ant-` and `sk-or-`.

## [0.14.1] — 2026-08-03

### Added
- `PRIVACY.md` — local-first privacy policy (secrets in the OS vault, `0600`
  local files, no telemetry, no network calls except user-configured JIT
  providers). Linked from the Kiro plugin's new "License and support" footer
  in `POWER.md`, which now carries the SPDX license, privacy, support, and
  security-policy links directory submissions require.

### Changed
- README pass: replaced the unverifiable "first quantum-inspired keyring" tagline
  with the canonical one-liner, added a Security section (local-first posture,
  v0.14 hardening, disclosure process), and updated exec-profile / audit-chain /
  policy-validation descriptions to match the v0.14 behavior they undersold.
- Brand asset kit from the site rollout now ships in the npm package: vector
  mark SVGs (`mark.svg`, `mark-mono.svg`, `mark-small.svg`), square icons,
  and the regenerated social card — the v0.14.0 tarball predated the sync and
  kept serving the old card art on npm and unpkg.
- README hero image is served from the repo (`raw.githubusercontent.com` on
  `main`) instead of the unpkg tarball path, so future brand updates land
  without waiting for a publish. Added the Discord community badge.

## [0.14.0] — 2026-08-01

This is a security- and reliability-hardening release from an internal adversarial
audit. Findings were self-discovered (no external reporter, no evidence of
exploitation); each is fixed here and documented below. All fixes ship with
regression tests, and the whole suite now runs against an in-memory keyring fake
instead of the host keychain.

### Security
- **Entanglement can no longer be used as a policy-bypass write primitive.**
  `entangle_secrets` was gated only by the coarse tool policy, and `set_secret`'s
  propagation loop wrote entangled targets with no policy check at all. An MCP
  agent could link a scratch key to a policy-denied key (e.g. `PROD_DB_PASSWORD`)
  and then overwrite the denied value by writing the scratch key. Both keys are
  now checked against the key-level policy at entangle time (against the pinned
  policy root), and every MCP-sourced propagation re-checks the target's policy
  before writing. The entanglement registry gained a `version` field and per-pair
  `createdBy` provenance.
- **Approvals are bound to the resolved project, not the coarse scope label.**
  `hasApproval` matched on the `"project"` label, which is identical for every
  project — so an approval for a key at `--scope project` in project A also
  satisfied the same key's approval gate in project B. Approvals now carry (and
  HMAC-cover) the resolved service identity (`q-ring:project:<hash>`).
- **`exec_with_secrets` `restricted` profile now denies interpreters and shells**
  (`python`, `node`, `deno`, `bun`, `perl`, `ruby`, `php`, `sh`, `bash`, `zsh`)
  in addition to network tools — otherwise `python -c '…'` could egress the
  injected secrets while the profile claimed to block network access. The tool
  description now states the real (still-not-a-sandbox) guarantee.
- **Agent memory no longer falls back to a machine-derivable key.** When the OS
  keyring was unavailable, memory was encrypted under `sha256(hostname+username)`
  — recomputable by any local process, i.e. functionally plaintext-at-rest on
  headless/CI hosts. Writes now use the keyring key, else a PBKDF2 key from
  `QRING_MEMORY_PASSPHRASE`, else fail closed. The old key is used only to *read*
  pre-existing stores.
- **The audit hash chain is now tamper-evident against truncation and rewrite.**
  The unkeyed SHA-256 per-line chain let an attacker drop trailing events or
  rewrite the whole file into a self-consistent chain. A keyed anchor — the HMAC
  of the head line under a random key in the OS keyring, stored outside the log —
  now backs `audit:verify`. Keyring-unavailable hosts degrade to per-line checks
  with a one-time warning (no derivable key).
- **Owner-only permissions on the audit log and agent memory.** `audit.jsonl` and
  `agent-memory.enc` (and their directory) are created `0o600`/`0o700`, with a
  best-effort chmod to tighten files left world-readable by older versions.
- **`RedactionTransform` no longer leaks multi-byte secrets split across output
  chunks.** `chunk.toString()` corrupted a UTF-8 sequence straddling a chunk
  boundary before matching ran; it now decodes with `StringDecoder`.

### Changed
- **`.q-ring.json` policy is validated with a strict schema and fails closed.** A
  typo in a deny rule (`denytools` for `denyTools`) was silently ignored, leaving
  the tool/key allowed. An invalid `policy` object now raises a
  `PolicyConfigError` (cached by mtime) so enforcement checks deny rather than
  fall through to allow.
- **`qring doctor`** reports pre-v0.14 approvals that lack a project binding and
  will not grant access until re-granted.
- **Brand asset kit refresh.** New constructed vector mark (`assets/mark.svg`,
  `mark-mono.svg`, `mark-small.svg`), square icons (`icon-512.png`, `icon-192.png`),
  GitHub social preview, and a lighter OG card. The Cursor plugin manifests now
  use the square `icon-512.png` as their logo instead of the landscape social
  card. npm keywords expanded for MCP-directory discoverability.

### Fixed
- **Corrupt registry files no longer silently wipe your data.** `entanglement.json`,
  `approvals.json`, and `hooks.json` treated an unparseable file the same as an
  absent one, so the next write overwrote it with an empty registry — destroying
  every link/grant/hook. A corrupt file is now moved aside to
  `<path>.corrupt-<timestamp>` with a loud warning, and the registry reinitializes
  from empty (data preserved in the backup).
- **The JIT provisioning lock no longer busy-waits or deadlocks.** It spun the CPU
  (freezing the single-threaded MCP event loop for up to 8s under contention) and
  a crashed holder deadlocked all future JIT reads. A shared file-lock util now
  steals locks held by a dead process or older than the stale window, and sleeps
  via `Atomics.wait` instead of spinning. The audit append reuses the same lock so
  concurrent writers can't branch the chain.
- **Concurrent writes are no longer clobbered by the read-time access counter.**
  `get_secret`'s "observer effect" wrote the access count back onto a stale
  envelope; it now re-reads first, so a value written concurrently is preserved
  (the counter is last-write-wins).
- **Environment collapse is cached.** `get_secret`/`export_secrets` shelled out
  `git rev-parse` (sync, up to 3s) and re-read `.q-ring.json` on every call that
  omitted an explicit env; the git branch is cached per-cwd for a short window and
  the config by mtime.

### Dependencies
- Cleared all high/moderate advisories from the audit gate: `fast-uri` ≥3.1.4
  (was `>=3.1.2 <4`), `@hono/node-server` ≥2.0.10 (the old `>=1.19.13` override
  targeted the wrong version line), `postcss` ≥8.5.18 (was `>=8.5.10`, still under
  the vulnerable ≤8.5.17), and a new `brace-expansion` ≥5.0.8 override.

### Notes
- **Breaking (approvals):** approvals granted before this release have no project
  binding and are invalidated — re-run `qring approve <key>`. Most self-resolve
  within the default 1h TTL; `qring doctor` flags any that remain.
- **Breaking (exec):** the `restricted` exec profile now blocks interpreters and
  shells by default. To run them with secrets, define a custom profile in
  `.q-ring.json` or use the `ci`/`unrestricted` profile.
- **Headless/CI:** agent memory now requires an OS keyring or
  `QRING_MEMORY_PASSPHRASE`; it will not persist under a derivable key.

## [0.13.1] — 2026-07-27

### Security
- **Hardened SSRF IP-literal matching for IPv6-mapped forms.** The private/loopback/
  link-local guard (`isPrivateIP`) now parses addresses structurally via `ipaddr.js`
  instead of regex-matching them, so IPv4-mapped IPv6 addresses are blocked in every
  canonical spelling — including the hex-group form the WHATWG URL parser produces
  (e.g. `[::ffff:127.0.0.1]` → `::ffff:7f00:1`), which the previous dotted-decimal-only
  match let through. Applies to all four guard entry points (`checkSSRF`,
  `checkSSRFSync`, the connect-time `guardedLookup` rebinding guard, and
  `checkJitHttpProvisionUrl`), closing the bypass for outbound hook URLs and HTTP JIT
  provisioning targets. Public unicast addresses (including IPv4-mapped public
  addresses) are unaffected. Regression tests added.

### Fixed
- **`exec_with_secrets` profile description now states the real guarantee.** The
  `restricted` profile's MCP tool description claimed it "limits PATH and inheritable
  env vars"; in fact it denies a fixed list of network-tool binaries, strips proxy env
  vars, and caps runtime — it does not restrict `PATH`, and interpreters invoked
  directly (`python`, `node`, …) can still perform network I/O and read the injected
  secrets. The description now says so and points to OS-level isolation for untrusted
  commands. (No behavior change; a hardened `restricted` profile follows in 0.14.0.)

### Dependencies
- **`ipaddr.js` promoted to a direct dependency** (`^1.9.1`; already present transitively).
  It backs the SSRF address parsing above. The published package's runtime dependency
  set is otherwise unchanged.

## [0.13.0] — 2026-07-11

### Dependencies
- **Fixed GHSA-h67p-54hq-rp68** (js-yaml quadratic-complexity DoS, dev-scope via eslint) with a `js-yaml >=4.2.0` override — resolves to 4.3.0.
- **Majors:** `commander` 14→15 (CLI verified end-to-end), `eslint` 9→10 (three findings from newly-default rules fixed in code), `@types/node` 25→26; GitHub Actions `checkout` v7, `setup-node` v6, `pnpm/action-setup` v6, `codeql-action` v4.
- **Minors:** in-range `pnpm update` across prod + dev deps; `vite` pin 8.0.16→8.1.4.

### Added
- **`qring has <key>`** — script-friendly existence check (exit 0 if present, 1 if not; `--quiet` for exit-code-only, honors `--json`). Decay-aware like the MCP `has_secret` tool, closing the last MCP→CLI parity gap.
- **Claude Code plugin is now a real installable plugin** — added `claude-code-plugin/.claude-plugin/plugin.json` and a repo-root `.claude-plugin/marketplace.json`, so it installs via `/plugin marketplace add I4cTime/quantum_ring` + `/plugin install qring@q-ring` instead of file copying. Plugin components (agents/commands/skills/hooks) moved from `claude-code-plugin/.claude/` to the plugin root to match the Claude Code plugin format; hooks are wired via `hooks/hooks.json` (`${CLAUDE_PLUGIN_ROOT}`) for plugin installs and `.claude/settings.json` for project-scoped sync installs. `sync-versions` now stamps both new manifests.
- **`CONTRIBUTING.md`** — dev environment, branch/commit conventions, and the list of files to keep in sync (parity doc, plugin manifests, dashboard client bundle).
- **Docker install instructions** in the README for the MCP-server container path.
- **CI smoke tests** — the built `qring` binary (`--version`, `--help`) and an MCP `initialize` handshake against `dist/mcp.js` now run in CI after the build.
- **`--json` is now honored by ~20 more commands** — `list`, `inspect`, `delete`, `import`, `audit`, `audit:verify`, `health`, `analyze`, `recall`, `check`, `env`, `validate` (single/`--all`/`--list-providers`), `rotate`, `tunnel list`, `hook list`, `approvals`, `scan`, `lint` all emit `{ ok: true, data: … }`, making the whole read surface scriptable. Previously only 4 commands supported the advertised global flag.
- **Confirmation prompts on destructive operations** — `delete`, `forget --all`, `teleport unpack` (overwriting existing keys), `wizard` (regenerating existing keys), and `env:generate -o` (existing file) now ask before proceeding. Pass `-y`/`--yes` to skip; non-interactive use without `--yes` errors instead of silently proceeding. **Breaking for scripts that relied on unconfirmed `qring delete`/`forget --all` — add `--yes`.**
- **Plugin skills are now generated from a single source** — `cursor-plugin/skills/*/SKILL.md` is canonical; `scripts/plugin-generate-skills.mjs` derives the Claude Code skills and Kiro steering files (`pnpm run plugin:gen-skills`). Reconciles the cosmetic drift that hand-copying had accumulated.
- **CI parity guard** (`pnpm run check:parity` + a `parity` CI job) — fails when the three plugins' command/agent/skill sets diverge, doc'd MCP tool counts don't match the registered count (44), manifest versions drift from `package.json`, generated skills are stale, or the committed dashboard client bundle differs from a fresh build.
- **Cross-platform CI matrix** (experimental, non-blocking) — macOS + Windows on Node 22, ubuntu on Node 24, and a Node 18 engines-floor leg (build + CLI smoke; vitest 4 needs Node 20+). Exercises the per-OS keyring backends for the first time.
- **`qring doctor`** — one-shot install diagnosis: keyring-backend round-trip probe (the headless-Linux failure mode), audit-dir writability + hash-chain integrity, `.q-ring.json` validity, active policy, and `qring-mcp` on `PATH`. Supports `--json`; exits 1 on any failed check.
- **`qring completion bash|zsh|fish`** — shell completion scripts generated from the live command tree, so they can never drift from the actual commands/flags.
- **Dashboard: entanglement graph** — entangled secrets now render as an SVG node/edge graph (circular layout, up to 14 keys; falls back to the pair list beyond that), as the docs always advertised.
- **Dashboard: audit-chain badge** — the Audit Log card shows hash-chain integrity live (same check as `qring audit:verify`), green when intact, red with the break position when tampered.
- **Tag-driven release automation** — `pnpm run release:prepare <patch|minor|major|x.y.z>` bumps the version, syncs all manifests, rolls the CHANGELOG, and runs the parity guard; pushing the `v*` tag then runs `release.yml`, which creates the GitHub Release (notes from the CHANGELOG) and chains the npm/MCP publish and Homebrew update via `workflow_call`. See `docs/releasing.md`.
- **Docs** — `docs/troubleshooting.md` (keyring backends, MCP connection, approval gate, policy-root pinning, scripting gotchas, AGPL FAQ), per-editor quickstarts (`docs/quickstart-{claude-code,cursor,kiro}.md`), `docs/releasing.md`, and a docs index in the README.

### Changed
- **CLI errors are now one-line messages instead of stack traces** — a central handler catches errors thrown by any command (policy denials, keyring backend failures) and prints them in red; set `QRING_DEBUG=1` for the full stack.
- **`pnpm audit` moved off the blocking CI path** — it runs as a separate non-blocking job, so a freshly disclosed advisory in a transitive dependency no longer fails unrelated PRs.
- **npm publish now triggers on `release: published`** (was `created`), so draft releases can no longer publish; `mcp-publisher` is pinned to v1.7.9 instead of `latest`; publish and Homebrew workflows gained concurrency guards.

### Fixed
- **`qring set <key>` no longer hangs when the value is piped** — `promptSecret` reads stdin to EOF when it isn't a TTY (e.g. `echo "$VALUE" | qring set KEY`).
- **Homebrew formula test** asserted the string `"qring"` in `qring --version` output, which prints only the bare version — `brew test` would have failed on every release. It now asserts the version string.
- **Status dashboard actually sends security headers** — `Content-Security-Policy` (default-deny, inline-only), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` (keeps the `?token=` URL out of Referer headers), and `Cache-Control: no-store` on every response. Previously the page was CSP-*compatible* but no policy was enforced. Added tests for token auth (403) and the new headers.

## [0.12.0] — 2026-06-24

### Security
- **`export_secrets` now honors the approval gate** — bulk reads previously collapsed and returned approval-protected values (`requiresApproval`) without an approval grant, even though `get_secret` enforced the gate. Export over MCP now skips protected secrets that lack a valid approval and records a blocked-read audit event. CLI exports (`source: "cli"`) are unaffected.
- **Governance policy is anchored to the server's launch directory** — MCP callers supply `projectPath` freely, so resolving `.q-ring.json` policy from it let a malicious/compromised agent escape `denyTools` / `deniedKeys` / `deniedTags` by pointing at a directory with no policy. The MCP server now pins policy resolution to its startup CWD (`setPolicyRoot`). Project-scoped *secret* resolution still follows `projectPath`; only policy is pinned.
- **`import_dotenv` no longer reads arbitrary files over MCP** — the importer's path-or-content convenience (read from disk if the argument is a path) is now restricted to the trusted local CLI. MCP/agent/api callers always treat the argument as literal `.env` content, closing a local-file-disclosure vector (e.g. passing `~/.aws/credentials` to be parsed and re-read via `get_secret`).
- **SSRF protection now validates at connect time (DNS-rebinding guard)** — outbound HTTP(S) (validation providers, webhook hooks) re-checks the resolved IP via a guarded `lookup` when the socket connects, not only up front. This closes the TOCTOU window where a hostname passed `checkSSRF` then resolved to a private/loopback address. Honors `Q_RING_ALLOW_PRIVATE_HOOKS=1`.
- **Teleport key derivation strengthened** — PBKDF2-HMAC-SHA512 iterations raised from 100 000 to 210 000 (OWASP 2023 floor). Bundles now record their `iter` count, so existing (pre-bump) bundles still decrypt.
- **Status dashboard endpoints require a per-launch token** — the dashboard binds to `127.0.0.1`, but on a shared host any local user/process could read key names, the audit log, and approval grants. Every route now requires a random, timing-safe token (`?token=…`), surfaced in the URL printed by `qring status` and the `status_dashboard` MCP tool.

### Changed
- **Status dashboard rebuilt on Preact + htm** — the live page is now a component-based app with VDOM diffing instead of full-`innerHTML` re-rendering. The SSE stream updates data in place, so card entrance animations run once on mount rather than replaying on every 5-second tick (the old "reload/flicker on update" behavior), and input focus/caret and scroll positions are preserved for free. Still a single self-contained, offline, CSP-clean page: the Preact + htm runtime and the app are bundled (esbuild) into an inlined script via `src/dashboard-client/main.js` → `src/core/dashboard-client.ts` (generated by `pnpm run build:dashboard`, run automatically as part of `build`).
- **Exec network/command guards hardened** — `allowNetwork:false` now matches on the command basename (catches `/usr/bin/curl`), and `policy.exec.denyCommands` uses token/path-boundary matching instead of bare substring (denying `rm` no longer trips `charm`).
- **Policy cache invalidates on `.q-ring.json` change** — `loadPolicy` keys its cache on the config file's mtime, so a long-lived MCP server picks up edited policy without a restart.

### Fixed
- **dotenv inline-comment parsing** — an unquoted `#` is only treated as a comment when preceded by whitespace, so values like `COLOR=#ff0000` are preserved.
- **`generate_secret --format password` class guarantee** — passwords are now built from one guaranteed character per class and shuffled (CSPRNG), eliminating the rare case where the previous fixup pass overwrote the sole representative of a class.

### Dependencies
- **Cleared 23 open Dependabot alerts** (4 high / 17 medium / 2 low) by raising `pnpm.overrides` to patched transitive versions: `hono` ≥4.12.25, `qs` ≥6.15.2, `ip-address` ≥10.1.1, `fast-uri` ≥3.1.2 (`<4`), `esbuild` ≥0.28.1, `postcss` ≥8.5.10. Pinned `vite` ≥8.0.16 as an explicit `devDependency` (overrides don't apply to peer-only deps). All flagged packages are transitive via `@modelcontextprotocol/sdk`'s Express/Hono/ajv HTTP stack (runtime) or vitest/tsup (dev); q-ring uses the stdio MCP transport only, so the runtime ones were never on an executed code path.
- **Added dev dependencies for the dashboard build** — `preact`, `htm`, and `esbuild` (devDependencies only; the runtime is bundled and inlined, so the published package gains no new runtime dependencies — it still ships only `@modelcontextprotocol/sdk`, `@napi-rs/keyring`, `commander`, `zod`).

### Notes
- **Breaking (dashboard):** the dashboard now returns `403` without the token. Bookmarked `http://127.0.0.1:9876` URLs must be replaced with the tokenized URL printed at launch.
- **Behavioral (governance):** if you run a single MCP server across multiple project roots with per-project policies, only the launch directory's `.q-ring.json` policy now applies.
- Version propagated to the Cursor plugin, marketplace metadata, and SECURITY.md via `pnpm run sync-versions`.

## [0.11.7] — 2026-04-27

### Changed
- **MCP tool descriptions overhauled for Glama TDQS** — every one of the 44 MCP tools now ships a 3-sentence description hitting all six [Tool Definition Quality Score](https://glama.ai/blog/2026-04-03-tool-definition-quality-score-tdqs) dimensions (purpose, when-to-use vs. siblings, side effects/audit/network, parameter semantics, conciseness, returns). Common parameter schemas (`scope`, `projectPath`, `env`, `teamId`, `orgId`) and per-tool Zod `.describe()` strings now include formats, defaults, and concrete examples to lift the per-tool minimum score (which dominates the server-level grade at 60% mean / 40% min). README MCP tables resynced with the new one-liners.
- **`feature-docs-sync.mdc` rule rewritten** — drops stale `web/components/...` globs (the marketing site was extracted to its own repo in 0.11.5) and replaces them with an explicit `quantum_ring` ↔ `qring.i4c.studio` cross-repo file mapping covering `lib/data/{features,mcp-tools,cli-commands,cli-reference,changelog,version}.ts`.
- **`release-process.mdc` rule** — `Downstream Sync` table now lists the marketing site, Cursor plugin, Kiro plugin, and Claude Code plugin alongside Glama, with explicit commands and a note that the marketing-site sync is not enforced by `quantum_ring` CI.

### Notes
- No runtime / MCP wire-format changes — this is a documentation-quality release. Existing agents and integrations will see longer, clearer tool descriptions and richer parameter help when they next refresh `tools/list`, but tool names, parameter names, and return shapes are unchanged.
- After publish, trigger a Glama re-sync from the admin panel so the new descriptions feed the next TDQS scoring run.

## [0.11.5] — 2026-04-27

### Added
- **Kiro Power pack** (`kiro-plugin/`) — steering files, hook templates, and `mcp.json` for [Kiro](https://kiro.dev); `pnpm run plugin:sync:kiro` copies into `~/.kiro` or a project `.kiro` path.
- **Claude Code plugin** (`claude-code-plugin/`) — `CLAUDE.md`, project `.mcp.json`, agents, slash commands, skills, and hooks; `pnpm run plugin:sync:claude` for project install or `--user` for `~/.claude`.

### Removed
- **In-repo marketing site (`web/`)** — the embedded Next.js app was removed from this repository; public docs and marketing are served from **https://qring.i4c.studio**. Removed GitHub Actions workflows `deploy-pages.yml` and `nextjs.yml`, and the `web:extract-repo` script.

### Changed
- **`package.json` `homepage`** — now `https://qring.i4c.studio`.
- **Cursor plugin / marketplace metadata** — logo URL points at repo-root `assets/logo.png` on GitHub raw (replacing deleted `web/public/` paths).
- **README** — new “Editor plugins” section for Cursor, Kiro, and Claude Code, including sync commands and contributor notes.
- **`.gitignore`** — ignore `marketing/` and `local/` for local-only drafts.
- **MCP tool descriptions** — clearer operator guidance for `detect_anomalies`, `health_check`, `remove_hook`, `set_secret`, `delete_secret`, `entangle_secrets`, `disentangle_secrets`, and `agent_scan` (read-only versus mutating behavior and related tools).

## [0.11.0] — 2026-04-25

### Changed
- **Marketing site overhauled (`web/`)** — replaced the hand-rolled landing/docs/changelog with a full HeroUI v3 + HeroUI Pro implementation backed by Tailwind v4 and `lucide-react`. New surfaces: hero with social-card art and install picker, TrustStrip KPIs (locale-stable), WhyQRing comparison, IntegrationsCarousel, LiveDemo terminal driving a global ⌘K CommandPalette, AgentMode, CursorPlugin showcase, FAQ, FreeCallout, FinalCta. Docs page gains a pinned Floating TOC with manual scroll-spy and a copy-to-clipboard MCP prompt cookbook. Navbar contrast lifted, custom hash navigation handles same-page anchors and home-link scroll-to-top in App Router. Background tokens darkened for better text contrast over the WebGL backdrop.
- **Status dashboard rebuilt** — `qring status` (and the `status_dashboard` MCP tool) now serves a denser, more useful live page. New surfaces:
  - **KPI strip** — total secrets, detected env, protected count, active approvals, hooks (enabled / total), 24-hour read & write counts, denied-action count, and live anomaly count.
  - **Manifest panel** — declared / required / missing / expired / stale keys from `.q-ring.json`.
  - **Policy panel** — at-a-glance MCP / exec / secret-policy presence with allow-deny / approval / rotation counts.
  - **Approvals panel** — every grant with scope, reason, time-remaining, and tamper / expiry state.
  - **Hooks panel** — every registered shell / HTTP / signal hook with its `key` / `tag` / `event` match summary.
  - **Agent memory panel** — count of encrypted memory keys.
  - **Sortable + searchable secrets table** — key / scope / env / type / decay / tags / last-read columns with quick chips (`expired`, `stale`, `protected`) and a `/`-focusable search box.
  - **Audit log filters** — action chips (`read` / `write` / `delete` / `export`), source chips (`cli` / `mcp` / `hook` / `agent`), and a free-text filter.
  - **Top-bar controls** — pause SSE updates, force refresh, jump to raw JSON, and a relative "updated Ns ago" timestamp that keeps ticking while paused.
  - **Keyboard shortcuts** — `/` focus secrets search, `P` pause, `R` refresh, `Esc` blur.
- **Snapshot payload expanded** — `/api/status` and the SSE stream now also include `version`, `projectPath`, `scopes`, `protectedCount`, `manifest`, `policy`, `approvals`, `hooks`, `memoryKeys`, and `auditMetrics` (action / source counts, top read keys, total events in the last 24h).

### Fixed
- **Dashboard search input no longer loses focus** — the SSE re-render now uses a focus-preserving DOM swap that retains caret position, selection, and scroll offset across the 5-second tick (previously, typing a search term would be wiped out on every snapshot).

## [0.10.1] — 2026-04-24

### Fixed
- **Publish workflow** — removed the `npm install -g npm@latest` bootstrap step that crashed with `Cannot find module 'promise-retry'` on the Node 22 runner image. The bundled npm from `setup-node@v4` is sufficient for `npm publish --provenance --access public`. This bug had silently blocked the v0.9.9 and v0.10.0 publish runs (both were tagged on GitHub but never reached npm).
- **Publish workflow** — added a `workflow_dispatch` trigger with an optional `ref` input so a stuck release can be re-published from the Actions tab without re-tagging.

### Notes
- Functional code is unchanged from v0.10.0; the bump exists solely to ship a new npm artifact through the now-fixed pipeline. v0.10.0's tag and GitHub Release stay in place for traceability.

## [0.10.0] — 2026-04-24

### Security
- **Approval HMAC widened** — `computeHmac` now covers `workspace` and `sessionId` in addition to id/key/scope/reason/grantedBy/grantedAt/expiresAt, so tampering with workspace- or session-bound approvals is detected and tokens are rejected as `tampered`.
- **Approval HMAC timing-safe compare** — verification uses `crypto.timingSafeEqual` on fixed-length hex digests to reduce timing leakage.
- **Approval registry directory mode** — `~/.config/q-ring/` is created with explicit `mode: 0o700` for both the HMAC secret and the approvals registry.
- **JIT HTTP SSRF** — `checkJitHttpProvisionUrl` performs synchronous `dns.lookupSync` for non–IP-literal hostnames, blocks non-`http(s)` URLs, and **fails closed** on DNS errors (closes the “sync check passes hostname, child resolves to private” gap).
- **Teleport AES-GCM** — new bundles use a **12-byte** IV (recommended nonce length); unpacking unchanged for existing bundles.
- **Registry file permissions** — `entanglement.json` and `hooks.json` writes use mode `0o600`.
- **Shell hooks** — `exec` replaced with `execFile` (`/bin/sh -c` / Windows `cmd /d /s /c`) with bounded stdout buffer; signal hooks require a strict numeric PID or a constrained `pgrep -f` pattern (no spaces / metacharacters).

### Added
- **CLI decomposed by category** — replaced the monolithic `register-cli-part{1,2,3}.ts` files with nine themed modules under `src/cli/commands/` (`secrets`, `project`, `quantum`, `validation`, `tooling`, `audit`, `hooks`, `agent`, `security`) plus shared `helpers.ts` / `options.ts`.
- **MCP tools decomposed by category** — split the 1.5k-line `tool-registration.ts` into ten focused modules under `src/mcp/tools/` (`secrets`, `project`, `tunnel`, `teleport`, `validation`, `tooling`, `audit`, `hooks`, `agent`, `policy`) with a shared `_shared.ts` for Zod schemas and policy enforcement helpers.
- **Grouped CLI help** — custom `GroupedHelp` renderer displays commands under nine themed sections (Secrets, Project, Quantum, Validation & Rotation, Dev Tooling, Audit & Health, Hooks, Agent Memory, Security & Governance) with glyph headers and dimmed ungrouped fallback.
- `src/version.ts` — single `PACKAGE_VERSION` from `package.json` for CLI + MCP.
- `src/services/list-secrets-filter.ts` — shared glob/tag filtering used by CLI and MCP.
- Global `--json` flag + `qring get --raw`; bracketed MCP tool tags; JSON payloads for several tools; `get_policy_summary` policy-gated.
- `docs/cli-mcp-parity.md` — full CLI ↔ MCP command/tool mapping, with notes on shared behavior, intentional differences, and remaining CLI-only / MCP-only functionality.
- Cursor plugin: `/qring:dashboard`, `/qring:analyze`, `/qring:exec-safe`; `exec-with-secrets` skill; hook tweaks; `pnpm run plugin:sync` + `docs:publish-log` scripts.
- ESLint + Prettier (`pnpm run lint`, `pnpm run format`); CI runs lint on `main`/`develop` pushes.
- New tests: `keyring-lifecycle.test.ts`, `ssrf-jit.test.ts`, and an approval-tamper test that asserts the widened HMAC rejects forged `workspace` / `sessionId` fields (164 total tests across 24 files).

### Changed
- `get` CLI default output is JSON; use `--raw` for legacy stdout-only value.
- MCP: `get_secret`, `list_secrets`, `tunnel_*` create/read, `generate_secret` (unsaved), `agent_recall` return structured JSON text.
- `teleport_unpack` errors expose machine-readable `ERR_TELEPORT_*` messages (MCP returns JSON error object).
- Renamed `httpRequest_` → `httpRequest` across `src/utils/http-request.ts` and call sites (`core/hooks.ts`, `core/validate.ts`); the underlying `node:http` request is now imported as `httpRequestPlain` to avoid the shadowing that drove the old underscore suffix.

### Fixed
- `policy.secrets` is now enforced on `setSecret` via `checkSecretLifecyclePolicy`.
- JIT envelope refresh uses cross-process file lock under `~/.config/q-ring/jit-locks/`.
- `queryAudit` reads at most the last 12MB of `audit.jsonl` to cap memory.
- `matchGlob` ignores overlong branch patterns.
- `parseEnvelope` / teleport bundles validated with Zod; `checkDecay` handles invalid dates.
- JIT HTTP / AWS configs validated with Zod in `provision.ts`.
- Shared secret detection for `scan` + `lint` via `secrets-detect.ts`.
- Removed dead `src/services/types.ts` (`ServiceResult`/`okResult`/`errResult` were never imported) and the `void listSecrets;` tree-shake workaround in the MCP project tools.
- Silenced unused-parameter warnings in `src/core/exec.ts` (`_encoding`) and `src/core/keyring.ts` (`_match`) so `--noUnusedParameters` stays clean.

## [0.9.9] — 2026-03-25

### Security
- **hono >=4.12.12** — pnpm override resolving 5 medium vulnerabilities (cookie name bypass, setCookie validation, IPv4-mapped IPv6 in ipRestriction, serveStatic traversal, toSSG path traversal) in transitive dependency via `@modelcontextprotocol/sdk`.
- **@hono/node-server >=1.19.13** — pnpm override resolving serveStatic bypass in transitive dependency via `@modelcontextprotocol/sdk`.
- **vite >=8.0.5** — pnpm override resolving 3 vulnerabilities (2 high: fs.deny bypass + WebSocket file read; 1 medium: optimized deps .map traversal) in dev dependency via `vitest`.

## [0.9.8] — 2026-03-25

### Security
- **SSRF protection expanded** — extracted `checkSSRF` into shared `src/core/ssrf.ts` module; applied async guard to `validate.ts` (httpProvider) and sync guard to `provision.ts` (JIT HTTP provider). Blocks requests to private/loopback/link-local addresses.
- **Shell injection fix** — replaced `exec("pgrep -f ...")` with `spawn("pgrep", ["-f", target])` in `hooks.ts` to prevent shell metacharacter injection in signal hook targets.
- **Dashboard XSS fix** — `renderAudit` now escapes `e.action` through `esc()` in both class attributes and text content, preventing script injection via audit log entries.
- **MCP policy enforcement** — `listSecrets`, `exportSecrets`, `hasSecret`, `deleteSecret`, and `getEnvelope` now enforce `checkKeyReadPolicy` when `source === "mcp"`, closing a policy bypass for all read/write operations.
- **Tunnel ID crypto hardening** — replaced `Math.random()` with `crypto.randomBytes()` for tunnel ID generation, ensuring CSPRNG-quality identifiers.
- **Memory key hardening** — AES-256-GCM encryption key now stored in OS keyring (`@napi-rs/keyring`) instead of derived from `SHA-256(hostname+username)`. Includes automatic migration from legacy key derivation and fallback for environments without keyring access.
- **Glob-to-regex escaping** — regex metacharacters (`.+?^${}()|[]\\`) are now escaped before `*` → `.*` conversion in both `mcp/server.ts` (list_secrets filter) and `hooks.ts` (keyPattern matching), preventing ReDoS and unintended matches.
- **Exec profile hardening** — `denyCommands` matching upgraded from substring (`includes`) to word-boundary regex, preventing false positives and evasion via embedded substrings.
- **Dependency overrides** — added `path-to-regexp >=8.4.0` (root) pnpm override to resolve known vulnerability. `brace-expansion` in web is an upstream ESLint transitive dependency (minimatch@3 → brace-expansion@1) and cannot be overridden without breaking the API.
- **CSP meta tag** — added `Content-Security-Policy` meta tag to `web/app/layout.tsx` for defense-in-depth on GitHub Pages (where HTTP headers aren't configurable).

### Added
- **`src/core/ssrf.ts`** — new shared module exporting `isPrivateIP`, `checkSSRF` (async with DNS resolution), and `checkSSRFSync` (sync, IP-literal only).
- **SSRF test suite** — 12 tests covering private IP detection, async/sync SSRF guards, IPv4/IPv6/mapped addresses, and environment variable override.
- **Tunnel ID uniqueness test** — verifies 100 generated IDs are unique and match base64url suffix pattern.

## [0.9.7] — 2026-03-26

### Fixed
- **Nav anchor links on subpages** — clicking Features, Quick Start, Plugin, Dashboard, MCP, or Architecture from `/docs` or `/changelog` now routes back to the homepage before scrolling to the target section. Replaced plain `<a>` tags with Next.js `<Link>` for proper client-side navigation.

## [0.9.6] — 2026-03-26

### Security
- **Double-escaping fix** — `parseDotenv()` escape-sequence chain replaced with single-pass regex to prevent double-unescape of backslash sequences (CodeQL `js/double-escaping` alert #14, severity: high).
- **picomatch >=4.0.4 (web)** — pnpm override added to `web/package.json` resolving ReDoS (GHSA-c2c7-rcm5-vvqj) and method injection (GHSA-3v7f-55p6-f55p) in web lockfile.
- **Stale `package-lock.json` removed** — eliminated false-positive Dependabot alerts from an unused npm lockfile; added to `.gitignore`.

### Added
- **`parseDotenv` test suite** — 8 unit tests covering escape sequences, double-backslash handling, quoted values, inline comments, and edge cases (133 total tests).

## [0.9.5] — 2026-03-26

### Added
- **Cursor marketplace plugin** — `cursor-plugin/` with 3 rules, 4 skills, 2 agents, 5 commands, 2 hooks, MCP connector, and marketplace manifest. Surfaces all 44 MCP tools through IDE-native components.
- **Marketplace discovery** — `.cursor-plugin/marketplace.json` at repo root for monorepo-based plugin resolution.
- **Web: Cursor Plugin section** — homepage component with animated cards for all plugin components.
- **Web: Plugin nav link** — "Plugin" added to site navigation.
- **Web: Homebrew install tabs** — Homebrew option added to Hero and docs install commands.
- **README: Cursor Plugin section** — table summarizing all plugin components with marketplace install instructions.
- **README: Homebrew install** — `brew install i4ctime/tap/qring` added to Installation section.

### Changed
- **Web: docs page** — Step 4 added for Cursor Plugin with component grid and manual install terminal.
- **Web: Footer** — version updated from v0.9.1 to v0.9.4.

### Fixed
- **beforeShellExecution hook removed** — Cursor injects base64 metadata into hook commands, causing a circular block. Shell command warnings moved to the `secret-hygiene` rule instead.

### Security
- **picomatch >=4.0.4** — pnpm override added to resolve ReDoS vulnerability (GHSA-c2c7-rcm5-vvqj) and method injection (GHSA-3v7f-55p6-f55p) in `tsup > tinyglobby > picomatch`.

## [0.9.4] — 2026-03-25

### Added
- **Vitest test suite** — 125 tests across 17 files covering core modules (noise, envelope, tunnel, teleport, entanglement, scan, linter, memory, hooks, approval, observer, policy, collapse, scope), CLI command registration, and MCP tool registration (all 44 tools verified).
- **CI test step** — `pnpm run test:ci` added to `ci.yml` workflow after the build step.
- **Homebrew tap** — `I4cTime/homebrew-tap` repo with `Formula/qring.rb` for `brew tap I4cTime/tap && brew install qring`.
- **Homebrew auto-update workflow** — `update-homebrew.yml` triggers on release, waits for npm availability, computes sha256, and pushes the updated formula automatically.

## [0.9.3] — 2026-03-25

### Changed
- **Custom domain** — site now served at `qring.i4c.studio` instead of `i4ctime.github.io/quantum_ring`. Removed `basePath`, updated all asset paths and metadata.
- **Funding** — Ko-fi slug updated to `i4ctime`.
- **Favicon** — icon metadata added to layout for branded browser/Apple touch icons.
- **Deploy workflow** — CNAME file persists across `gh-pages` deploys.

## [0.9.2] — 2026-03-24

### Changed
- **README** — improved intro with structured feature list, added documentation link callout, replaced broken Glama badge with card layout, added License and MCP Tools badges, corrected MCP tool count from 31 to 44.
- **Docs page** — added short descriptions to every CLI command in the web reference.
- **Repo settings** — added CODEOWNERS, updated branch rulesets to require `check` + `analyze` status checks and code owner review, disabled default CodeQL setup.

## [0.9.1] — 2026-03-24

### Changed
- **CHANGELOG** — added missing Tier 4–6 feature entries (composite secrets, approvals, JIT, exec, scanner, linter, memory, context, governance, scopes, rotation, CI validation, audit export) to the v0.9.0 record.
- **Web landing site** — added 11 feature cards, 3 MCP tool groups (15 tools), 8 architecture modules; updated tool count from 31 to 44 and feature count from 13 to 24.
- **Web changelog** — synced with CHANGELOG.md.
- **Stats** — removed Tiers and Platforms cards; kept MCP Tools and Quantum Features.

## [0.9.0] — 2026-03-22

### Added
- **Composite / Templated Secrets** — store connection strings with `{{OTHER_KEY}}` placeholders that resolve dynamically on read. MCP tool: `get_secret` (template resolution is automatic).
- **User Approvals (Zero-Trust Agent)** — mark secrets with `--requires-approval` so MCP reads require HMAC-verified, scoped, time-limited approval tokens. CLI: `qring approve`, `qring approvals`. MCP: approval enforcement on `get_secret`.
- **JIT Provisioning** — dynamically generate short-lived tokens on read (AWS STS, Generic HTTP). CLI: `qring set --jit-provider aws-sts`. MCP: automatic JIT resolution on `get_secret`.
- **Secure Execution & Auto-Redaction** — `qring exec` injects secrets into command environments with automatic stdout/stderr redaction of known values. Exec profiles restrict allowed commands.
- **Exec Profiles** — `unrestricted`, `restricted` (blocks curl/wget/ssh, 30s timeout), and `ci` (5min timeout) profiles for `qring exec --profile`. MCP tool: `exec_with_secrets`.
- **Codebase Secret Scanner** — `qring scan` detects hardcoded credentials using regex heuristics and Shannon entropy analysis. MCP tool: `scan_codebase_for_secrets`.
- **Secret-Aware Linter** — `qring lint` scans specific files for hardcoded secrets with optional `--fix` to auto-replace with `process.env.KEY` references. MCP tool: `lint_files`.
- **Agent Memory** — encrypted, persistent key-value store for AI agent sessions. CLI: `qring remember`, `qring recall`, `qring forget`. MCP tools: `agent_remember`, `agent_recall`, `agent_forget`.
- **Project Context** — safe, redacted overview of project secrets, configuration, and state for agent system prompts. CLI: `qring context`. MCP tool: `get_project_context`.
- **Pre-Commit Secret Scanning** — `qring hook:install` adds a git pre-commit hook that blocks commits containing hardcoded secrets.
- **Secret Analytics** — `qring analyze` reports most accessed, unused, stale secrets and gives rotation recommendations. MCP tool: `analyze_secrets`.
- **Service Setup Wizard** — `qring wizard` scaffolds a new service integration with secrets, manifest entries, and hooks in one command.
- **Governance Policy** — `.q-ring.json` `policy` section for MCP tool gating, key access restrictions, exec allowlists, and secret lifecycle rules. CLI: `qring policy`. MCP tools: `check_policy`, `get_policy_summary`.
- **Team & Org Scopes** — `--team` and `--org` flags extend resolution beyond `global` and `project`. Cascade order: project → team → org → global.
- **Issuer-Native Rotation** — `qring rotate` attempts provider-native rotation (OpenAI, Stripe, etc.) or falls back to local generation. MCP tool: `rotate_secret`.
- **CI Secret Validation** — `qring ci:validate` batch-validates all secrets against providers in CI-friendly mode with structured pass/fail output. MCP tool: `ci_validate_secrets`.
- **Tamper-Evident Audit Verify & Export** — `qring audit:verify` checks SHA-256 hash chain integrity; `qring audit:export` outputs jsonl/json/csv. MCP tools: `verify_audit_chain`, `export_audit`.
- **Shared HTTP client** (`http-request`) for validation and hooks with timeouts and response size limits.
- **HTTP hook SSRF mitigation** — resolves hook URLs and blocks private/loopback targets by default; override with `Q_RING_ALLOW_PRIVATE_HOOKS=1` if needed. Denied attempts emit `policy_deny` audit events.
- **Next.js GitHub Pages site** (`web/`) — Tailwind CSS v4, Motion animations, Getting Started (`/docs`) and Changelog (`/changelog`) pages, mobile nav, copyable terminals, animated stats, interactive architecture diagram. Deploy via `deploy-pages.yml` and CI via `nextjs.yml`.

### Changed
- MCP server tool count increased from 31 to 44.
- Architecture expanded with Exec, Scan, Provision, Approval, Context, Linter, Memory, and Policy subsystems.
- **Dashboard** — pathname routing fixes, SSE backpressure, tighter CORS, inline/system fonts and assets for offline use.
- **README** — notes on SSRF protection for HTTP hooks.

## [0.4.0] — 2026-03-22

### Added
- **Secret Liveness Validation** — `qring validate` tests if a secret is actually valid with its target service. Built-in providers for OpenAI, Stripe, GitHub, AWS, and Generic HTTP with auto-detection from key prefixes. MCP tools: `validate_secret`, `list_providers`.
- **Hooks on Secret Change** — register shell commands, HTTP webhooks, or process signals that fire when secrets are written, deleted, or rotated. CLI: `qring hook add/list/remove/enable/disable/test`. MCP tools: `register_hook`, `list_hooks`, `remove_hook`.
- **`.env` file import** — `qring import .env` parses dotenv syntax and bulk-stores secrets. MCP tool: `import_dotenv`.
- **Project Secret Manifest** — declare required secrets in `.q-ring.json` and validate with `qring check`. MCP tool: `check_project`.
- **Env File Sync** — `qring env:generate` produces a `.env` from the project manifest. MCP tool: `env_generate`.
- **Disentangle command** — `qring disentangle` exposes the existing core function to CLI and MCP.
- **Selective Export** — `qring export --keys` and `--tags` filter which secrets are exported. Same filters on MCP `export_secrets`.
- **branchMap glob support** — `.q-ring.json` branchMap now supports `*` wildcards (e.g. `release/*`).
- **Configurable rotation** — `--rotation-format` and `--rotation-prefix` on `qring set` control auto-rotation shape.
- **Secret search/filtering** — `qring list --tag`, `--expired`, `--stale`, `--filter` flags.
- **Provider metadata** — `provider` field on `SecretMetadata` and `ManifestEntry` for validation auto-detection.

### Changed
- MCP server tool count increased from 20 to 31.
- Architecture expanded with Validate, Hooks, and Import subsystems.

## [0.3.2] — 2026-03-21

### Security
- Resolved 8 CodeQL `js/clear-text-logging` alerts by sanitizing keyring metadata before CLI output.

## [0.3.1] — 2026-03-21

### Fixed
- **Dashboard re-rendering** — Cards are now created once and updated in-place via differential DOM patching. No more flickering or re-animation on every SSE tick.
- **Audit log noise** — `qring list` calls from the dashboard no longer generate audit entries (silent mode) and `list` events are filtered from the dashboard feed.

### Changed
- **Increased dashboard font sizes** — Base font bumped from 14px to 16px; all panel text sizes proportionally increased for readability.
- **Header icon** — Replaced inline SVG with the project icon from gh-pages (`icon.png`).
- **README** — Added Quantum Status Dashboard section with CLI usage and flags; added Dashboard to architecture diagram.

## [0.3.0] — 2026-03-21

### Added
- **Quantum Status Dashboard** — `qring status` launches a local browser dashboard with live SSE updates showing health summary, decay timers, superposition states, entanglement graph, active tunnels, audit log, anomaly alerts, and environment detection.
- **MCP `status_dashboard` tool** — AI agents can start the dashboard server and return the URL.
- **MCP Registry support** — `server.json` and `mcpName` field for publishing to `registry.modelcontextprotocol.io`.
- **GitHub issue templates** — bug report and feature request forms.
- **SECURITY.md** — vulnerability disclosure policy.

### Changed
- Fixed shebang (`#!/usr/bin/env node`) now present on both `dist/index.js` and `dist/mcp.js`.
- Corrected `bin` paths in `package.json` per npm standards.

## [0.2.9] — 2026-03-21

### Changed
- Added `mcpName` field to `package.json` for MCP Registry compatibility.
- Fixed `tsup.config.ts` to add shebang to `dist/mcp.js`.

## [0.2.7] — 2026-03-20

### Added
- Initial public release with quantum keyring core, MCP server (20 tools), and CLI.
- Superposition, entanglement, tunneling, teleportation, decay, observer, and agent features.
- GitHub Pages landing site.
- Glama integration with `glama.json` and Dockerfile.
