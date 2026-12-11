---
name: pool-onboarding
description: >-
  Internal fleet and workstation onboarding runbook for Kovo: Coordinator / Dev Workstation
  (`local`) vs Headless Compute Worker (`kovo-worker-N`) setup (`scripts/pool-join.sh`,
  `scripts/kovo-pool-sync.mjs --check --with-creds --with-image`,
  `scripts/sync-warm-farm.sh --browser-parity --preflight`), mode-0600 credential custody matrix,
  Codex local-only policy (hardware-key attestation and `AUTH_MISSING` vs `exit=42` safety stops),
  and the fleet failure-mode ledger.
---

# Pool & Workstation Onboarding

Use this skill when enrolling a new headless compute worker (`kovo-worker-N`), bootstrapping a
coordinator / developer workstation (`local`), auditing fleet drift, or reconciling credential
custody and CLI placement rules. Public-safe contributor setup stays in `docs/` (including
`docs/DOCKER.md`); this playbook owns internal Tailscale fleet operations.

## 1. Role Comparison: Coordinator (`local`) vs Headless Worker (`kovo-worker-N`)

| Surface                   | Coordinator / Dev Workstation (`local`)                                                                 | Headless Compute Worker (`kovo-worker-N`)                                                              |
| ------------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| **Git checkouts**         | Full R/W checkouts (`~/guardian`, `~/foundry`, `~/dev-aux`); sole merge and `git push origin main` host | Fast-forward git-bundle mirrors under `~/guardian-lab/{repo,foundry}` (`0700`); never pushes           |
| **GitHub auth**           | Required locally (`gh auth login` keyring helper `'!gh auth git-credential'`)                           | **Prohibited** (`scripts/kovo-pool-sync.mjs` refuses `*.pat`, `github*`, and `~/.config/guardian-git`) |
| **Provider keys & DB**    | Source keys (`0600`) + authoritative `$KOVO_DATA_DIR/kovo.sqlite` (`scripts/configure-model-pool.ts`)   | Mirrored from coordinator via `kovo-pool-sync.mjs --with-creds`; per-node `.pin` ledgers stay local    |
| **Held-out salt**         | `~/.config/guardian-bench/heldout.salt` (`0600`, 48 hex chars → `KOVO_RB_HELDOUT_SALT`)                 | Local-only (not distributed by pool sync; held-out seeds `>=1,000,000` stay local unless provisioned)  |
| **Pool registries**       | `~/.config/kovo/compute-pool.json` (`0600`) & `~/.config/kovo/warm-farm-topology.json`                  | Coordinator-managed (never create a stale `~/.config/kovo/pool.json` that shadows `compute-pool.json`) |
| **Node & dev-safety**     | Node `>=24.13.1`, npm, `~/.npmrc`, `~/.config/uv/uv.toml`, `sandbox-dev` (`bwrap`)                      | Same, and reachable on non-interactive SSH PATH (`~/.local/bin`, `~/.local/share/mise/shims`)          |
| **Docker & worker image** | Rootful Docker `>=26.0`, user in `docker` group, `kovo-worker:v4` matching `HEAD:worker`                | Required; `/var/run/docker.sock` must be directly writable in non-interactive SSH (no `newgrp`)        |
| **KVM / QEMU**            | Needed only for local `scripts/release-smoke-vm.sh`                                                     | Needed for `kvm-cert` / OSS VMs: `/dev/kvm` R/W (`kvm` group) + `qemu-system-x86_64` + `qemu-img`      |
| **Playwright shell**      | Pinned `@playwright/test` `chromium_headless_shell-<rev>` under `~/.cache/ms-playwright/`               | Exact revision parity via `scripts/sync-warm-farm.sh --browser-parity --preflight`                     |
| **Coding CLIs**           | `claude` (`/login`), **`codex` (local-only, hardware-key auth)**, `opencode`                            | `claude` (interactive `/login` per node); **NO Codex** (local-only); `opencode` optional               |
| **Systemd user slices**   | `loginctl enable-linger`, `systemd-run --user` (desktop caps: 48G workers / 24G gates)                  | `loginctl enable-linger`, `systemd-run --user` (headless caps: 56G workers / 48G gates)                |
| **SSH / network**         | Tailscale + `~/.ssh/config` `Host` blocks (`User <name>`; never pass `user@` to `pool-join.sh`)         | Tailscale joined, passwordless key (`BatchMode=yes`), SFTP subsystem enabled                           |

## 2. Track A — Headless Worker Onboarding (`kovo-worker-N`)

### Phase 0 — One-Time Root & OS Prerequisites (interactive `ssh -t <new-host>`)

1. **Host floors:** Linux `x86_64` matching coordinator (cgroup v2, systemd, NTP); `>=64 GiB` RAM
   recommended (unlocks 18G per-worker cap vs 12G); `>=100 GiB` free on both `$HOME` and
   `/var/lib/docker`.
2. **Packages, groups, and linger** (Arch/Omarchy example; adapt for Debian/Ubuntu):
   ```bash
   sudo pacman -S --needed docker docker-compose qemu-full rsync jq bubblewrap git openssh
   sudo systemctl enable --now docker
   sudo usermod -aG docker,kvm "$USER"
   sudo loginctl enable-linger "$USER"
   ```
   Log out completely (or reboot) so non-interactive SSH sessions inherit `docker` and `kvm` groups.
   On Ubuntu 24.04, apply the AppArmor unprivileged-userns note in `docs/DOCKER.md` if needed.
3. **Tailscale & Coordinator SSH alias:** Join Tailscale (`sudo tailscale up`), copy SSH key, add a
   `Host kovo-worker-<N>` block with `User <remote-user>` in coordinator `~/.ssh/config`
   (`scripts/pool-join.sh` forbids `user@` in `<ssh-target>`), and verify from coordinator:
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 kovo-worker-<N> \
     'id -nG; test -w /var/run/docker.sock && echo DOCKER_OK; test -r /dev/kvm -a -w /dev/kvm && echo KVM_OK; command -v qemu-system-x86_64 rsync jq; systemd-run --user --scope -q true && echo SYSTEMD_OK'
   ```

### Phase 1 — User Toolchain, Dev-Safety & Claude Auth (on the worker)

1. **Toolchain on non-login PATH:** Install Node `>=24.13.1` and `uv` via `mise` or system packages
   so `node`, `npm`, `git`, `claude`, and `uv` resolve in `~/.local/bin` or
   `~/.local/share/mise/shims` (`REMOTE_PATH_PREFIX`). Do **not** rely on `nvm`/`fnm`/`volta` alone.
2. **Supply-chain dev-safety guards (required before `npm ci`):**
   - `~/.npmrc` (`0644`): `ignore-scripts=true` and `min-release-age=7`
   - `~/.config/uv/uv.toml` (`0644`): `exclude-newer = "7 days"`
   - `~/.local/bin/sandbox-dev` (`bwrap` wrapper from `~/dev-aux/dev-safety/`)
3. **Claude Code auth (interactive once per node):**
   ```bash
   ssh -t kovo-worker-<N> 'claude'   # complete /login interactively
   ssh -o BatchMode=yes kovo-worker-<N> \
     'PATH="$HOME/.local/bin:$HOME/.local/share/mise/shims:$PATH" claude -p "reply OK" --no-session-persistence --output-format text'
   ```
   Confirm a clean text reply (not `Not logged in · Please run /login`).
4. **Codex policy:** Do **not** install or copy `~/.codex/auth.json` onto worker nodes (see §5).
5. **Playwright OS deps (minimal Linux only):** Run
   `npx playwright install-deps chromium-headless-shell` once if Chromium shared libraries are absent.

### Phase 2 — Coordinator-Driven Enrollment & Sync (from `~/guardian` on `local`)

```bash
# 1. Dry-run, then enroll repos, deps, kovo-worker:v4, and compute-pool.json
#    (pass --with-creds when supported by pool-join.sh, and --targets <csv> for warm-farm apps)
bash scripts/pool-join.sh kovo-worker-<N> --dry-run
bash scripts/pool-join.sh kovo-worker-<N> [--with-creds] [--targets <csv>]

# 2. Verify and sync model-pool SQLite DB, derived credentials, and worker image
node scripts/kovo-pool-sync.mjs --nodes kovo-worker-<N> --check --with-creds --with-image
node scripts/kovo-pool-sync.mjs --nodes kovo-worker-<N> --with-creds --with-image

# 3. Sync pinned Playwright chromium_headless_shell and run full capability preflight (umask 0077)
bash scripts/sync-warm-farm.sh --host kovo-worker-<N> --browser-parity --preflight
```

- Confirm remote `git -C ~/guardian-lab/repo symbolic-ref HEAD` is `refs/heads/main` (not `master`),
  ensure `~/.config/kovo/pool.json` does not shadow `compute-pool.json`, and map the node in
  `~/.config/kovo/warm-farm-topology.json` if it hosts warm-farm apps.
- If the node runs Foundry arena races (`~/foundry/scripts/arena-cluster-race.mjs`), install
  `~/guardian-lab/foundry` deps (`npm ci --ignore-scripts`) and ensure `--remote-guardian-dir`
  targets `~/guardian-lab/repo` (`--remote-foundry-dir ~/guardian-lab/foundry`).

### Phase 3 — Verification Gate (All Must Pass Before Traffic)

1. `node scripts/pool-scheduler.mjs status` — node is online (headless) with expected cores, RAM,
   disk, and capabilities (`claude,docker[,kvm]`).
2. `bash scripts/sync-warm-farm.sh --host kovo-worker-<N> --browser-parity --preflight` — reports
   `BROWSER_OK`/`BROWSER_SYNCED` and `PREFLIGHT_OK` under hostile `umask 0077`.
3. `node scripts/kovo-pool-sync.mjs --nodes kovo-worker-<N> --check --with-creds --with-image` —
   zero drift across guardian SHA, foundry SHA, `kovo-worker:v4` `source_hash`, and credentials.
4. Run a tiny read-only Claude Opus `--mode research` smoke via `scripts/kovo-dispatch.mjs` targeting
   the node and verify `exit=0` and `mem_cap!=off`.

## 3. Track B — Coordinator / Developer Workstation Onboarding (`local`)

`scripts/pool-join.sh` explicitly rejects `local`; bootstrap a coordinator workstation directly:

1. **OS tools & groups:** Install Git, Node `>=24.13.1`, npm, Docker Engine `>=26.0` + `docker compose`,
   `jq`, `rg`, `rsync`, `bwrap`, `gh`, Tailscale, and (for release/KVM smoke) `qemu-system-x86_64`,
   `qemu-img`, `xorriso`/`cloud-localds`. Join `docker` + `kvm` groups, enable `docker.service` and
   `loginctl enable-linger "$USER"`, and re-login (Ubuntu 24.04: see AppArmor note in `docs/DOCKER.md`).
2. **Dev-safety before first `npm ci`:** Clone `~/dev-aux` and symlink `~/.npmrc`,
   `~/.config/uv/uv.toml`, and `~/.local/bin/sandbox-dev` from `~/dev-aux/dev-safety/`.
3. **Repos, deps, image & browser:** Authenticate `gh auth login` (verify
   `git -c credential.helper='!gh auth git-credential' ls-remote origin`), clone `~/guardian` and
   `~/foundry`, then run:
   ```bash
   sandbox-dev npm ci
   npm run worker:install
   bash scripts/worker-source-hash.sh --tag kovo-worker:v4   # or npm run worker:build
   npx playwright install chromium-headless-shell
   ```
4. **Credentials & model pool:** Provision local `0600` provider keys (see §4) and verify SQLite:
   ```bash
   KOVO_DATA_DIR="$HOME/guardian-data" npx tsx scripts/configure-model-pool.ts --verify
   ```
5. **Local agent CLIs:**
   - `claude`: run `/login`; verify no stale `ANTHROPIC_BASE_URL` lingers in shell rc files.
   - `codex` (**local-only**): run `codex login` with hardware key; do **not** hardcode
     `daybreak = true` globally in `~/.codex/config.toml` (dispatch passes per-tier flags).
   - `opencode`: install for Tier 5 fallback (`opencode-go/deepseek-v4.1-flash`).
6. **Verification gate:**
   ```bash
   node scripts/preflight-node-capabilities.ts --json
   node scripts/preflight-provider-canary.mjs
   node scripts/pool-scheduler.mjs status
   ```

### Host-Migration Cutover Checklist (AGY-MEM-GUARD)

When migrating an active coordinator or workstation (`~/.gemini/antigravity-cli/brain/`) to a new
host, quiesce the source host before the final transfer. Live `@pino` `AGY-MEM-GUARD` forensics
traced dangling parent conversation references on a migrated host (not a runtime deleter) to a
running `agy` process on the old host spawning 3 sub-agent conversations in a 7-minute window after
the bulk copy (`17:33–17:34Z` copy vs `17:40–17:41Z` spawn).

- **Quiesce before the final copy:** Stop all live `agy` / Pino sessions on the source host before
  the final `rsync`/`tar` of `~/.gemini/antigravity-cli/brain/` (or run a final quiesced
  `rsync --delete` after shutdown) so no sub-agent conversation stores are created after the copy
  cutoff.
- **Verify no live `agy` processes hold brain/log FDs:** Confirm no live `agy` PID remains running
  or holds open brain/log file descriptors on the source host before cutting over (`pgrep -af agy`).
- **Exclude transient state & verify sub-agent stores on destination:** Exclude transient
  lock/socket/PID state during transfer, and confirm parent transcript sub-agent IDs exist under
  `~/.gemini/antigravity-cli/brain/<subagent-id>` before resuming long-lived coordinator
  conversations.

## 4. Credential Custody Matrix

Every secret file stays **outside the repo**, mode `0600` inside a `0700` directory (regular files,
never symlinks), and is **never printed, logged, passed in argv/env, or committed**.

| Credential / Secret                     | Canonical Path (Portable `$HOME`/`~`)                                                                                                                                | Custody & Sync Policy                                                                                                                                                                                                                             |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Coordinator Git push auth**           | `gh auth login` keyring (`'!gh auth git-credential'`)                                                                                                                | **Local only.** Used for `git push origin main` and `gh` CLI. Never synced to workers.                                                                                                                                                            |
| **Legacy GitHub PAT (helper)**          | `~/.config/guardian-git/github.pat`                                                                                                                                  | **Local only** (credential helper only). Structurally refused by `kovo-pool-sync.mjs` along with any `*.pat` or `github*` file.                                                                                                                   |
| **Kovo app GitHub vault / fixture PAT** | `$KOVO_DATA_DIR/credentials/github.pat` (vault); `~/.config/kovo-fixtures/github.pat` (opt-in legacy fixture)                                                        | **Local only** (`src/server/github-auth.ts`). Fixture fallback requires `KOVO_ALLOW_FIXTURE_GITHUB_PAT=1` (override `KOVO_GITHUB_FIXTURE_PAT_PATH`). Never synced to workers.                                                                     |
| **Provider source keys**                | `~/.config/guardian-fixtures/{morph.key,opencode-go.key}` (legacy `openrouter.key` for `release-smoke-vm.sh`); Vercel `--vercel-key-file`                            | **Local only.** Consumed by `scripts/configure-model-pool.ts` to populate `$KOVO_DATA_DIR/credentials/`.                                                                                                                                          |
| **Derived runtime provider creds**      | `$KOVO_DATA_DIR/credentials/<profile-id>` + `$KOVO_DATA_DIR/kovo.sqlite` (`KOVO_DATA_DIR="$HOME/guardian-data"`)                                                     | Synced coordinator → workers **only** via `scripts/kovo-pool-sync.mjs --with-creds` (key-free digest check first; drifted keys base64-streamed over SSH stdin into `0600` files). Node-local `.pin` ledgers and HMAC keys never leave their host. |
| **Held-out bench salt**                 | `~/.config/guardian-bench/heldout.salt` (48 hex chars → `KOVO_RB_HELDOUT_SALT`)                                                                                      | **Local only** (seeds `>=1,000,000`). Not distributed by pool tooling.                                                                                                                                                                            |
| **Coding CLI sessions**                 | `~/.claude/` (per-node); `~/.codex/auth.json` (local-only)                                                                                                           | `claude` authenticated interactively per node; `~/.codex/auth.json` **never** copied to workers.                                                                                                                                                  |
| **Cyber Claude proxy env**              | `~/.config/kovo/anthropic-cyber.env` (`0600`; same `ANTHROPIC_BASE_URL` as `~/.config/kovo/anthropic-env.sh`, `ANTHROPIC_API_KEY`, optional `KOVO_CYBER_OPUS_MODEL`) | Synced coordinator → `kovo-worker-N` via `scripts/kovo-pool-sync.mjs --with-creds`; sourced **ONLY** for `--model opus-cyber` / `--model fable-cyber`, never printed, logged, or committed.                                                       |

## 5. Codex Local-Only Policy & `AUTH_MISSING` vs Safety Stops

- **Why `~/.codex/auth.json` is never placed on remote workers:** OpenAI Daybreak Blue enforces
  hardware-key session attestation (`turn.failed: "...not authenticated with one of your authorized
  hardware keys"`), which cannot be satisfied headlessly on remote workers, and copying a single
  `auth.json` across nodes risks OAuth refresh-token rotation/invalidation races. Remove any leftover
  `~/.codex/auth.json` files from `kovo-worker-*`.
- **Automatic local pin (`scripts/lib/dispatch-codex.mjs`, `scripts/kovo-dispatch.mjs`):** Every Codex
  model (`sol`, `sol-fast`, `sol-6`, `sol-61`, `astra`) is pinned to `local` via `codexLocalPin`, even
  under `--pool auto` or `--pool remote`. A mixed `--dag --pool remote` splits Codex jobs into a
  sibling `local` plan while Claude jobs remain on remote workers.
- **`AUTH_MISSING` vs `exit=42` safety stop:**
  - Unauthenticated `claude` on a worker prints `Not logged in · Please run /login` as `<synthetic>`.
    This is an **`AUTH_MISSING`** operator login failure — **not** a model safety refusal. Never
    treat it as an `exit=42` safety stop or escalate it to Gemini Neon; fix `/login` on that node.
  - Codex Daybreak Blue hardware-key failures (`codex-turn-failed` / `hardware_key_gate`) are local
    hardware-key attestation gates — re-authenticate interactively on `local` rather than treating
    them as content-safety blocks.

## 6. Fleet Failure-Mode Ledger

| Failure Mode                                            | Symptom / Error Signature                                                                                           | Root Cause                                                                                                                                                                      | Prevention / Fix                                                                                                                                                                     |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **`master` vs `main` branch drift**                     | Remote worktree stranded behind `main` after sync                                                                   | `git init -q` without `-b "$REF"` creates `master` while sync updates `refs/heads/main`                                                                                         | Initialize with `git init -q -b "$REF"` and verify `symbolic-ref HEAD == refs/heads/main`                                                                                            |
| **Missing `REMOTE_PATH_PREFIX`**                        | `which: no claude` or system `node` instead of `mise` over SSH                                                      | Non-login SSH inherits bare `/usr/local/bin:/usr/bin:/bin`                                                                                                                      | Install in `~/.local/bin` or `~/.local/share/mise/shims` and prepend `REMOTE_PATH_PREFIX` in remote commands                                                                         |
| **Claude `AUTH_MISSING` misrouted as `exit=42`**        | `<synthetic>` `Not logged in · Please run /login` escalates to Neon; or `ENOTFOUND` from stale `ANTHROPIC_BASE_URL` | Presence-only `command -v claude` probe does not check `/login` auth                                                                                                            | Run non-interactive `claude -p "reply OK"` smoke during onboarding; clear stale `ANTHROPIC_BASE_URL`; keep `AUTH_MISSING` separate from safety stops                                 |
| **Playwright `chromium_headless_shell` skew**           | `BrowserLaunchUnavailableError`, `browserExchanges=0`, `wire-index.jsonl=0`                                         | Worker missing `~/.cache/ms-playwright/chromium_headless_shell-<rev>` matching `package.json`                                                                                   | Run `bash scripts/sync-warm-farm.sh --host <node> --browser-parity --preflight`                                                                                                      |
| **Host `umask 0077` → `/kovo-shared` `EACCES`**         | Container UID `10001` hits hundreds of `EACCES` reads on `/kovo-shared` or `/kovo-scratch`                          | Host creates files `0600` under `umask 0077` without explicit `chmod`                                                                                                           | Run `node scripts/preflight-node-capabilities.ts --json` (or `--preflight`) under `umask 0077` and enforce explicit `chmod` on shared artifacts                                      |
| **`32K` `context_window` SQLite DB drift**              | Hundreds of `checkpointAndReset()` calls per run on remote workers                                                  | `model_profiles.context_window` stuck at `NULL` (32K floor); `kovo-pool-sync.mjs` `MIRRORED_ROW_FIELDS` must mirror `context_window`, `max_tokens`, `thinking_level`, and costs | Verify non-null `context_window` on coordinator (`configure-model-pool.ts --verify`) and remote DB after `kovo-pool-sync.mjs --with-creds`                                           |
| **Dual registry & `worker-memcap` role cap**            | `kovo-worker-4+` skipped by warm-farm sync and capped at desktop limits (48G/24G instead of 56G/48G)                | `pool-join.sh` writes `compute-pool.json` only; hardcoded `DEFAULT_POOL` in `worker-memcap.mjs` / `warm-farm-topology.mjs`; stale `pool.json` shadows `compute-pool.json`       | Keep `compute-pool.json` as single registry (remove `pool.json`), update `warm-farm-topology.json`, and resolve role from `loadPoolConfig()`                                         |
| **`/dev/kvm` R/W + `qemu-system-x86_64` & Docker skew** | KVM jobs fail on nodes advertising `kvm`; `kovo-worker:v4` `source_hash=unknown`; `newgrp docker` fails             | Presence-only `[ -e /dev/kvm ]` skips R/W + `qemu-system-x86_64`; missing `docker`/`kvm` groups; unbuilt worker image                                                           | Require `test -r /dev/kvm -a -w /dev/kvm && command -v qemu-system-x86_64`, re-login after `usermod -aG docker,kvm`, sync `--with-image`                                             |
| **Systemd linger, 12G OOM, dev-safety & paths**         | `mem_cap=off`, `status=oom exit=137`, `npm ci` runs scripts, hardcoded `/home/<user>` breaks                        | Missing `loginctl enable-linger`, `<64 GiB` RAM 12G cap, missing `~/.npmrc`/`uv.toml`/`sandbox-dev`, wrong `~/foundry/scripts/arena-cluster-race.mjs` remote dir                | Enable linger, use `>=64 GiB` (18G cap) or `KOVO_WORKER_MEM_MAX=32G` (`dispatch-worker.mjs --mem-tier heavy`), install dev-safety files, use `$HOME`/`~`, pass `~/guardian-lab/repo` |
