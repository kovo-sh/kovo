---
name: pool-onboarding
description: >-
  Internal fleet/workstation onboarding runbook: coordinator (`local`) vs headless worker (`kovo-worker-N`) setup via `scripts/pool-join.sh`, credential custody matrix, Codex attested-node policy (`AUTH_MISSING` vs `exit=42`), and the fleet failure-mode ledger.
---

# Pool & Workstation Onboarding

Use this skill when enrolling a new headless compute worker (`kovo-worker-N`), bootstrapping a
coordinator / developer workstation (`local`), auditing fleet drift, or reconciling credential
custody and CLI placement rules. Public-safe contributor setup stays in `docs/` (including
`docs/DOCKER.md`); this playbook owns internal Tailscale fleet operations.

## 1. Role Comparison: Coordinator (`local`) vs Headless Worker (`kovo-worker-N`)

| Surface                   | Coordinator / Dev Workstation (`local`)                                                                                                                               | Headless Compute Worker (`kovo-worker-N`)                                                                                           |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| **Git checkouts**         | Full R/W checkouts (`~/guardian`, `~/foundry`, `~/dev-aux`); sole merge and `git push origin main` host                                                               | Fast-forward git-bundle mirrors under `~/guardian-lab/{repo,foundry}` (`0700`); never pushes                                        |
| **GitHub auth**           | Required locally (`gh auth login` keyring helper `'!gh auth git-credential'`)                                                                                         | **Prohibited** (`scripts/kovo-pool-sync.mjs` refuses `*.pat`, `github*`, and `~/.config/guardian-git`)                              |
| **Provider keys & DB**    | Source keys (`0600`) + authoritative `$KOVO_DATA_DIR/kovo.sqlite` (`scripts/configure-model-pool.ts`)                                                                 | Mirrored from coordinator via `kovo-pool-sync.mjs --with-creds`; per-node `.pin` ledgers stay local                                 |
| **Pool registries**       | `~/.config/kovo/compute-pool.json` (`0600`) & `~/.config/kovo/warm-farm-topology.json`                                                                                | Coordinator-managed                                                                                                                 |
| **Node & dev-safety**     | Node `>=24.13.1`, npm, `~/.npmrc`, `~/.config/uv/uv.toml`, `sandbox-dev` (`bwrap`)                                                                                    | Same, and reachable on non-interactive SSH PATH (`~/.local/bin`, `~/.local/share/mise/shims`)                                       |
| **Docker & worker image** | Rootful Docker `>=26.0`, user in `docker` group, `kovo-worker:v4` matching `HEAD:worker`                                                                              | Required; `/var/run/docker.sock` must be directly writable in non-interactive SSH (no `newgrp`)                                     |
| **KVM / QEMU**            | Needed only for local `scripts/release-smoke-vm.sh`                                                                                                                   | Needed for `kvm-cert` / OSS VMs: `/dev/kvm` R/W (`kvm` group) + `qemu-system-x86_64` + `qemu-img`                                   |
| **Playwright shell**      | Pinned `@playwright/test` `chromium_headless_shell-<rev>` under `~/.cache/ms-playwright/`                                                                             | Exact revision parity via `scripts/sync-warm-farm.sh --preflight`                                                                   |
| **Coding CLIs**           | `claude` (`/login`), **`codex` (hardware-key auth)**, `opencode`                                                                                                      | `claude` (interactive `/login` per node); **`codex` only on `codexAttested` nodes**, each with its own sign-in; `opencode` optional |
| **Systemd user slices**   | `loginctl enable-linger`, `systemd-run --user` (proportional `kovo.slice` caps: host RAM minus the interactive reserve, `scripts/lib/worker-memcap-proportional.mts`) | `loginctl enable-linger`, `systemd-run --user` (proportional caps: host RAM minus the headless reserve)                             |
| **SSH / network**         | Tailscale + `~/.ssh/config` `Host` blocks (`User <name>`; never pass `user@` to `pool-join.sh`)                                                                       | Tailscale joined, passwordless key (`BatchMode=yes`), SFTP subsystem enabled                                                        |

## 2. Track A — Headless Worker Onboarding (`kovo-worker-N`)

### Phase 0 — One-Time Root & OS Prerequisites (interactive `ssh -t <new-host>`)

1. **Host floors:** Linux `x86_64` matching coordinator (cgroup v2, systemd, NTP); `>=56 GiB` RAM
   recommended (unlocks the 18G per-worker cap vs 12G); `>=100 GiB` free on both `$HOME` and
   `/var/lib/docker`.
2. **Packages, groups, and linger** (Arch/Omarchy example; adapt for Debian/Ubuntu):
   ```bash
   sudo pacman -S --needed docker docker-compose podman qemu-full rsync jq bubblewrap git openssh
   sudo systemctl enable --now docker
   sudo usermod -aG docker,kvm "$USER"
   sudo loginctl enable-linger "$USER"
   ```
   Log out completely (or reboot) so non-interactive SSH sessions inherit `docker` and `kvm` groups.
   On Ubuntu 24.04, apply the AppArmor unprivileged-userns note in `docs/DOCKER.md` if needed.
3. **Tailscale & Coordinator SSH alias:** Join Tailscale (`sudo tailscale up`), copy SSH key, add a
   `Host kovo-worker-<N>` block with `User <remote-user>` in coordinator `~/.ssh/config`
   (`scripts/pool-join.sh` forbids `user@` in `<ssh-target>`); `scripts/pool-join.sh` step 1 then re-probes Docker/KVM/QEMU/linger over BatchMode SSH and prints one combined `REMEDIATE` command for all root-only gaps (a missing system QEMU is only a `WARN`). It also prints one advisory `SANDBOX runtime=<...>` line (rootless Podman, cgroup v2 delegation, user namespaces, subuid/subgid) with one more `REMEDIATE` line for all its gaps, and pool-join step 3 places rootless Podman in `kovo-bench.slice` (`scripts/lib/kovo-bench-slice.sh`), the `SANDBOX-RULE` runtime for benchmark targets.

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
4. **Codex policy:** follow §5 before enabling Codex on a worker.
5. **Playwright OS deps (minimal Linux only):** Run
   `npx playwright install-deps chromium-headless-shell` once if Chromium shared libraries are absent.

### Phase 2 — Coordinator-Driven Enrollment & Sync (from `~/guardian` on `local`)

```bash
bash scripts/pool-join.sh kovo-worker-<N> --dry-run
# enroll: repos, deps, kovo-worker:v4, node-check (browser parity + preflight), creds sync, registration, verify
bash scripts/pool-join.sh kovo-worker-<N> --with-creds [--targets <csv>]
```

- Map the node in `~/.config/kovo/warm-farm-topology.json` if it hosts warm-farm apps.
- If the node runs Foundry arena races (`~/foundry/scripts/arena-cluster-race.mjs`), install
  `~/guardian-lab/foundry` deps (`npm ci --ignore-scripts`) and ensure `--remote-guardian-dir`
  targets `~/guardian-lab/repo` (`--remote-foundry-dir ~/guardian-lab/foundry`).

### Phase 3 — Verification Gate (All Must Pass Before Traffic)

1. `node scripts/pool-scheduler.mjs status` — node is online (headless) with expected cores, RAM,
   disk, and capabilities (`claude,docker[,kvm]`).
2. `bash scripts/sync-warm-farm.sh --host kovo-worker-<N> --preflight` — reports
   `BROWSER_OK`/`BROWSER_SYNCED` and `PREFLIGHT_OK` under hostile `umask 0077`.
3. `node scripts/kovo-pool-sync.mjs --nodes kovo-worker-<N> --check --with-creds --with-image` —
   zero drift across guardian SHA, foundry SHA, `kovo-worker:v4` `source_hash`, and credentials.
4. Run a tiny read-only Claude Opus `--mode research` smoke via `scripts/kovo-dispatch.mjs` targeting
   the node and verify `exit=0` and `mem_cap!=off`.

## 3. Track B — Coordinator / Developer Workstation Onboarding (`local`)

`scripts/pool-join.sh` refuses to enroll `local` (`--name local` is reserved); bootstrap a coordinator workstation directly, and after step 3 run `bash scripts/pool-join.sh --setup-bench-slice` once for the local `kovo.slice` weights and rootless Podman bench slice:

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
   bash scripts/dev-bootstrap.sh --no-provider-canary   # deps, worker deps, pinned browser, kovo-worker:v4, node preflight
   ```
4. **Credentials & model pool:** Provision local `0600` provider keys (see §4), then seed and live-test the model pool:
   ```bash
   KOVO_DATA_DIR="$HOME/guardian-data" npx tsx scripts/configure-model-pool.ts --verify
   ```
5. **Local agent CLIs:**
   - `claude`: run `/login`; verify no stale `ANTHROPIC_BASE_URL` lingers in shell rc files.
   - `codex` (local machine and `codexAttested` nodes, each signed in on that node): run `codex login` with hardware key; do **not** pin `service_tier` in `~/.codex/config.toml` (it applies whenever `--service-tier` is omitted; dispatch passes effort and `daybreak` explicitly).
   - `opencode`: install for Tier 5 fallback (`opencode-go/deepseek-v4.1-flash`).
6. **Verification gate:**
   ```bash
   bash scripts/dev-bootstrap.sh   # finished steps skip; now runs the provider canary
   node scripts/pool-scheduler.mjs status
   ```

### Host-Migration Cutover Checklist

When migrating a coordinator (`~/.gemini/antigravity-cli/brain/`), stop every `agy`/Pino session on the source and confirm `pgrep -af agy` is empty before the final `rsync --delete`; exclude lock/socket/PID files; on the destination, confirm each parent transcript's sub-agent IDs exist under `brain/<subagent-id>` before resuming.

## 4. Credential Custody Matrix

Every secret file stays **outside the repo**, mode `0600` inside a `0700` directory (regular files,
never symlinks), and is **never printed, logged, passed in argv/env, or committed**.

| Credential / Secret                     | Canonical Path (Portable `$HOME`/`~`)                                                                                                                                                                                   | Custody & Sync Policy                                                                                                                                                                                                                             |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Coordinator Git push auth**           | `gh auth login` keyring (`'!gh auth git-credential'`)                                                                                                                                                                   | **Local only.** Used for `git push origin main` and `gh` CLI. Never synced to workers.                                                                                                                                                            |
| **Legacy GitHub PAT (helper)**          | `~/.config/guardian-git/github.pat`                                                                                                                                                                                     | **Local only** (credential helper only). Structurally refused by `kovo-pool-sync.mjs` along with any `*.pat` or `github*` file.                                                                                                                   |
| **Kovo app GitHub vault / fixture PAT** | `$KOVO_DATA_DIR/credentials/github.pat` (vault); `~/.config/kovo-fixtures/github.pat` (opt-in legacy fixture)                                                                                                           | **Local only** (`src/server/github-auth.ts`). Fixture fallback requires `KOVO_ALLOW_FIXTURE_GITHUB_PAT=1` (override `KOVO_GITHUB_FIXTURE_PAT_PATH`). Never synced to workers.                                                                     |
| **Provider source keys**                | `~/.config/guardian-fixtures/{morph.key,opencode-go.key}` (legacy `openrouter.key` for `release-smoke-vm.sh`); Vercel `--vercel-key-file`                                                                               | **Local only.** Consumed by `scripts/configure-model-pool.ts` to populate `$KOVO_DATA_DIR/credentials/`.                                                                                                                                          |
| **Derived runtime provider creds**      | `$KOVO_DATA_DIR/credentials/<profile-id>` + `$KOVO_DATA_DIR/kovo.sqlite` (`KOVO_DATA_DIR="$HOME/guardian-data"`)                                                                                                        | Synced coordinator → workers **only** via `scripts/kovo-pool-sync.mjs --with-creds` (key-free digest check first; drifted keys base64-streamed over SSH stdin into `0600` files). Node-local `.pin` ledgers and HMAC keys never leave their host. |
| **Held-out bench salt**                 | `~/.config/guardian-bench/heldout.salt` (48 hex chars → `KOVO_RB_HELDOUT_SALT`)                                                                                                                                         | **Local only** (seeds `>=1,000,000`). Not distributed by pool tooling.                                                                                                                                                                            |
| **Coding CLI sessions**                 | `~/.claude/` (per-node); `~/.codex/auth.json` (per attested node)                                                                                                                                                       | `claude` authenticated interactively per node; `~/.codex/auth.json` **never** copied between nodes.                                                                                                                                               |
| **Cyber Claude proxy env**              | `~/.config/kovo/anthropic-cyber.env` (canonical root; ignores `KOVO_STATE_DIR`; `0600`; `ANTHROPIC_BASE_URL` + `ANTHROPIC_API_KEY`/`ANTHROPIC_AUTH_TOKEN`; optional `KOVO_CYBER_OPUS56_MODEL`/`KOVO_CYBER_FABLE_MODEL`) | Synced coordinator → `kovo-worker-N` via `scripts/kovo-pool-sync.mjs --with-creds`; sourced **ONLY** for `--model opus-cyber` / `opus-cyber-56` / `fable-cyber`, never printed, logged, or committed.                                             |

## 5. Codex Attested-Node Policy & `AUTH_MISSING` vs Safety Stops

- **Never copy `~/.codex/auth.json` between nodes:** a shared `auth.json` races OAuth refresh, and hardware-key attestation needs an interactive sign-in on each node; remove any copied file from `kovo-worker-*`.
- **Attested placement (`scripts/lib/dispatch-codex.mjs` `placeCodexJob`):** Codex models (`CODEX_MODELS` aliases and `gpt-6.x` passthrough ids) run on `local` whenever it is `codexAttested` and not parked (registry flag; unset = `local` only), even under `--pool auto|remote`; an unattested or parked (`local.disabled: true`) `local` routes them over SSH to attested remote nodes (`splitCodexRemotePlan`), and with none it fails closed (`CODEX_AUTH_MISSING`, or `CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE` when `local` is parked). A node's Codex sign-in never leaves it.
- **`AUTH_MISSING` vs `exit=42` safety stop:**
  - Unauthenticated `claude` on a worker prints `Not logged in · Please run /login` as `<synthetic>`.
    This is an **`AUTH_MISSING`** operator login failure — **not** a model safety refusal. Never
    treat it as an `exit=42` safety stop or reroute it to `opus-cyber` or Gemini Neon; fix `/login` on that node.
  - Codex Daybreak Blue hardware-key failures (`codex-turn-failed` / `hardware_key_gate`) are local
    hardware-key attestation gates — re-authenticate interactively on the node that ran the job rather than treating
    them as content-safety blocks.

## 6. Fleet Failure-Mode Ledger

| Failure Mode                                            | Symptom / Error Signature                                                                               | Root Cause                                                                                                                                                       | Prevention / Fix                                                                                                                                                                             |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Missing `REMOTE_PATH_PREFIX`**                        | `which: no claude` or system `node` instead of `mise` over SSH                                          | Non-login SSH inherits bare `/usr/local/bin:/usr/bin:/bin`                                                                                                       | Install in `~/.local/bin` or `~/.local/share/mise/shims` and prepend `REMOTE_PATH_PREFIX` in remote commands                                                                                 |
| **Claude `AUTH_MISSING` misrouted as `exit=42`**        | `<synthetic>` `Not logged in · Please run /login`, or `ENOTFOUND` from stale `ANTHROPIC_BASE_URL`       | Presence-only `command -v claude` probe skips `/login` auth                                                                                                      | Phase 1 step 3 smoke + Track B `ANTHROPIC_BASE_URL` check; treat per §5                                                                                                                      |
| **Playwright `chromium_headless_shell` skew**           | `BrowserLaunchUnavailableError`, `browserExchanges=0`, `wire-index.jsonl=0`                             | Worker missing `~/.cache/ms-playwright/chromium_headless_shell-<rev>` matching `package.json`                                                                    | Run `bash scripts/sync-warm-farm.sh --host <node> --preflight`                                                                                                                               |
| **Host `umask 0077` → `/kovo-shared` `EACCES`**         | Container UID `10001` hits hundreds of `EACCES` reads on `/kovo-shared` or `/kovo-scratch`              | Host creates files `0600` under `umask 0077` without explicit `chmod`                                                                                            | Run `node scripts/preflight-node-capabilities.ts --json` (or `bash scripts/sync-warm-farm.sh --host <node> --preflight`) under `umask 0077` and enforce explicit `chmod` on shared artifacts |
| **`32K` `context_window` SQLite DB drift**              | Hundreds of `checkpointAndReset()` calls per run on remote workers                                      | Stale low `model_profiles.context_window` row                                                                                                                    | `configure-model-pool.ts --verify` on coordinator, then `kovo-pool-sync.mjs --with-creds`                                                                                                    |
| **`/dev/kvm` R/W + `qemu-system-x86_64` & Docker skew** | KVM jobs fail on nodes advertising `kvm`; `kovo-worker:v4` `source_hash=unknown`; `newgrp docker` fails | Presence-only `[ -e /dev/kvm ]` skips R/W + `qemu-system-x86_64`; missing `docker`/`kvm` groups; unbuilt worker image                                            | Require `test -r /dev/kvm -a -w /dev/kvm && command -v qemu-system-x86_64`, re-login after `usermod -aG docker,kvm`, sync `--with-image`                                                     |
| **Systemd linger, 12G OOM, dev-safety & paths**         | `mem_cap=off`, `status=oom exit=137`, `npm ci` runs scripts, hardcoded `/home/<user>` breaks            | Missing `loginctl enable-linger`, `<56 GiB` RAM 12G cap, missing `~/.npmrc`/`uv.toml`/`sandbox-dev`, wrong `~/foundry/scripts/arena-cluster-race.mjs` remote dir | Enable linger, use `>=56 GiB` (18G cap) or `KOVO_WORKER_MEM_MAX=32G` (`dispatch-worker.mjs --mem-tier heavy`), install dev-safety files, use `$HOME`/`~`, pass `~/guardian-lab/repo`         |
