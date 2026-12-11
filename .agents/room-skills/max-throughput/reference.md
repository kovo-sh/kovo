# Max-Throughput — Compute Pool, Feeder & Saturation Reference

On-demand reference for [`max-throughput/SKILL.md`](SKILL.md). Contains the workload routing matrix,
`pool-scheduler.mjs` placement/reserves/backpressure contract, transport security invariants, the 5 standing
velocity primitives, and the 4-Track Cluster Saturation details.

## 1. Multi-Node Compute Pool Topology & Workload Routing

Registry: `KOVO_COMPUTE_POOL` (JSON/comma list) → `~/.config/kovo/compute-pool.json` → 4-node default (`local` +
`kovo-worker-1..3`, `scripts/lib/pool-profiles.mjs`). See [`pool-onboarding/SKILL.md`](../../skills/pool-onboarding/SKILL.md)
for onboarding new nodes and credential custody. Remote nodes use Tailscale SSH with `BatchMode=yes`.
`local` is the interactive desktop; `kovo-worker-1..2` are 96-core `/dev/kvm`/Docker nodes hosting 4+4 warm-farm
targets (`~/.config/kovo/warm-farm-topology.json`: `appToNode`, `maxStandingContainers`); `kovo-worker-3` hosts
warm-farm apps only when mapped. A node advertises `docker` only when `docker` is on PATH and its socket is writable.

| Profile                                               | Runs on                                                                | Examples                                                                                                                                                                                      |
| :---------------------------------------------------- | :--------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Heavy containers / VMs / browsers                     | Remote pool                                                            | `foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms`, Docker BuildKit builds, Layer 2 smoke, `release-smoke-vm.sh`, Playwright UI E2E, `kovo-bench`, warm OSS + clean-twin farms |
| Heavy test / fuzz / mutation compute                  | Remote pool                                                            | `scripts/worker-gate.sh` during bursts, 100k-case kernel property fuzzing, ablation sweeps                                                                                                    |
| Overflow coding / Red-Blue / bug-hunt fleet           | Highest-headroom node (Claude only; `coding-worker` requires `claude`) | git-bundle sync + `run-batch.mjs` on remote; branches pull back as bundles and merge locally via `merge-queue-daemon.mjs` / `merge-stream.sh`                                                 |
| Codex (`sol`, `sol-fast`, `sol-6`, `sol-61`, `astra`) | Local only (auto-pinned even under `--pool auto\|remote`)              | Daybreak Blue hardware-key attestation requires local auth; `~/.codex/auth.json` is never placed on remote workers (mixed `--dag --pool remote` splits Codex into a sibling local plan)       |
| Continuous Shadow-CI Sentinel **(planned)**           | One remote node, always on                                             | Post-push slow checks (Layer 1+2, `$0` cassettes, held-out suites); silent on green, alert on regressions                                                                                     |
| Coordinator reasoning, merges, `main` ref updates     | Local only                                                             | `refs/notes/merge-gate` and main-ref guard live strictly on the operator host                                                                                                                 |

Transport wrapper: `foundry/scripts/remote-lab-exec.sh --host <alias>` (`--check`, `--sync-repo`, `--run-oss`,
`--run-bench`, `--dry-run`). Extend it rather than writing parallel SSH paths.

### `scripts/pool-scheduler.mjs` Placement, Reserves & Backpressure

- **Pre-flight:** `node scripts/pool-scheduler.mjs status` (`--json`); one-off pick: `pick --job <kind>` (exits `3` on `wait`).
- **Batches (`run-batch.mjs --pool auto`):** computes effective headroom = `min(free CPU, free RAM)` minus live `load1` and predicted cost of in-flight jobs. Job kinds (`--job-kind` / per-job `kind`): `coding-worker`, `merge-gate` / `worker-gate`, `tsc`, `docker-build`, `bench-scan`, `warm-farm`, `kvm-cert`, `generic`. Flags: `--pool local` | `remote` | `auto`.
- **Reserves:** `local` keeps **40% cores + 16 GiB** for interactive desktop; headless nodes keep **15% + 6 GiB** (up to 85% utilization).
- **Backpressure:** `<15%` headroom or no fit → `POOL_WAIT` (re-probes every `--pool-poll-sec`); idle batch runs 1 job (`POOL_FLOOR`) to avoid thrashing; missing capability / all offline exits `69`. Offline nodes drop out non-fatally (hygiene Playbook F flags them nightly).
- **Remote placement contract:** only `--jobs-file` entries with `remoteCmd` land remotely; `run-batch` runs `remoteCmd` locally with `KOVO_POOL_NODE`, `KOVO_POOL_HOST`, `KOVO_POOL_REMOTE`, `KOVO_POOL_JOB_KIND` set (`remoteCmd` owns transport).
- **Cluster bar (`parallel-pulse.sh --json` `cluster`):** `jobsByNode`, `headlessSkew` (`(max − min) / max`), `queueWaitMs` p50/p95, `containersByNode`, PSI (from `pool-leases.json` + `pool-events.jsonl`). On `ACTION CLUSTER_SKEW` / `CLUSTER_QUEUE_WAIT` / `CONTAINERS_OVER_CAP` / `CONTAINERS_UNCAPPED` / `UNLEASED_PLACEMENTS`, fix routing — never add a static cap.

### Transport & Security Invariant (non-negotiable)

- **Code in:** committed `HEAD` only via `git bundle` streamed over SSH stdin (no remote git credentials; untracked/ignored/secret files never leave host). GitHub auth stays strictly local (`gh auth login` keyring helper `'!gh auth git-credential'`; legacy `~/.config/guardian-git/github.pat`, app vault `$KOVO_DATA_DIR/credentials/github.pat`, opt-in `~/.config/kovo-fixtures/github.pat`, and coordinator source keys in `~/.config/guardian-fixtures/` are never pushed — `scripts/kovo-pool-sync.mjs` structurally refuses `*.pat`, `github*`, and `~/.config/guardian-git`).
- **Credentials in:** derived runtime provider keys (`$KOVO_DATA_DIR/credentials/<profile-id>`) sync via `scripts/kovo-pool-sync.mjs --with-creds` (base64 over SSH stdin into `0600` files) or ephemeral `0600` files in `0700` `mktemp` dirs wiped by `trap … EXIT` (never in argv, env, logs, repos, or local shell vars; print profile names only). `~/.codex/auth.json` never leaves `local`.
- **Results out:** commits (as bundles) + secret-free JSON/SQLite (`scorecard.json`, `report.json`, `findings.json`, `kovo.sqlite`) into a `0700` dir outside git working trees. Strict host-alias validation (`ssh … -- <host>`).

## 2. The 5 Standing Velocity Primitives (Continuous AIMD Feeder)

1. **Persistent on-disk queue on EVERY wakeup / post-compaction turn:** `~/.config/kovo/recall-queue.md` + `node scripts/recall-feeder.mjs status`. Compaction never resets the queue.
2. **`$0` 5-second auto-forensics after every live probe:** `node scripts/wave-forensics-summary.mjs --runs-dir <dir>` over persisted `kovo.sqlite` (`top_rejected_attempts` tuples — never raw logs).
3. **Rolling per-app verification on merge:** replay app's `$0` 3s cassette (`scripts/warm-farm-cassette-replay.mjs`) → 5-min single-app live micro-probe (`scripts/rolling-app-probe.mjs`) right after merge; save full multi-app waves for milestone certs.
4. **Rolling `merge-batch.mjs` sweeps:** batch 3–5 non-kernel branches into one ~60s gate (`node scripts/merge-batch.mjs <b1> … <b5> --remote-gate auto`, `O(log N)` bisect on FAIL).
5. **R3-05 optimistic post-merge kernel review:** merge micro-scoped kernel PR (`<= 250–300` LOC pure core) on `Post-review: pending <review-id>` and immediately background `scripts/kernel-redblue-loop.mjs` to close within 24h ([`.agents/rules/r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md)).

## 3. Autonomous Opus Bug-Hunt & Forensics Factory

- **3-angle research audits in parallel (`--mode research` Opus):** (a) wiring/flags/dual paths, (b) auth/canary/FactGraph plumbing, (c) prompts/reject-hints/runtime↔prompt drift → structural summaries (`file:line`, mechanism class, lease split).
- **Forensics miners in parallel:** Opus workers query persisted `kovo.sqlite` for `top_rejected_attempts` tuples (`{ tool, oracle, method, pathTemplate, opId, failedStage, reasonCode, count }`) via structured `node -e` — zero raw bodies, logs, or probe strings.
- **Convert, don't patch:** every mined cluster becomes a class-level host capability fix + clean-twin `0.0%` FP guard + `<5s` class guard on its own disjoint stream.

## 4. Anti-Debt Wave Execution Details

1. **Owners in first manifest:** every Seam-Edge row's _Owning Stream_ is a `stream` in `kovo-dispatch.mjs --dag` (`promptFile` names owned Edge IDs, live-trace counter `> 0`, and legacy paths deleted).
2. **Batch-merge, never serial:** `node scripts/merge-batch.mjs <b1> <b2> … --base agents/<wave>-int --remote-gate auto` (omit `--base` for `main`; pass `--hold` / per-job `"hold": true` when dispatching staged int-branch waves that should not auto-merge straight to `main`).
3. **Certify & audit in parallel:** once int tree is green, launch live-trace loopback + `verify-flip-gates.sh` Layer 1/2 on `kovo-worker-1` **simultaneously** with the ~3m 4-lens seam-audit batch (2 `opus` + 2 `fable`, `--mode research`).
4. **Land and delete in one merge:** merge int branch ON to `main` via `merge-batch.mjs` with all legacy paths deleted.

## 5. 4-Track Cluster Saturation

| Lane                               | Runs                                                            | Gate (all `$0`)                                                                                                     |
| :--------------------------------- | :-------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------ |
| 1. Orthogonal coding               | up to **3** disjoint coding councils (strict file leases)       | `next-council-gate.mjs`: `codingCouncils < 3`                                                                       |
| 2. Always-warm deliberation        | up to **2** read-only councils (`--pool remote`, stdout-direct) | `deliberatingCouncils < 2`, headless headroom `>= 50%`, weekly Claude quota `< 60%` consumed (`claude_quota_guard`) |
| 3. Idle-Docker shadow verification | `$0` `--no-llm` + 6 clean-twin shadow sweep                     | `0` active ephemeral containers on node and `> 10` non-test commits since last sweep stamp                          |
| 4. Continuous QA                   | merge gates, kernel post-review, bug-hunt                       | existing feeder / pulse rules                                                                                       |

- **Approval boundary:** auto-run `$0` / read-only work silently (Lanes 2–3, gate re-runs); keep 1-tap `<pino-action>` before any new coding DAG (Lane 1), kernel diff, release cut, or live Flash spend.
- **`ACTION CLUSTER_UNDERUTILIZED`** (`parallel-pulse.sh`: headless nodes `>= 60%` free, `< 6` jobs, idle Docker) → start Lane 3 shadow sweep on idle Docker nodes + `node scripts/next-council-gate.mjs --json` to fill Lane 2 (never auto-start a coding DAG from this alert alone).
