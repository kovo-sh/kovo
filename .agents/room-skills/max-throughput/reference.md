# Max-Throughput — Compute Pool, Feeder & Saturation Reference

On-demand reference for [`max-throughput/SKILL.md`](SKILL.md).

## 1. Multi-Node Compute Pool Topology & Workload Routing

Registry: `KOVO_COMPUTE_POOL` (JSON/comma list) → `~/.config/kovo/compute-pool.json` → 4-node default (`local` +
`kovo-worker-1..3`, `scripts/lib/pool-profiles.mjs`). See [`pool-onboarding/SKILL.md`](../../skills/pool-onboarding/SKILL.md)
for onboarding new nodes and credential custody. Remote nodes use Tailscale SSH with `BatchMode=yes`.
`local` is the interactive desktop; `kovo-worker-1..3` are headless nodes; warm-farm app homes come from
`~/.config/kovo/warm-farm-topology.json` (unmapped apps are placed dynamically). A node advertises `docker` only when `docker` is on PATH and its socket is writable.

| Profile                                                      | Runs on                                                                                                                                                                                                 | Examples                                                                                                                                                                                        |
| :----------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Heavy containers / VMs / browsers                            | Remote pool                                                                                                                                                                                             | `~/foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms`, Docker BuildKit builds, Layer 2 smoke, `release-smoke-vm.sh`, Playwright UI E2E, `kovo-bench`, warm OSS + clean-twin farms |
| Heavy test / fuzz / mutation compute                         | Remote pool                                                                                                                                                                                             | `scripts/worker-gate.sh` during bursts, 100k-case kernel property fuzzing, ablation sweeps                                                                                                      |
| Overflow coding / independent kernel review / bug-hunt fleet | Highest-headroom node (Claude only; `coding-worker` requires `claude`)                                                                                                                                  | git-bundle sync + `run-batch.mjs` on remote; branches pull back as bundles and land through the coalescing merge train (§2 item 4)                                                              |
| Codex (`sol`, `sol-fast`, `sol-6`, `sol-61`, `astra`)        | `local` when attested and not parked (default, any `--pool`); else a `codexAttested` remote node over SSH; else `CODEX_AUTH_MISSING` (`CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE` when `local` is parked) | each attested node needs its own interactive sign-in; `~/.codex/**` is never synced (`pool-sync-creds` refuses it)                                                                              |
| Coordinator reasoning, merges, `main` ref updates            | Local only                                                                                                                                                                                              | `refs/notes/merge-gate` and main-ref guard live strictly on the operator host                                                                                                                   |

Transport wrapper: `foundry/scripts/remote-lab-exec.sh --host <alias>` (`--check`, `--sync-repo`, `--run-oss`,
`--run-bench`, `--dry-run`). Extend it rather than writing parallel SSH paths.

### `scripts/pool-scheduler.mjs` Placement, Reserves & Backpressure

- **Pre-flight:** `node scripts/pool-scheduler.mjs status` (`--json`); one-off pick: `pick --job <kind>` (exits `3` on `wait`).
- **Batches (`run-batch.mjs --pool auto`):** computes effective headroom = `min(free CPU, free RAM)` minus live CPU load (measured busy cores, floored by weighted `load1`) and predicted cost of in-flight jobs. Job kinds (`--job-kind` / per-job `kind`): `JOB_PROFILES` in `scripts/lib/pool-profiles.mjs` (default `generic`). Flags: `--pool local` | `remote` | `auto`.
- **Reserves:** `local` keeps **40% cores + 16 GiB** for interactive desktop; headless nodes keep **15% + 6 GiB** (up to 85% utilization).
- **Backpressure:** headroom below the job kind's admission floor (`22%` standard, `8%` for `merge-gate`/`worker-gate`/`preflight-review`; `pool-scheduler.mjs pick --min-headroom` overrides) or no fit → `POOL_WAIT` (re-probes every `--pool-poll-sec`); with no live lease on any eligible node, 1 job still starts (`POOL_FLOOR`); missing capability / all offline exits `69`. Offline nodes drop out of placement non-fatally; escalate a verified offline node on first sight ([`proactive-reflexes.md`](../room-manager/rules/proactive-reflexes.md) #22; hygiene Playbook F also checks daily).
- **Remote placement contract:** a job lands remotely via its `remoteCmd` (run locally with `KOVO_POOL_NODE`, `KOVO_POOL_HOST`, `KOVO_POOL_REMOTE`, `KOVO_POOL_JOB_KIND`; it owns transport) or via git-bundle SSH dispatch (`--remote-repo-dir` / `remoteBundle`); other jobs stay local (`LOCAL_DISABLED`, exit `69`, where `local` is parked).
- **Cluster bar (`parallel-pulse.sh --json` `cluster`):** `jobsByNode`, `headlessSkew` (`(max − min) / max`), `queueWaitMs` p50/p95, `containersByNode`, PSI (from `pool-leases.json` + `pool-events.jsonl`). On `ACTION CLUSTER_SKEW` / `CLUSTER_QUEUE_WAIT` / `CONTAINERS_OVER_CAP` / `CONTAINERS_UNCAPPED` / `UNLEASED_PLACEMENTS`, apply the fix the alert line names (`CONTAINERS_UNCAPPED`: set the node's `maxStandingContainers` in `warm-farm-topology.json`); never add a static concurrency cap.

### Transport & Security Invariant (non-negotiable)

- **Code in:** committed `HEAD` only via `git bundle` streamed over SSH stdin (no remote git credentials; untracked/ignored/secret files never leave host). GitHub auth and coordinator source keys stay strictly local ([AGENTS.md](../../../AGENTS.md#environment-safety--credentials)); `scripts/kovo-pool-sync.mjs` structurally refuses `*.pat`, `github*`, and `~/.config/guardian-git`.
- **Credentials in:** derived runtime provider keys (`$KOVO_DATA_DIR/credentials/<profile-id>`) sync via `scripts/kovo-pool-sync.mjs --with-creds` (base64 over SSH stdin into `0600` files) or ephemeral `0600` files in `0700` `mktemp` dirs wiped by `trap … EXIT` (never in argv, env, logs, repos, or local shell vars; print profile names only). `~/.codex/auth.json` is never copied between nodes; each attested node signs in itself.
- **Results out:** commits (as bundles) + secret-free JSON/SQLite (`scorecard.json`, `report.json`, `findings.json`, `kovo.sqlite`) into a `0700` dir outside git working trees. Strict host-alias validation (`ssh … -- <host>`).

## 2. The 5 Standing Velocity Primitives (Continuous AIMD Feeder)

1. **Persistent on-disk queue on EVERY wakeup / post-compaction turn:** `node scripts/recall-feeder.mjs status` (`~/.config/kovo/recall-queue.json`, `KOVO_RECALL_QUEUE_PATH`). Compaction never resets the queue.
2. **`$0` 5-second auto-forensics after every live probe:** `node scripts/wave-forensics-summary.mjs --runs-dir <dir>` over persisted `kovo.sqlite` (`topRejectedAttempts` tuples — never raw logs).
3. **Rolling per-app verification on merge:** `node scripts/rolling-app-probe.mjs --app <a> --mode cassette (--cassette <file> | --runs-dir <dir>)` (`$0` replay), then `--mode live` (~6-min default micro-probe) right after merge; save full multi-app waves for milestone certs.
4. **Coalescing merge train:** implement jobs auto-land via `kovo-dispatch.mjs` → `scripts/lib/merge-train-queue.mjs` (one `merge-batch.mjs` gate per batch, `O(log N)` bisect on FAIL; R3-05 branches partitioned).
5. **R3-05 async post-merge kernel review (default):** per [`r3-05-kernel-review.md` rule 6](../../rules/r3-05-kernel-review.md) (`Post-review: pending <review-id>`; `scripts/post-land-orchestrator.mts` dispatches the review on landing).

## 3. Autonomous Opus Bug-Hunt & Forensics Factory

- **Research audits in parallel (`--mode research` Opus; lens count per [`audit-fanout.md`](../room-manager/rules/audit-fanout.md)), covering at least:** (a) wiring/flags/dual paths, (b) auth/canary/FactGraph plumbing, (c) prompts/reject-hints/runtime↔prompt drift → structural summaries (`file:line`, mechanism class, lease split).
- **Forensics miners in parallel:** Opus workers run `node scripts/wave-forensics-summary.mjs --runs-dir <dir> --json` and read `topRejectedAttempts` (`{ oracle, vulnClass, failedStage, reasonCode, count }`) — zero raw bodies, logs, or probe strings.
- **Convert, don't patch:** every mined cluster becomes a class-level host capability fix + clean-twin `0.0%` FP guard + `<5s` class guard on its own disjoint stream.

## 4. Anti-Debt Wave Execution Details

1. **Owners in first manifest:** every Seam-Edge row's _Owning Stream_ is a `stream` in `kovo-dispatch.mjs --dag` (`promptFile` names owned Edge IDs, live-trace counter `> 0`, and legacy paths deleted).
2. **Land, cut over, certify:** per [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md) and [`parallelism-and-merging.md`](../room-manager/rules/parallelism-and-merging.md) _Atomic kernel + host seam cutovers_.

## 5. 4-Track Cluster Saturation

| Lane                               | Runs                                                            | Gate (all `$0`)                                                                      |
| :--------------------------------- | :-------------------------------------------------------------- | :----------------------------------------------------------------------------------- |
| 1. Orthogonal coding               | up to **3** disjoint coding councils                            | `next-council-gate.mjs`: `codingCouncils < 3`                                        |
| 2. Always-warm deliberation        | up to **2** read-only councils (`--pool remote`, stdout-direct) | `deliberatingCouncils < 2`, headless headroom `>= 25%` (gate `low_cluster_headroom`) |
| 3. Idle-Docker shadow verification | `$0` `--no-llm` + 6 clean-twin shadow sweep                     | `0` active ephemeral containers on node (`CLUSTER_UNDERUTILIZED`)                    |
| 4. Continuous QA                   | merge gates, kernel post-review, bug-hunt                       | existing feeder / pulse rules                                                        |

- **Approval boundary:** auto-run `$0` / read-only work silently (Lanes 2–3, gate re-runs); keep 1-tap `<pino-action>` before any new coding DAG (Lane 1), kernel changes listed in [human-only-decisions.md](../room-manager/rules/human-only-decisions.md) (routine kernel fixes go through R3-05 review without a card), release cut, or live Flash spend outside the active objective ([`proactive-reflexes.md`](../room-manager/rules/proactive-reflexes.md) #14).
- **`ACTION CLUSTER_UNDERUTILIZED`** (`parallel-pulse.sh`: 2+ online headless nodes, all `>= 60%` free, `< 6` jobs, and idle Docker or `0` jobs) → start Lane 3 shadow sweep on idle Docker nodes + `node scripts/next-council-gate.mjs --json` to fill Lane 2 (never auto-start a coding DAG from this alert alone).
