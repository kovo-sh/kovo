---
name: next-council
description: >-
  Use whenever any of the 4 objective council triggers fires (audit structural cluster,
  post-forensics cliff, >= 60% of the active council landed on main, or wordlist/overfit smell), at
  >= 70% Wave-0 completion, after every Exit Gate / 8-app warm-farm certification, on the 4-hourly
  daemon safety-net cron, or when an operator says "run next-council". A `$0` deterministic gate
  (`scripts/next-council-gate.mjs`) plus the 4 objective triggers decide whether to stay 100% silent
  (`YIELD`), quietly refresh stale warm-farm data (`REFRESH_DATA_FIRST`), or auto-seat a read-only
  5-seat `council-plan` + ~2m Step 4b Bitter-Lesson red-team pass without asking permission to
  deliberate — delivering the finished Blueprint, verbatim smoking-gun snippets, and ONE cohesive
  1-tap `<pino-action>` execution card. Never vibe-schedules a council.
---

# Next-Council Skill (Always-On 3-Track Proactive Progress Engine)

Keeps read-only deliberation pipelined in parallel with active coding and verification so
implementation never idles waiting for the next blueprint — and never schedules a council the data
does not justify. Every trigger is an objective threshold; never ask permission to deliberate when
a trigger fires inside quota and slot guards.

All state lives outside the repo:

| File                                                                     | Purpose                                                                                                  |
| ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| `~/.config/kovo/next-council-ledger.json` (`KOVO_STATE_DIR`, `--ledger`) | pitched / deliberating / launched / completed councils, `snoozedTopics`, last warm-farm sweep stamp      |
| `~/.config/kovo/main-red.lock` (`KOVO_GATE_STATE_DIR`, `--red-lock`)     | set by `scripts/merge-stream.sh` while `main` is red                                                     |
| `~/.config/kovo/priorities.md` (`KOVO_STATE_DIR`, `--priorities`)        | optional `## Plan C<N>:` council sections ([`plan-tracking.md`](../room-manager/rules/plan-tracking.md)) |

The ledger is written atomically (temp file + rename). A corrupt ledger exits `2` and is never
overwritten: fix or delete it by hand.

## Auto-seat triggers (never ask permission to deliberate)

While **weekly Claude quota `< 60%`**, **`< 2` councils are deliberating**, and `main-red.lock` is
absent, automatically launch a read-only 5-seat [`council-plan`](../council-plan/SKILL.md) followed
by its ~2m Step 4b Bitter-Lesson red-team pass whenever ANY of these 4 objective triggers fires (or
Step 1 returns `PROPOSE_NEXT_COUNCIL`):

1. **Audit structural cluster:** a read-only audit surfaces `>= 2` P0s or `>= 2,000` LOC of
   Tier-2/architectural debt.
2. **Post-forensics cliff:** live forensics confirms `>= 2` apps blocked by a shared structural
   fracture.
3. **Runway pipelining:** `>= 60%` of the active council has landed on `main` (deliberate `C(N+1)`
   while `C(N)` finishes).
4. **Wordlist/overfit smell:** a proposed fix would extend a key/path/role wordlist or special-case
   exemption instead of deleting it.

Record `"status":"deliberating"` in the ledger immediately upon seating (it holds a deliberation
slot, not a coding slot), then proceed to Step 3 once the red-teamed Blueprint is ready.

**Ban "wait-for-next-wave" deferrals:** never hold a read-only council, a disjoint structural
deletion, or a spine unification "until after Wave N" solely for apples-to-apples baseline
continuity; wait ONLY on a hard physical file-lease collision or `main-red.lock`.

**Benchmark discipline prerequisite ([`benchmark-discipline/SKILL.md`](../../skills/benchmark-discipline/SKILL.md)):**
recall/forensics triggers require Gate 0 `PROVABLE_0FP` status and Gate 2
`node scripts/bench-trajectory-digest.mts` (`CLOSE`/`PARTIAL`/`LOST` + derailment turn & `file:line`)
evidence before seating a recall council or re-running waves.

## Step 1 — `$0` gate (`<2s`)

```bash
scripts/parallel-pulse.sh --json > "$TMPDIR/pulse.json"   # optional: feeds ARCH_DEBT_TRIPWIRE
node scripts/next-council-gate.mjs --json --runs-dir <warm-farm-runs-dir> --pulse-json "$TMPDIR/pulse.json"
```

Inputs: `recall-death-map.mjs` (in-process via `--runs-dir`, or a precomputed `--death-map-json`),
`pool-scheduler.mjs status --json` (headroom + weekly Claude quota; live with a short SSH timeout,
or `--pool-json`), the pulse `repeatPatchEscalations`, `priorities.md`, and the ledger. Unavailable
probes are listed in `probeErrors` — never silently treated as healthy.

## Step 2 — Branch strictly on `action`

| `action`                     | Fires when (first match wins)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Do                                                                                                                                                                                             |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `YIELD`                      | `main_red_lock` · `council_pipeline_full` (`codingCouncils >= 3 \|\| deliberatingCouncils >= 2`: coding = unfinished `Plan C<N>` + `launched` ledger entries not in `phase: "deliberating"`; deliberating = `deliberating` entries touched within 48h; `--max-coding-councils` / `--max-deliberating-councils`) · `claude_quota_guard` (weekly Claude quota `>= 60%` consumed per `pool-scheduler.mjs status --json`) · `recall_target_met` (`>= 80%` recall at `0` clean-twin FP on all 8 apps) · `low_cluster_headroom` (max headless headroom `< 25%`) · `no_triggers_fired` | **Stop with zero user output.** No card, no status line, no ledger write.                                                                                                                      |
| `REFRESH_DATA_FIRST`         | no death-map data, sweep `> 24h` old, `> 20` non-test commits since the sweep, or `< 4` of the 8 canonical apps covered (`formbricks twenty documenso directus chatwoot label-studio xwiki grafana`)                                                                                                                                                                                                                                                                                                                                                                            | Quietly re-sweep every `refreshPlan` app on its home headless node (`kovo-worker-1..2`), then `--mark-sweep` and re-run Step 1. Never ping the user.                                           |
| `RECOMMEND_TRAJECTORY_AUDIT` | completed councils plateau on live recall or structural debt grows while headline recall stays flat                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Load [`trajectory-audit/SKILL.md`](../trajectory-audit/SKILL.md) instead of queueing another incremental council.                                                                              |
| `PROPOSE_NEXT_COUNCIL`       | any non-snoozed trigger: `RUNWAY_PIPELINING` (Wave 0 `>= 70%` / `>= 60%` active council landed with `0` queued blueprints) · `FUNNEL_CLIFF` (reject code `>= 5` across `>= 2` apps, any `ubCeiling > confirmed`, or fleet recall `< 60%`) · `BREADTH_CONVERSION_GAP` (CAM `>= 75%` with `< 25%` conversion, or `>= 2` core classes at `0` live confirmations) · `ARCH_DEBT_TRIPWIRE` (`ESCALATE ARCHITECTURE MOVE`, or `> 3000` net non-test LOC over the last 3 councils without a simplification pass)                                                                        | **Auto-seat immediately (never ask permission to deliberate):** record `"status":"deliberating"`, run the #1 candidate through 5-seat `council-plan` + ~2m Step 4b red-team pass, then Step 3. |

Stamp a finished sweep (thresholds are overridable via `--max-sweep-age-hours`,
`--max-commits-since-sweep`, `--min-apps`):

```bash
node scripts/next-council-gate.mjs --mark-sweep '{"lastSweepSha":"<sha>","appsCovered":["grafana","xwiki"],"recallPct":62,"cleanTwinFp":0}'
```

## Step 3 — ONE cohesive card

When an auto-seated council finishes its 5-seat [`council-plan`](../council-plan/SKILL.md)
deliberation AND ~2m Step 4b Bitter-Lesson red-team pass, deliver the finished, red-teamed Blueprint

- verbatim smoking-gun snippets + **ONE cohesive 1-tap `<pino-action>` execution card**. Record
  deliberation start before seating, then update to `"status":"proposed"` (ready to execute) when the
  card is emitted. Each option states the full path (blueprint → Wave 0 → Exit Gate) and quotes the
  evidence, `leaseStatus`, and `antiFpNote`.

```bash
node scripts/next-council-gate.mjs --record-proposal '{"id":"C<N>","topic":"<candidate.topic>","status":"deliberating","triggerReasons":["FUNNEL_CLIFF"]}'
```

```xml
<pino-action tag="NEXT-COUNCIL-<N>" question="Execute the red-teamed C<N> blueprint?">
  <option key="a" recommended>Execute C<N> <title> all at once (Wave 0 disjoint DAG → cutover → Exit Gate C<N> + autonomous $0 falsifiers & active-objective Flash verification)</option>
  <option key="b">Execute C<N> + auto-seat runner-up #2 <topic> in parallel (disjoint leases, within quota/slot guards)</option>
  <option key="c">Snooze <topic> for 24h</option>
</pino-action>
```

Fenced here for illustration; emit real cards unfenced, and omit `recommended` whenever
[`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) applies (for example,
R3-05 policy relaxations, Harness Design Laws, proposed non-budget caps, or trajectory pivots).
Straightforward confirmation-kernel fixes auto-dispatch directly through mandatory R3-05
`--allow-kernel --kernel-review` (never blind-landed), and approved council/audit kernel DAGs keep
`recommended` while always keeping independent Opus `--kernel-review` mandatory. On approval,
`--record-proposal` with `"status":"launched"` (and `"planId":"C<N>"`); on `completed`, include
`netLocDelta` and `simplificationPass` so `ARCH_DEBT_TRIPWIRE` can measure LOC creep. Once the
approved council or milestone lands, automatically run its `<20s / $0` falsifiers and follow-on
DeepSeek Flash verification runs/waves serving the active objective without a separate permission
card ([`proactive-reflexes.md`](../room-manager/rules/proactive-reflexes.md) #14). On snooze:

```bash
node scripts/next-council-gate.mjs --snooze <topic> --hours 24
```

A snoozed topic is excluded from the slate (and cannot fire its trigger alone) until it expires.

## Step 4 — Cadence

1. **Event hooks (primary):** [`proactive-reflexes.md`](../room-manager/rules/proactive-reflexes.md)
   (Reflexes #8 & #12) auto-seats on any of the 4 objective triggers (including `>= 60%` of the
   active council landed on `main`) and runs Step 1 at `>= 70%` Wave-0 completion and after every
   `Exit Gate` / 8-app warm-farm certification.
2. **Daemon safety net:** cron `0 */4 * * *` with `IsDaemon: true` — 100% silent on `YIELD`.
3. **On demand:** "run next-council".

## Anti-spam, 3-track overlap & lease hygiene

- **Always-on 3-track overlap:** keep **Track 1 (Deliberate, read-only)**, **Track 2 (Build,
  disjoint leases)**, and **Track 3 (Verify, headless `w2`/`w3` `$0` falsifiers + DeepSeek Flash
  waves + auto-forensics)** running simultaneously whenever headroom allows.
- **No "wait-for-next-wave" deferrals:** never hold a read-only council, a disjoint structural
  deletion, or a spine unification for baseline continuity; block ONLY on a hard physical file-lease
  collision or `main-red.lock`.
- At most one open `NEXT-COUNCIL-*` card; a new one `supersedes` the old tag.
- Never re-pitch or re-seat a snoozed topic before `snoozeUntilIso`; never emit a card on `YIELD` or
  `REFRESH_DATA_FIRST`.
- Council deliberation is read-only (Opus/Fable `--pool remote`, Astra `local` `priority`,
  Carbon/Neon `inherit`, stdout-direct), so it always overlaps active Wave-0/Wave-1 coding safely.
  `leaseStatus` governs the _implementation_ that follows: `SAFE_TO_CODE_NOW` (no active coding
  council), `SAFE_TO_PLAN_NOW` (deliberate now, queue conflicting coding behind active leases),
  `WAIT_FOR_CUTOVER` (topic or refactor collides with an in-flight file lease — deliberate now, code
  after its cutover).
- Refresh sweeps run only on idle headless nodes and never touch an active implementation lease.
