---
name: next-council
description: >-
  Run the `$0` next-council gate (`scripts/next-council-gate.mjs`) on objective
  triggers, at >= 70% Wave-0, after Exit Gate certs, on the 4-hourly Pino routine, or
  when asked "run next-council"; stay silent on YIELD, refresh stale data, or
  auto-seat a read-only council-plan and deliver one 1-tap execution card. Never
  vibe-schedules a council.
---

# Next-Council Skill (Always-On Deliberation Runway)

All state lives outside the repo:

| File                                                                     | Purpose                                                                                                                        |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------ |
| `~/.config/kovo/next-council-ledger.json` (`KOVO_STATE_DIR`, `--ledger`) | proposed / deliberating / launched / snoozed / completed councils, `snoozedTopics`, last warm-farm sweep stamp                 |
| `~/.config/kovo/main-red.lock` (`KOVO_GATE_STATE_DIR`, `--red-lock`)     | written by our own gates (merge-batch, post-landing sweep, red-revert) or `merge-stream.sh --set-red-lock` while `main` is red |
| `~/.config/kovo/priorities.md` (`KOVO_STATE_DIR`, `--priorities`)        | optional `## Plan C<N>:` council sections ([`plan-tracking.md`](../room-manager/rules/plan-tracking.md))                       |

The ledger is written atomically (temp file + rename). A corrupt ledger exits `2` and is never
overwritten: fix or delete it by hand.

## Auto-seat event triggers (Reflex #12; distinct from the Step 2 gate triggers)

Per [Reflex #12](../room-manager/rules/proactive-reflexes.md) (`< 2` deliberating, no `main-red.lock`), auto-seat a read-only 5-seat [`council-plan`](../council-plan/SKILL.md) + Step 4b when ANY of these 4 objective triggers fires (or Step 1 returns `PROPOSE_NEXT_COUNCIL`):

1. **Audit structural cluster:** a read-only audit surfaces `>= 2` P0s or `>= 2,000` LOC of
   Tier-2/architectural debt.
2. **Post-forensics cliff:** live forensics confirms `>= 2` apps blocked by a shared structural
   fracture.
3. **Runway pipelining:** `>= 60%` of the active council has landed on `main` (deliberate `C(N+1)`
   while `C(N)` finishes).
4. **Wordlist/overfit smell:** a proposed fix would extend a key/path/role wordlist or special-case
   exemption instead of deleting it.

Record `"status":"deliberating"` in the ledger immediately upon seating (it holds a deliberation
slot, not a coding slot), then proceed to Step 3 once the falsification-audited Blueprint is ready.

**Benchmark discipline:** recall/forensics triggers need Gate 0 `PROVABLE_0FP` + Gate 2 trajectory-digest evidence first ([`benchmark-discipline/SKILL.md`](../../skills/benchmark-discipline/SKILL.md)).

## Step 1 — `$0` gate (`<2s`)

```bash
scripts/parallel-pulse.sh --json > "$TMPDIR/pulse.json"   # optional: feeds ARCH_DEBT_TRIPWIRE
node scripts/next-council-gate.mjs --json --runs-dir <warm-farm-runs-dir> --pulse-json "$TMPDIR/pulse.json"
```

Inputs: `recall-death-map.mjs` (in-process via `--runs-dir`, or a precomputed `--death-map-json`),
`pool-scheduler.mjs status --json` (headroom, plus reported `claudeQuotaWeeklyPct` for visibility only; live with a short SSH timeout,
or `--pool-json`), the pulse `repeatPatchEscalations`, `priorities.md`, and the ledger. Unavailable
probes are listed in `probeErrors` — never silently treated as healthy.

## Step 2 — Branch strictly on `action`

| `action`                     | Fires when (code order: `main_red_lock`/`pool_status_unavailable` → `AUTO_FN_HUNT` → `AUTO_BL_AUDIT` → other `YIELD` → `REFRESH_DATA_FIRST` → `RECOMMEND_TRAJECTORY_AUDIT` → `PROPOSE_NEXT_COUNCIL` → `no_triggers_fired`)                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Do                                                                                                                                                                                                  |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `YIELD`                      | `main_red_lock` · `pool_status_unavailable` (live pool probe failed; fail closed) · `council_pipeline_full` (`codingCouncils >= 3 \|\| deliberatingCouncils >= 2`: coding = unfinished `Plan C<N>` + `launched` ledger entries not in `phase: "deliberating"`; deliberating = `deliberating` entries, plus `proposed` / `launched` ones in `phase: "deliberating"`, touched within 48h; `--max-coding-councils` / `--max-deliberating-councils`) · `recall_target_met` (`>= 80%` fleet recall at `0` clean-twin FP with every `KOVO_CANONICAL_APPS` app covered; an empty fleet never certifies) · `low_cluster_headroom` (max headless headroom `< 25%`) · `no_triggers_fired` | **Stop with zero user output.** No card, no status line, no ledger write.                                                                                                                           |
| `AUTO_FN_HUNT`               | headless headroom `>= 30%` at any pipeline load, and a quiet, fully `ACCEPTED` recall council or enough recall-path drift; `fnHunt` carries the reason for a yield                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Do nothing: the drainer runs it. [Reflex #27](../room-manager/rules/proactive-reflexes.md) owns the trigger and the finished pack.                                                                  |
| `AUTO_BL_AUDIT`              | pipeline full, headless headroom `>= 30%`, ranked `blAuditCandidates`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Per [Reflex #16](../room-manager/rules/proactive-reflexes.md) (it owns the drainer auto-audit, the full-sweep route and `--record-bl-audit`).                                                       |
| `REFRESH_DATA_FIRST`         | no death-map data, sweep age unknown or `> 24h`, sweep sha unreachable, `> 20` non-test commits since the sweep, or `< 4` canonical apps covered (operator `KOVO_CANONICAL_APPS`, `canonicalFleet()` in `scripts/lib/warm-farm-topology.mjs`)                                                                                                                                                                                                                                                                                                                                                                                                                                   | Quietly re-sweep every `refreshPlan` app on its `refreshPlan` node (`node: null` = dynamic warm-farm placement), then `--mark-sweep` and re-run Step 1. Never ping the user.                        |
| `RECOMMEND_TRAJECTORY_AUDIT` | completed councils plateau on live recall or structural debt grows while headline recall stays flat                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Load [`trajectory-audit/SKILL.md`](../trajectory-audit/SKILL.md) instead of queueing another incremental council.                                                                                   |
| `PROPOSE_NEXT_COUNCIL`       | any non-snoozed trigger: `RUNWAY_PIPELINING` (Wave 0 `>= 70%` with `0` queued blueprints) · `FUNNEL_CLIFF` (reject code `>= 5` across `>= 2` apps, any `ubCeiling > confirmed`, or fleet recall `< 60%`) · `BREADTH_CONVERSION_GAP` (CAM `>= 75%` with `< 25%` conversion, or `>= 2` core classes at `0` live confirmations) · `ARCH_DEBT_TRIPWIRE` (`ESCALATE ARCHITECTURE MOVE`, or `> 3000` net non-test LOC over the last 3 councils without a simplification pass)                                                                                                                                                                                                         | **Auto-seat immediately (never ask permission to deliberate):** record `"status":"deliberating"`, run the #1 candidate through 5-seat `council-plan` + ~2m Step 4b falsification pass, then Step 3. |

Stamp a finished sweep (thresholds are overridable via `--max-sweep-age-hours`,
`--max-commits-since-sweep`, `--min-apps`):

```bash
node scripts/next-council-gate.mjs --mark-sweep '{"lastSweepSha":"<sha>","appsCovered":["<canonical-app-1>","<canonical-app-2>"],"recallPct":62,"cleanTwinFp":0}'
```

## Step 3 — Deliver report & card(s)

When an auto-seated council finishes [`council-plan`](../council-plan/SKILL.md) Step 4b, deliver its report per [Step 5](../council-plan/reference.md#step-5--deliver-the-council-report) with tag `NEXT-COUNCIL-<N>` (split `-CORE` / `-SIGNOFF` when a cited `#1`–`#5` item applies), then set the ledger entry to `"status":"proposed"`. Each option states the full path (blueprint → Wave 0 → Exit Gate) and quotes the evidence, `leaseStatus`, and `antiFpNote`.

```bash
node scripts/next-council-gate.mjs --record-proposal '{"id":"C<N>","topic":"<candidate.topic>","status":"proposed","triggerReasons":["FUNNEL_CLIFF"]}'
```

```xml
<pino-action tag="NEXT-COUNCIL-<N>" context="<trigger + the number that fired it>" question="Execute the falsification-audited C<N> blueprint?">
  <evidence><trigger evidence from the gate JSON>; leaseStatus=<…>; <antiFpNote>
  BL check (Neon High <short-id>): cut …; kept …</evidence>
  <option key="a" title="Execute C<N> blueprint all at once" recommended>Execute C<N> <title> all at once (Wave 0 disjoint DAG → cutover → Exit Gate C<N> + autonomous $0 falsifiers & active-objective Flash verification)</option>
  <option key="b" title="Execute C<N> + seat runner-up council">Execute C<N> + auto-seat runner-up #2 <topic> in parallel (disjoint leases, within slot guards)</option>
  <option key="c" title="Snooze <topic> for 24h">Snooze <topic> for 24h</option>
</pino-action>
```

Set `recommended` per
[`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md). On approval,
`--record-proposal` with `"status":"launched"` (and `"planId":"C<N>"`); on `completed`, include
`netLocDelta` and `simplificationPass` so `ARCH_DEBT_TRIPWIRE` can measure LOC creep. On snooze:

```bash
node scripts/next-council-gate.mjs --snooze <topic> --hours 24
```

A snoozed topic is excluded from the slate (and cannot fire its trigger alone) until it expires.

## Step 4 — Cadence

1. **Event hooks (primary):** [Reflexes #8 & #12](../room-manager/rules/proactive-reflexes.md).
2. **Safety net:** a Pino routine (`~/dev-aux/routines/<handle>.json`, `cron: "0 */4 * * *"`, `check: node scripts/next-council-gate.mjs --json | jq -e '.action | IN("YIELD", "AUTO_FN_HUNT")'`) so only an action the room must handle wakes it; agent cron (`IsDaemon: true`, silent on the same two actions) only if the gate cannot run on the Pino host.
3. **On demand:** "run next-council".

## Anti-spam, track overlap & lease hygiene

- At most one open `NEXT-COUNCIL-<N>` card set (core + sign-off); a new set `supersedes` the old tags.
- Never re-pitch or re-seat a snoozed topic before `snoozeUntilIso`; never emit a card on `YIELD` or
  `REFRESH_DATA_FIRST`.
- Council deliberation is read-only ([`council-plan`](../council-plan/SKILL.md)), so it always overlaps active Wave-0/Wave-1 coding safely.
  `leaseStatus` governs the _implementation_ that follows: `SAFE_TO_CODE_NOW` (no active coding
  council), `SAFE_TO_PLAN_NOW` (a coding council is active but the topic does not collide; dispatch on soft leases per parallelism-and-merging.md item 2), `WAIT_FOR_CUTOVER` (topic matches an active `Plan C<N>` title, or an `ARCH_DEBT_TRIPWIRE` refactor while a coding council runs — deliberate now, code after its cutover).
- Refresh sweeps run only on idle headless nodes and never touch an active implementation lease.
