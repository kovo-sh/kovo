# Trajectory Audit — Snapshot Script, 4 Clean-Slate Questions & Card Templates

On-demand reference for [`trajectory-audit/SKILL.md`](SKILL.md).

## 1. Recording Completed-Council Snapshots (feeds the gate)

When a council's Exit Gate lands ([`next-council` Step 3](../next-council/SKILL.md#step-3--one-cohesive-card)):

```bash
node scripts/next-council-gate.mjs --record-proposal \
  '{"id":"C<N>","topic":"<topic>","status":"completed","recallPct":<fleet recall>,"netLocDelta":<net non-test LOC>,"confirmedByVulnClass":{"authz":<n>,"ssrf":<n>}}'
```

## 2. Step 1 — `$0` Outside-View Snapshot Contents

Write `<artifactDir>/scratch/trajectory-audit-<slug>.snapshot.md` (macro metrics ONLY — deliberately exclude granular
seam reject counters, per-op funnels, and `top_rejected_attempts`; neutral defensive-QA terms, zero secrets/probes/logs):

1. **North-star trend:** live warm-farm recall & `confirmed` count across recent completed councils (`trajectoryAudit.evidence.window` + ledger entries), split by AuthZ vs. non-AuthZ and `--no-llm` vs. `agentic`, with clean-twin FP per sweep.
2. **Cost & wall-clock trend:** `$/FINDING` and `WALL_S` from `scripts/arena-race.ts` scorecards when available.
3. **Codebase LOC split (non-test TS from `HEAD`), paired with each recent council's `netLocDelta`:**
   ```bash
   loc() { git ls-files -- "$@" | grep -E '\.ts$' | grep -vE '(^|/)tests?/|\.test\.ts$' | xargs -r cat | wc -l; }
   echo "kernel $(loc src/server/kernel)"
   echo "middle $(loc src/server/verify src/server/discovery src/server/engine src/server/orchestration)"
   echo "boundary $(loc src/server/boundary)"
   ```
4. **Recently merged councils & milestones:** plan IDs, titles, and exit-gate outcomes from ledger `completed` entries and any existing `## Plan C<N>` sections.

## 3. Step 2 — The 4 Mandatory Clean-Slate Questions (every seat)

Include this hard rule in every brief: _Do NOT propose another incremental seam patch, prompt tweak, threshold change,
or reject-code fix on the current pipeline. Proposals that do are discarded._

1. **Local optimum?** Are we hill-climbing a local optimum? What structural evidence proves/refutes it (recall slope vs. LOC slope, AuthZ vs. non-AuthZ divergence, `--no-llm` vs. `agentic` gap, `$/finding` trend)?
2. **Clean-slate challenger.** Keeping ONLY the untouched R3-05 Confirmation Kernel (`src/server/kernel/`), `KovoScanRuntime` (`src/server/app/kovo-scan-runtime-adapter.ts`), and today's base models, what 10× simpler challenger architecture could leapfrog recall and cost?
3. **Cheapest falsifying experiment.** What smallest quarantined experiment under `src/server/experiments/<name>/` (registered in `src/server/experiments/registry.ts`, running on `KovoScanRuntime`), gated by `scripts/experiment-smoke.ts` First-Contact Liveness smoke and raced head-to-head against `default` via `scripts/arena-race.ts` (strict clean-twin veto), would falsify the challenger? State pass/fail criterion on north-star.
4. **Deletion plan.** If the challenger wins, which legacy middle-layer subsystems (`verify/`, `discovery/`, `engine/`, `orchestration/`) get deleted, and in what order?

## 4. Step 3 — Artifact Template, Ledger Commands & Human-Gated Card

Write `<artifactDir>/trajectory-audit-<slug>.md` with:

- **Provenance header:** seat models, snapshot path, gate `trajectoryAudit.reasons` + `evidence`.
- **Triangulation matrix:** rows Q1–Q4 × 3 seats + `Agreement` (`3/3`, `2/3`, `split`) + strongest structural evidence.
- **Challenger shortlist:** experiment dir, smoke + arena gate, falsification criterion (`0.0%` clean-twin FP, `--no-llm` and `agentic`).
- **Deletion map:** legacy subsystems retired if challenger wins.

Record the audit as open before emitting the card (unfenced in real message; `supersedes` any open `TRAJECTORY-AUDIT-*`; **NO `recommended` option**):

```bash
node scripts/next-council-gate.mjs --record-proposal \
  '{"id":"TA<N>","topic":"trajectory-audit","status":"deliberating","triggerReasons":["recall_plateau_across_councils"]}'
```

```xml
<pino-action tag="TRAJECTORY-AUDIT-<N>" question="Recall has plateaued across recent councils. Pivot to a clean-slate challenger?">
  <option key="a">Launch challenger #1 in src/server/experiments/<name>/ → experiment-smoke → arena-race vs default (0 FP veto) → hold incremental seam councils</option>
  <option key="b">Launch challengers #1 and #2 in parallel → smoke → one arena race → hold incremental seam councils</option>
  <option key="c">Stay the course: resume the next-council slate (#1–#3) and snooze trajectory-audit for 24h</option>
</pino-action>
```

**On answer:**

- **a / b:** dispatch experiment stream(s) per `room-manager` cadence, hold `NEXT-COUNCIL-*` cards until `arena-race` lands with a clean arena fairness gate ([`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md)), then mark `--record-proposal '{"id":"TA<N>","topic":"trajectory-audit","status":"completed"}'`.
- **c:** `node scripts/next-council-gate.mjs --snooze trajectory-audit --hours 24`, mark `completed` (resets plateau window), and resume [`next-council/SKILL.md`](../next-council/SKILL.md).
