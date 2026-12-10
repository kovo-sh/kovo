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
2. **Clean-slate challenger.** Keeping ONLY the untouched R3-05 Confirmation Kernel (`src/server/kernel/`), `KovoScanRuntime` (`src/server/core/ports/kovo-scan-runtime.ts`), and today's base models, what 10× simpler challenger architecture could leapfrog recall and cost?
3. **Cheapest falsifying experiment.** What smallest quarantined experiment under `src/server/experiments/<name>/` (registered in `src/server/experiments/registry.ts`, running on `KovoScanRuntime`), gated by `scripts/experiment-smoke.ts` First-Contact Liveness smoke and raced head-to-head against `default` via `scripts/arena-race.ts` (strict clean-twin veto), would falsify the challenger? State pass/fail criterion on north-star.
4. **Deletion plan.** If the challenger wins, which legacy middle-layer subsystems (`verify/`, `discovery/`, `engine/`, `orchestration/`) get deleted, and in what order?

### 5-Seat, 4-Family Dispatch & Dual-Register Framing

- **Dual-register framing ([`council-plan/reference.md` §3](../council-plan/reference.md#3-dual-register-framing-by-model-family)):** keep the Step 1 snapshot and 4 questions 100% byte-identical across all 5 seats. Gemini seats (`ta<N>-carbon`, `ta<N>-neon`) use security-researcher framing; Claude + Astra seats (`ta<N>-opus`, `ta<N>-fable`, `ta<N>-astra`) use neutral systems-engineering/QA framing with anonymized fixture names (`Fixture-A`, `template-eval-case`, `sql-diff-case`) passing `scripts/check-worker-brief.mjs` ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)) and end with _"print your complete 4-question markdown response as your final stdout answer"_.
- **Claude + Mandatory Astra (`scratch/trajectory-audit-<slug>.jobs.json`):** dispatch all three in **ONE** `scripts/kovo-dispatch.mjs --dag "<artifactDir>/scratch/trajectory-audit-<slug>.jobs.json" --pool remote --timeout-sec 3600` call (`--mode research` never merges; never pass `--fallback-model`). Mixed `--dag --pool remote` automatically splits `ta<N>-astra` into a sibling `local` (`serviceTier: "priority"`) batch while `ta<N>-opus` + `ta<N>-fable` run on `--pool remote`:

```json
[
  {
    "stream": "ta<N>-opus",
    "model": "opus",
    "mode": "research",
    "promptFile": "trajectory-audit-<slug>-opus.prompt.md",
    "out": "trajectory-audit-<slug>-opus.md"
  },
  {
    "stream": "ta<N>-fable",
    "model": "fable",
    "mode": "research",
    "promptFile": "trajectory-audit-<slug>-fable.prompt.md",
    "out": "trajectory-audit-<slug>-fable.md"
  },
  {
    "stream": "ta<N>-astra",
    "model": "astra",
    "mode": "research",
    "promptFile": "trajectory-audit-<slug>-astra.prompt.md",
    "out": "trajectory-audit-<slug>-astra.md"
  }
]
```

- **Gemini Parallel Spawns (always seated regardless of quota):** in the same turn, spawn both read-only seats (`workspace="inherit"`, zero repo edits):
  - `swarm(action="add", workspace="inherit", name="ta<N>-carbon", model="gemini-4-carbon-high", ...)` → writes ONLY `scratch/trajectory-audit-<slug>-carbon.md`
  - `swarm(action="add", workspace="inherit", name="ta<N>-neon", model="gemini-4-neon-xhigh", ...)` (fallback `gemini-4-neon-high`) → writes ONLY `scratch/trajectory-audit-<slug>-neon.md`
  - Kill each via `swarm(action="kill", ...)` as soon as its file lands. Retry any failed seat once; only drop if the retry fails, and note honestly in provenance.

## 4. Step 3 — Artifact Template, Ledger Commands & Human-Gated Card

Write `<artifactDir>/trajectory-audit-<slug>.md` with:

- **Provenance header:** exact models and proposal links for all 5 seats — `ta<N>-opus` (`claude-opus-5-5`), `ta<N>-fable` (`claude-fable-5-2`), `ta<N>-astra` (`gpt-6.2-astra`, `local`, `priority`), `ta<N>-carbon` (`gemini-4-carbon-high`), `ta<N>-neon` (`gemini-4-neon-xhigh` / fallback `gemini-4-neon-high`) — any retry/fallback/missing seat, snapshot path, and gate `trajectoryAudit.reasons` + `evidence`.
- **Triangulation matrix (5 seats across 4 families):** rows Q1–Q4 × all 5 seats (`Opus | Fable | Astra | Carbon | Neon`) + `Agreement` (`5/5`, `4/5`, `3/5`, `split`, noting same-family vs. cross-family agreement) + strongest structural evidence:

| Question                    | Opus | Fable | Astra | Carbon | Neon | Agreement | Strongest Structural Evidence |
| :-------------------------- | :--- | :---- | :---- | :----- | :--- | :-------- | :---------------------------- |
| Q1 · Local optimum?         |      |       |       |        |      |           |                               |
| Q2 · Clean-slate challenger |      |       |       |        |      |           |                               |
| Q3 · Falsifying experiment  |      |       |       |        |      |           |                               |
| Q4 · Deletion plan          |      |       |       |        |      |           |                               |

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
