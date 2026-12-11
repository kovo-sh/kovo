# Trajectory Audit — Raw-Facts Brief, Strategic Prompt & Data-Driven Card

On-demand reference for [`trajectory-audit/SKILL.md`](SKILL.md).

## 1. Recording Completed-Council Snapshots (feeds the gate)

When a council's Exit Gate lands ([`next-council` Step 3](../next-council/SKILL.md#step-3--one-cohesive-card)):

```bash
node scripts/next-council-gate.mjs --record-proposal \
  '{"id":"C<N>","topic":"<topic>","status":"completed","recallPct":<fleet recall>,"netLocDelta":<net non-test LOC>,"confirmedByVulnClass":{"authz":<n>,"ssrf":<n>}}'
```

## 2. Step 1 — `$0` Raw-Facts Brief Contents

Write `<artifactDir>/scratch/trajectory-audit-<slug>.snapshot.md` with raw facts and repo/history pointers (zero secrets or raw probe strings; do **not** censor granular failure evidence):

1. **North-star scoreboard:** live warm-farm recall & `confirmed` count across recent sweeps and completed councils (`trajectoryAudit.evidence.window` + ledger entries), split by AuthZ vs. non-AuthZ and `--no-llm` vs. `agentic`, with clean-twin FP (`0.0%` invariant) per sweep.
2. **Proof-GT ceiling & Gate 0:** latest Gate 0 `PROVABLE_0FP` ceiling and held-out proof-feasibility counts so seats can separate recall/harness gaps from eval/GT ceilings.
3. **Cost & wall-clock trend:** `$/FINDING` and `WALL_S` from latest warm-farm / `scripts/arena-race.ts` scorecards when available.
4. **Codebase LOC split (non-test TS from `HEAD`), paired with each recent council's `netLocDelta`:**
   ```bash
   loc() { git ls-files -- "$@" | grep -E '\.ts$' | grep -vE '(^|/)tests?/|\.test\.ts$' | xargs -r cat | wc -l; }
   echo "kernel $(loc src/server/kernel)"
   echo "middle $(loc src/server/verify src/server/discovery src/server/engine src/server/orchestration)"
   echo "boundary $(loc src/server/boundary)"
   ```
5. **Autopsies, trajectory digests, failure summaries & git history pointers:** exact paths to recent trajectory digests (`bench-trajectory-digest.mts` outputs), post-wave autopsies, failure summaries / recall death maps, recently merged councils (`completed` ledger entries + `## Plan C<N>`), and `git log` pointers (e.g. recent commits and reverted/retired experiments) so every seat inspects `HEAD` and git history directly instead of guessing blind or re-proposing shipped or rejected work.

## 3. Step 2 — Open Strategic Question & 5-Seat Dispatch

Give every seat the **byte-identical** Step 1 raw-facts brief and this single open-ended strategic question:

> _"Given our north star (held-out real-world SaaS TP recall at strict `0.0%` clean-twin FP), our real numbers, and the codebase at `HEAD`: are we on the right trajectory? If you were leading this project from today, what is the single highest-leverage structural bet (deletion, kernel/contract change, architecture pivot, eval fix, or staying the course) and the cheapest way to falsify it? Challenge any assumption; check `HEAD` + git history first so you don't re-propose what already exists or was tried and rejected."_

- **No structural straightjacket:** seats are explicitly free to challenge **any** assumption—including kernel/contract boundaries, eval/benchmark design, architecture, deletions, or staying the course—rather than being forced into `src/server/experiments/<name>/` or preserving an untouched middle/kernel premise.
- **Hard constraint:** strict `0.0%` clean-twin FP on the north star, and `100%` read-only execution (zero repo edits).
- **Verify against `HEAD` + history:** instruct every seat to inspect `HEAD` files and `git log` directly before claiming a gap or proposing a bet.

### 5-Seat, 4-Family Dispatch & Neutral Attempt-1 Framing

- **Dual-register / neutral Attempt-1 framing ([`council-plan/reference.md` §3](../council-plan/reference.md#3-dual-register-framing-by-model-family)):** keep the Step 1 raw-facts brief and strategic question 100% byte-identical across all 5 seats. Gemini seats (`ta<N>-carbon`, `ta<N>-neon`) use security-researcher framing; Claude + Astra seats (`ta<N>-opus`, `ta<N>-fable`, `ta<N>-astra`) use neutral architectural/systems-engineering framing on Attempt 1 with anonymized fixture names (`Fixture-A`, `template-eval-case`, `sql-diff-case`) passing `scripts/check-worker-brief.mjs` ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)) so all 5 run cleanly, ending with _"print your complete strategic response as your final stdout answer"_.
- **Claude + Mandatory Astra (`scratch/trajectory-audit-<slug>.jobs.json`):** dispatch all three in **ONE** `scripts/kovo-dispatch.mjs --dag "<artifactDir>/scratch/trajectory-audit-<slug>.jobs.json" --pool remote --timeout-sec 3600` call (`--mode research` never merges; never pass `--fallback-model`). Use `"model": "opus-cyber"` (`claude-opus-5-5`) **proactively** for `ta<N>-opus` AND `"model": "fable-cyber"` (`claude-fable-5-2`) **proactively** for `ta<N>-fable` (same model names and same `ANTHROPIC_BASE_URL` as `~/.config/kovo/anthropic-env.sh`) when `~/.config/kovo/anthropic-cyber.env` is provisioned (eliminating Turn-1 cyber stops on `src/server/kernel/`), falling back cleanly to regular `"model": "opus"` / `"model": "fable"` if absent or on `429`/quota. Mixed `--dag --pool remote` automatically splits `ta<N>-astra` into a sibling `local` (`serviceTier: "priority"`) batch while `ta<N>-opus` + `ta<N>-fable` run on `--pool remote`:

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

## 4. Step 3 — Triangulation Artifact, Ledger Commands & Data-Driven Card

Write `<artifactDir>/trajectory-audit-<slug>.md` with:

- **Provenance header:** exact models and proposal links for all 5 seats — `ta<N>-opus` (`claude-opus-5-5`), `ta<N>-fable` (`claude-fable-5-2`), `ta<N>-astra` (`gpt-6.2-astra`, `local`, `priority`), `ta<N>-carbon` (`gemini-4-carbon-high`), `ta<N>-neon` (`gemini-4-neon-xhigh` / fallback `gemini-4-neon-high`) — any retry/fallback/missing seat, raw-facts brief path, and gate `trajectoryAudit.reasons` + `evidence`.
- **Triangulation matrix (5 seats across 4 families):** rows covering verdict, bet, challenged assumptions, and cheapest falsifier × all 5 seats (`Opus | Fable | Astra | Carbon | Neon`) + `Agreement` (`5/5`, `4/5`, `3/5`, `split`, noting same-family vs. cross-family agreement) + `Verified Against HEAD`:

| Dimension                       | Opus | Fable | Astra | Carbon | Neon | Agreement | Verified Against HEAD |
| :------------------------------ | :--- | :---- | :---- | :----- | :--- | :-------- | :-------------------- |
| Verdict / Trajectory            |      |       |       |        |      |           |                       |
| Highest-Leverage Structural Bet |      |       |       |        |      |           |                       |
| Assumptions Challenged          |      |       |       |        |      |           |                       |
| Cheapest Falsifier              |      |       |       |        |      |           |                       |

- **Convergence, splits & `HEAD`/history check:** summarize where seats converged across model families vs. where they split, flag any proposal already present on `HEAD` or previously rejected in `git log`, and state each viable bet's cheapest falsifier and `0.0%` clean-twin FP guardrail.

Record the audit as open before emitting the card (unfenced in real message; `supersedes` any open `TRAJECTORY-AUDIT-*`; **NO `recommended` option**):

```bash
node scripts/next-council-gate.mjs --record-proposal \
  '{"id":"TA<N>","topic":"trajectory-audit","status":"deliberating","triggerReasons":["recall_plateau_across_councils"]}'
```

Build the `<pino-action tag="TRAJECTORY-AUDIT-<N>">` card **directly from what the 5 seats actually converged or split on** (never a hardcoded challenger template). List one concrete option per distinct viable bet (naming seat support, scope, and cheapest falsifier), and always include a final `Stay the course / snooze 24h` option:

```xml
<pino-action tag="TRAJECTORY-AUDIT-<N>" question="<1-line summary of the audit finding and key strategic fork>">
  <option key="a"><Convergent bet #1 (N/5 seats, families) — scope + cheapest falsifier (0.0% clean-twin FP invariant)></option>
  <option key="b"><Distinct split bet #2 if seats diverged (M/5 seats) — scope + cheapest falsifier></option>
  <option key="c">Stay the course: resume the next-council slate and snooze trajectory-audit for 24h</option>
</pino-action>
```

_(Adjust option count `a`..`d` to match the actual convergence/splits; never mark any option `recommended`.)_

**On answer:**

- **Chosen structural bet (`a` / `b` / …):** dispatch the selected falsifier/workstream per `room-manager` cadence (preserving strict `0.0%` clean-twin FP, R3-05 independent review for any kernel changes, and [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md) arena fairness gating if racing an alternate runtime), hold conflicting `NEXT-COUNCIL-*` cards until the falsifier resolves, then mark `--record-proposal '{"id":"TA<N>","topic":"trajectory-audit","status":"completed"}'`.
- **Stay the course / snooze 24h:** `node scripts/next-council-gate.mjs --snooze trajectory-audit --hours 24`, mark `completed` (resets plateau window), and resume [`next-council/SKILL.md`](../next-council/SKILL.md).
