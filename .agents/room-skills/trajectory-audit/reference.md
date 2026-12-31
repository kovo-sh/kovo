# Trajectory Audit — Raw-Facts Brief, Strategic Prompt & Data-Driven Card

On-demand reference for [`trajectory-audit/SKILL.md`](SKILL.md).

## 1. Recording Completed-Council Snapshots (feeds the gate)

When a council's Exit Gate lands ([`next-council` Step 3](../next-council/SKILL.md#step-3--deliver-report--cards)):

```bash
node scripts/next-council-gate.mjs --record-proposal \
  '{"id":"C<N>","topic":"<topic>","status":"completed","recallPct":<fleet recall>,"netLocDelta":<net non-test LOC>,"simplificationPass":<bool>,"confirmedByVulnClass":{"authz":<n>,"ssrf":<n>}}'
```

## 2. Step 1 — `$0` Raw-Facts Brief Contents

Write `<artifactDir>/scratch/trajectory-audit-<slug>.snapshot.md` with raw facts and repo/history pointers (zero secrets or raw probe strings; do **not** censor granular failure evidence):

1. **North-star scoreboard:** live warm-farm recall & `confirmed` count across recent sweeps and completed councils (`trajectoryAudit.evidence.window` + ledger entries), split by AuthZ vs. non-AuthZ, with clean-twin FP (`0.0%` invariant) per sweep.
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

- **Hard constraint:** strict `0.0%` clean-twin FP on the north star, and `100%` read-only execution (zero repo edits).

### 5-Seat, 4-Family Dispatch

- **Framing:** per [`council-plan/reference.md` §3](../council-plan/reference.md#3-shared-defensive-framing--brief-anonymization) on byte-identical brief + question; Claude/Astra prompts end with _"print your complete strategic response as your final stdout answer"_.
- **Claude + Astra (`scratch/trajectory-audit-<slug>.jobs.json`):** ONE `node scripts/kovo-dispatch.mjs --dag "<artifactDir>/scratch/trajectory-audit-<slug>.jobs.json" --pool remote --timeout-sec 3600` call; models, cyber fallback, Astra `codexAttested` split and retries per [council-plan Step 2a](../council-plan/reference.md#step-2a--claude--mandatory-astra-batch-manifest-scratchcouncil-slugjobsjson). Manifest = council-plan Step 2a's three entries with `ta<N>-` streams, `trajectory-audit-<slug>-<seat>.prompt.md` / `.md` names, and the Opus entry on regular `"model": "opus"` with no `allowProactiveCyber` ([`routing-ladder.md`](../room-manager/rules/routing-ladder.md)).

- **Gemini seats:** spawn `ta<N>-carbon` / `ta<N>-neon` in the same turn per [council-plan Step 2b](../council-plan/reference.md#step-2b--gemini-parallel-spawns-always-seated-regardless-of-quota), writing ONLY `scratch/trajectory-audit-<slug>-{carbon,neon}.md`.

## 4. Step 3 — Triangulation Artifact, Ledger Commands & Data-Driven Card

Write `<artifactDir>/trajectory-audit-<slug>.md` with:

- **Provenance header:** exact models (from `[kovo-dispatch] DONE` / swarm `model=`) and proposal links for all 5 seats, any retry/fallback/missing seat, raw-facts brief path, and gate `trajectoryAudit.reasons` + `evidence`.
- **Triangulation matrix** (`Agreement`: `5/5`…`split`, noting same- vs cross-family agreement):

| Dimension                       | Opus | Fable | Astra | Carbon | Neon | Agreement | Verified Against HEAD |
| :------------------------------ | :--- | :---- | :---- | :----- | :--- | :-------- | :-------------------- |
| Verdict / Trajectory            |      |       |       |        |      |           |                       |
| Highest-Leverage Structural Bet |      |       |       |        |      |           |                       |
| Assumptions Challenged          |      |       |       |        |      |           |                       |
| Cheapest Falsifier              |      |       |       |        |      |           |                       |

- **Convergence, splits & `HEAD`/history check:** summarize where seats converged across model families vs. where they split, flag any proposal already present on `HEAD` or previously rejected in `git log`, and state each viable bet's cheapest falsifier and `0.0%` clean-twin FP guardrail.

Record the audit as open before emitting the card (unfenced in real message; `supersedes` any open `TRAJECTORY-AUDIT-*`; `recommended` only as [SKILL.md Step 3](SKILL.md#step-3--triangulate--one-data-driven-card) allows, **never on a pivot**):

```bash
node scripts/next-council-gate.mjs --record-proposal \
  '{"id":"TA<N>","topic":"trajectory-audit","status":"deliberating","triggerReasons":["recall_plateau_across_councils"]}'
```

Build the `<pino-action tag="TRAJECTORY-AUDIT-<N>">` card **directly from what the 5 seats actually converged or split on** (never a hardcoded challenger template). List one concrete option per distinct viable bet (naming seat support, scope, and cheapest falsifier), and always include a final `Stay the course / snooze 24h` option:

```xml
<pino-context for="TRAJECTORY-AUDIT-<N>" title="<1-line audit finding>">
Lean: <take|hold|against> <option> — <one-line reason citing seat convergence>
BL check (Neon High <short-id>): cut …; kept …

| Option | Seats | Today | After |
| --- | --- | --- | --- |
| a | <N/5, families> | <today> | <after> |
| b | <M/5> | <today> | <after> |
| c | <seats> | <today> | <after> |
</pino-context>
<pino-action tag="TRAJECTORY-AUDIT-<N>" question="<the key strategic fork, as one question>">
  <option key="a" title="<convergent bet #1, ≤60 chars>" lean="take|hold|against"><Scope + cheapest falsifier (0.0% clean-twin FP invariant)></option>
  <option key="b" title="<split bet #2, ≤60 chars>" lean="take|hold|against"><Distinct split bet if seats diverged: scope + cheapest falsifier></option>
  <option key="c" title="Stay the course; snooze audit 24h" lean="take|hold|against">Resume the next-council slate and snooze trajectory-audit for 24h.</option>
</pino-action>
```

_(Adjust option count `a`..`d` to the actual convergence/splits. When the `lean=take` option needs sign-off, add `signoff=` and `rule=` per [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md).)_

**On answer:**

- **Chosen structural bet (`a` / `b` / …):** dispatch the selected falsifier/workstream per `room-manager` cadence (preserving strict `0.0%` clean-twin FP, R3-05 independent review for any kernel changes, and [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md) arena fairness gating if racing an alternate runtime), close any conflicting open `NEXT-COUNCIL-*` card with `<pino-action-close>` (finished cards are never held; the gate re-proposes after this audit completes), then mark `--record-proposal '{"id":"TA<N>","topic":"trajectory-audit","status":"completed"}'`.
- **Stay the course / snooze 24h:** `node scripts/next-council-gate.mjs --snooze trajectory-audit --hours 24`, mark `completed` (resets plateau window), and resume [`next-council/SKILL.md`](../next-council/SKILL.md).
