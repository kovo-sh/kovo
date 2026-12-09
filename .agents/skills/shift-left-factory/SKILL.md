---
name: shift-left-factory
description: >-
  Use when running the daily 05:00 local diff-gated shift-left sweep over `main`
  (`scripts/shift-left-gate.mts --json`) or an on-demand Round-N convergence sweep.
  A `$0` diff-gate yields silently when nothing meaningful changed or `main` is red,
  or launches a 12–16 lens read-only Opus fan-out (`AUDIT-FANOUT: a`) hunting shift-left
  debt across every subsystem; confirmed P0/P1 findings are deduplicated in a persistent
  ledger and auto-fixed with `<5s` Rung-1 loopback guards while enforcing active file
  leases, R3-05 `--kernel-review`, `HARNESS-DESIGN-LAW-SIGN-OFF`, and `NEON-ONLY-AGENT-DOCS: a`.
---

# Shift-Left Factory Skill

A recurring (daily **05:00 local**) and on-demand **Round-N convergence** audit loop for
`kovo-sh/kovo`. It hunts shift-left debt — defects that only surface in slow remote/Docker/live
runs instead of `<5s` hermetic loopback tests — records confirmed P0/P1 bugs once, dispatches
guarded fixes without colliding with live streams, and stays 100% silent on green.

All state lives outside the repo (`KOVO_STATE_DIR` / `KOVO_GATE_STATE_DIR`, default
`~/.config/kovo`): atomic shift-left fingerprint ledger + `main-red.lock`. A corrupt ledger fails
the gate with exit `2` and is never silently overwritten.

## Step 1 — `$0` diff-gate

```bash
node scripts/shift-left-gate.mts --json
```

Branch strictly on `action`:

| `action`    | Meaning                                                                             | Do                                                                                                                                         |
| ----------- | ----------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `YIELD`     | `main-red.lock` exists, P0/release wave busy, or non-test delta is below threshold  | Stop **100% silent**. Zero LLM calls, no ledger write, no chat message.                                                                    |
| `RUN_SWEEP` | initial run, unreachable `lastAuditedSha`, delta met, or on-demand Round-N override | Run Steps 2–4. Capture `headSha`, `range`, `activeLeaseFiles`, `knownOpenFingerprints`, and `knownFixedFingerprints` from the gate output. |

Never advance the ledger or run lenses on `YIELD`.

## Step 2 — 12–16 lens Opus fan-out (`AUDIT-FANOUT: a`)

Per `AUDIT-FANOUT: a` ([`cadence-and-autonomy.md`](../room-manager/cadence-and-autonomy.md)),
decompose by real failure surfaces and launch **12–16 disjoint read-only Opus lenses**
(`--mode research`) in ONE cluster batch (`pool-scheduler.mjs` paces admission across
`local` + `kovo-worker-1..3`; never cap to 3–4 lenses and never mix models across sharded
subsystems):

```bash
node scripts/kovo-dispatch.mjs --dag "$SCRATCH/shift-left-lenses.json" --pool auto
```

```json
[
  {
    "stream": "sl-engine-harness-<short-sha>",
    "promptFile": "sl-01-engine-harness.md",
    "model": "opus",
    "mode": "research",
    "out": "sl-01-engine-harness.out.md"
  }
]
```

Cover all 12 core failure surfaces (split large surfaces — e.g. `engine-loop` vs `transcripts`,
`verify-authz` vs `verify-nonauthz`, `scripts-dispatch` vs `scripts-gates`, `foundry-lab` — up
to 16 lenses on wide or Round-N convergence sweeps):

1. `engine-harness-transcripts` — `src/server/engine/**`, `src/server/runtime/agent/**`, durable transcripts
2. `prove-host-choreography` — `src/server/verify/coding-prove/**`, `src/server/verify/**` (kernel files report-only)
3. `codecs-wire-ir` — protocol codecs, wire IR, request/response serializers
4. `auth-cookie-custody` — auth custody, session/cookie jars, credential isolation
5. `browser-sandbox-dood` — `kovo.browser`, worker sandbox, `worker/**`, DooD / `docker-proxy` / seccomp
6. `discovery-surface-triage` — `src/server/core/coverage/**`, `surface-engine.ts`, route enrichment, LLM triage
7. `remediation-repo-exec` — remediation flows, `repoExec`, workspace/patch execution
8. `storage-sqlite-killswitch` — `src/server/storage/**`, `kovo.sqlite`, `process-lock.sqlite`, `run-safety-budgets.ts`, kill-switch
9. `cassettes-failover` — cassette record/playback, provider failover, wire error observability
10. `scripts-gates-merges` — `scripts/**`, `kovo-dispatch.mjs`, `merge-stream.sh`, `pool-scheduler.mjs`, `worker-gate.sh`
11. `ui-rpc-privacy` — `src/components/**`, Web-RPC, telemetry privacy boundary (report-only on privacy invariants)
12. `tests-parity-contracts` — `tests/**`, parity corpus, contract canaries, mock-only/bypass script tests

### Shift-left debt targets (every lens)

Hunt specifically for:

- **Late-failing remote/Docker bugs:** failure modes that only manifest in live remote/Docker/SSH runs instead of `<5s` Rung-1 real-process loopback tests (`.agents/rules/verification-and-dogfood.md`).
- **Silent fallbacks & catch erasure:** empty `catch {}`, swallowed HTTP/wire/provider error bodies, `{}` fallback tool args, or silent truncation.
- **Missing contract & parity tests:** producer/consumer formatters untested against real output, mock-only `scripts/**` tests bypassing `main()`, or engine surface-parity gaps.
- **Dead / unwired / dual paths:** orphaned modules, legacy dual paths not deleted on cutover, or dead flags.
- **Prompt ↔ runtime ↔ skill drift:** stale tool names, parameter mismatches, or drifted stage/cap names.

Every lens brief MUST use defensive QA framing, list `knownOpenFingerprints` +
`knownFixedFingerprints` ("do not re-report"), enforce slice-only reads
(`.agents/rules/context-and-slice-hygiene.md`; no raw logs, bodies, or probe strings), and return
structured rows only:
`{ severity: P0|P1|P2, file, line, symbol, class, summary, failureScenario, rung1Guard, confidence }`.

## Step 3 — Triangulate, dedup & safe auto-fix

1. **Dedup & verify.** Fingerprint each candidate (`file:symbol:class` or explicit `id`) and drop
   anything in `knownOpenFingerprints` / `knownFixedFingerprints`. Trace the exact code path (or
   run a short read-only verifier) before confirming; drop P2s and speculative items.
2. **Record confirmed P0/P1** in the shift-left ledger:

   ```bash
   node scripts/shift-left-gate.mts --record-finding \
     '{"file":"src/server/x.ts","symbol":"fn","class":"silent-fallback","severity":"P1","line":42,"summary":"..."}'
   ```

   Update `status` (`open` -> `in_flight` -> `fixed` | `wont_fix`) and `fixBranch` as fixes progress.

3. **Respect active leases.** Re-run `shift-left-gate.mts --json` right before dispatch if the
   fan-out took long. NEVER dispatch a fix whose lease intersects `activeLeaseFiles` — keep it
   `open` and surface it in Step 4.
4. **Require a `<5s` Rung-1 guard.** Every auto-fix brief MUST include a `<5s` Rung-1
   real-process loopback regression guard in `worker-gate` (real script/wire seam over `127.0.0.1`,
   never mock-only stubs) plus targeted tests and `bash scripts/worker-gate.sh --preflight`.
5. **Enforce routing & governance boundaries:**
   - **Standard non-kernel, non-harness, non-agent-doc fixes:**
     `node scripts/kovo-dispatch.mjs --stream sl-fix-<slug> --prompt-file <brief> --model opus --auto-merge --auto-repair 2`
   - **Confirmation-kernel files (`scripts/kernel-manifest.json` / `src/server/kernel/**`):**
     NEVER blind `--auto-merge`. Route strictly through the R3-05 fresh Opus review lane
     (`--kernel-review`, independent `claude-opus-5-5` review + rejecting FP bypass corpus pin +
     `node scripts/check-kernel-review.ts --fail-on-pending` clean before `scripts/merge-stream.sh`;
     see `.agents/rules/r3-05-kernel-review.md`).
   - **`HARNESS-DESIGN-LAW-SIGN-OFF` surfaces** (Harness Design Laws, compaction, KV-prefix
     mutating middleware, concurrency architecture, turn/phase gating; see
     [`harness-design/SKILL.md`](../harness-design/SKILL.md)): **NEVER auto-edit or auto-dispatch.**
     Record `open` and emit ONE human-only `<pino-action>` card with **NO `recommended` option**.
   - **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`, `NEON-ONLY-AGENT-DOCS: a`):**
     **NEVER let Opus or Codex edit `.agents/**`** (enforced by
     `scripts/check-agent-docs-author.mts`). Split any doc/skill drift fix to a dedicated Gemini
     Neon worker (`swarm(action="add")`, `workspace: "share"`, commit trailer
     `Agent-docs-author: gemini-4-neon`).
   - **Telemetry privacy boundary** (`.agents/rules/telemetry-privacy.md`): report-only unless
     explicitly routed to the telemetry owner with `tests/telemetry-privacy.test.ts` green.

## Step 4 — Close, quiet-on-green & Round-N convergence

Close the sweep once every lens has succeeded (if any lens failed, do NOT mark audited; retry on
the next tick). Pass the `headSha` reported by Step 1 — never a newer `HEAD`:

```bash
node scripts/shift-left-gate.mts --mark-audited <headSha> \
  --summary '{"round":1,"lenses":12,"newP0":0,"newP1":0,"dispatched":0}'
```

- **Quiet-on-green:** `0` new confirmed P0/P1 findings → **100% silent** (post nothing to chat).
- **Non-zero findings:** post ONE concise update (folding any `HARNESS-DESIGN-LAW-SIGN-OFF` items
  into a single human-only `<pino-action>` card with no `recommended` option): per finding list
  fingerprint, severity, one-line summary, Rung-1 guard, and status (`dispatched -> agents/sl-fix-<slug>`,
  `landed <sha>`, `awaiting R3-05 --kernel-review`, `routed -> Neon agent-docs`, `needs human sign-off`,
  or `deferred: overlaps activeLeaseFiles`). No raw diffs, probe strings, or transcripts.
- **On-demand Round-N convergence:** after Round-N fixes merge, re-run Steps 1–4 as Round `N+1`
  until a full 12–16 lens pass reports `0` new confirmed P0/P1 findings.
