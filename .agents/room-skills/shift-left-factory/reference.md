# Shift-Left Factory — 12 Failure Surfaces, Lens Schema & CLI Reference

On-demand reference for [`shift-left-factory/SKILL.md`](SKILL.md).

## 1. The 12 Core Failure Surfaces (expand to 16 on wide / Round-N sweeps)

Split large surfaces (`engine-loop` vs `transcripts`, `verify-authz` vs `verify-nonauthz`, `scripts-dispatch` vs `scripts-gates`, `foundry-lab`) up to 16 disjoint read-only Opus lenses ([`audit-fanout.md`](../room-manager/rules/audit-fanout.md)):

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

## 2. Shift-Left Debt Targets & Lens Brief Contract

Every lens hunts specifically for:

- **Late-failing remote/Docker bugs** that only surface in live remote/Docker/SSH runs instead of `<5s` Rung-1 real-process loopback tests ([`.agents/rules/test-ladder.md`](../../rules/test-ladder.md), [`.agents/rules/script-tests-real-process.md`](../../rules/script-tests-real-process.md)).
- **Silent fallbacks & catch erasure:** empty `catch {}`, swallowed HTTP/wire/provider error bodies, `{}` fallback tool args, silent truncation.
- **Missing contract & parity tests:** untested producer/consumer formatters, mock-only `scripts/**` tests bypassing `main()`, engine surface-parity gaps.
- **Dead / unwired / dual paths:** orphaned modules, undeleted legacy dual paths, dead flags.
- **Prompt ↔ runtime ↔ skill drift:** stale tool names, parameter mismatches, drifted stage/cap names.

Batch manifest shape (`node scripts/kovo-dispatch.mjs --dag "$SCRATCH/shift-left-lenses.json" --pool auto`):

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

Every lens brief MUST use defensive QA framing, list `knownOpenFingerprints` + `knownFixedFingerprints` ("do not
re-report"), enforce slice-only reads (`.agents/rules/context-and-slice-hygiene.md`; zero raw logs, bodies, or probe
strings), and return structured rows only:
`{ severity: P0|P1|P2, file, line, symbol, class, summary, failureScenario, rung1Guard, confidence }`.

## 3. Ledger Recording & Sweep Closing Commands

Record confirmed P0/P1 findings (update `status`: `open` → `in_flight` → `fixed` | `wont_fix` + `fixBranch`):

```bash
node scripts/shift-left-gate.mts --record-finding \
  '{"file":"src/server/x.ts","symbol":"fn","class":"silent-fallback","severity":"P1","line":42,"summary":"..."}'
```

Close once every lens has succeeded (pass Step 1's `headSha`, never a newer `HEAD`; do NOT mark audited if any lens failed):

```bash
node scripts/shift-left-gate.mts --mark-audited <headSha> \
  --summary '{"round":1,"lenses":12,"newP0":0,"newP1":0,"dispatched":0}'
```
