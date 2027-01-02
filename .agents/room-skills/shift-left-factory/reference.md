# Shift-Left Factory — Lens Set, Brief Contract & CLI Reference

On-demand reference for [`shift-left-factory/SKILL.md`](SKILL.md).

## 1. Lens set

Use the gate's `recommendedLenses` (`scopeGlobs` + `focus` per lens, `SHIFT_LEFT_LENSES` in `scripts/shift-left-gate.mts`). A lens that meets a kernel file files a row only for a real case ([New kernel rules need a real miss](../../../AGENTS.md#engineering-defaults)).

## 2. Shift-Left Debt Targets & Lens Brief Contract

Every lens hunts specifically for:

- **Late-failing remote/Docker bugs** that only surface in live remote/Docker/SSH runs instead of `<5s` Rung-1 real-process loopback tests ([`.agents/rules/test-ladder.md`](../../rules/test-ladder.md), [`.agents/rules/script-tests-real-process.md`](../../rules/script-tests-real-process.md)).
- **Silent fallbacks & catch erasure:** empty `catch {}`, swallowed HTTP/wire/provider error bodies, `{}` fallback tool args, silent truncation.
- **Missing contract & parity tests:** untested producer/consumer formatters, mock-only `scripts/**` tests skipping `main()`, engine surface-parity gaps.
- **Dead / unwired / dual paths:** orphaned modules, undeleted legacy dual paths, dead flags.
- **Prompt ↔ runtime ↔ skill drift:** stale tool names, parameter mismatches, drifted stage/cap names.

Batch manifest shape (`node scripts/kovo-dispatch.mjs --dag "$SCRATCH/shift-left-lenses.json" --pool auto`):

```json
[
  {
    "stream": "sl-<lens-id>-<short-sha>",
    "promptFile": "sl-<lens-id>.md",
    "model": "opus",
    "mode": "research",
    "out": "sl-<lens-id>.out.md"
  }
]
```

Every lens brief MUST use defensive QA framing, list `knownOpenFingerprints` + `knownFixedFingerprints` ("do not
re-report"), enforce slice-only reads (`.agents/rules/context-and-slice-hygiene.md`; zero raw logs, bodies, or probe
strings), and return structured rows only (P0/P1 only for [serious bugs](../bug-hunt-factory/SKILL.md#step-3b--prosecutor-pass)):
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
  --summary '{"round":1,"lenses":<n>,"newP0":0,"newP1":0,"dispatched":0}'
```
