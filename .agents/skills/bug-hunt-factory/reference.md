# Bug-Hunt Factory — Manifests, Lens Contracts & CLI Reference

On-demand reference for [`bug-hunt-factory/SKILL.md`](SKILL.md).

## 1. Gate Output Fields (`RUN_FULL`) & Thresholds

`node scripts/bug-hunt-gate.mjs --json` counts only non-test paths under `src/`, `scripts/`, `packages/`, `worker/`
(excludes `tests/`, `*.test.*`, merge commits, and docs). Thresholds are tunable via `--min-commits <n>` and
`--min-loc <n>` (keep defaults on recurring cadence).

Key fields returned on `RUN_FULL`:

- `headSha`, `range` (`<lastAuditedSha>..HEAD`, `null` on initial run), `nonTestCommits`, `nonTestChangedLoc`, `thresholds`.
- `lenses`: next 2 rotating split-brain lenses, paired `[opus, fable]` (`rotationCursor % 6` over:
  `storage-ui-mcp` → `kernel-replay-narrative` → `c16-protocol-floor` → `real-cve-circularity` →
  `lifecycle-concurrency` → `accel-vel-infra`).
- `activeLeaseFiles` (+ `activeLeaseFilesTruncated`, `worktrees`): dirty files in non-main worktrees — never overlap.
- `knownOpenFingerprints` (`open` | `in_flight`) and `knownFixedFingerprints` (`fixed` | `wont_fix`): paste into every lens prompt as "already tracked, do not re-report".

## 2. Batch Manifest & Lens Prompt Contract

```bash
node scripts/kovo-dispatch.mjs --dag "$SCRATCH/bug-hunt-batch.json" --pool auto
```

```json
[
  {
    "stream": "bh-delta-<short-sha>",
    "promptFile": "lens-a.md",
    "model": "opus",
    "mode": "research",
    "out": "lens-a.out.md"
  },
  {
    "stream": "bh-<lens0>-<short-sha>",
    "promptFile": "lens-b.md",
    "model": "opus",
    "mode": "research",
    "out": "lens-b.out.md"
  },
  {
    "stream": "bh-<lens1>-<short-sha>",
    "promptFile": "lens-c.md",
    "model": "fable",
    "mode": "research",
    "out": "lens-c.out.md"
  }
]
```

Every lens prompt MUST:

- frame as defensive QA review of Kovo's own code (no target apps, no live scans);
- state exact `range` / lens scope and list `knownOpenFingerprints` + `knownFixedFingerprints`;
- enforce slice-only reads (grep first, 50–150 line ranges; zero raw debug dumps, benchmark logs, or concrete probe strings);
- return structured rows only:
  `{ severity: P0|P1|P2, file, line, symbol, class, summary, failureScenario, confidence }`
  (`class` = short kebab-case failure class: `lost-update`, `lease-leak`, `silent-catch`, `unbounded-cap`, ...).

## 3. On-Demand Full 8-Lens Milestone Sweep

Only when explicitly requested or after a major council landing (not recurring cadence):

- Lens A (delta since `lastAuditedSha` or named milestone base);
- all 6 split-brain lenses at once (alternating `opus` / `fable`);
- 2 cross-family read-only seats: Gemini 4 Carbon High + Gemini 4 Neon XHigh (same structured prompt);
- 100-seed Synth-LLM soak (`--seeds 50` per policy: `chaos-fuzzer`, `adversarial-liar`).
- Close with `--advance-rotation 0` so recurring rotation continues in place.

## 4. Ledger Recording & Closing Commands

Record each confirmed P0/P1 (upserts keep prior fields; update `status`: `open` → `in_flight` → `fixed` | `wont_fix` + `fixBranch`):

```bash
node scripts/bug-hunt-gate.mjs --record-finding \
  '{"file":"src/server/x.ts","symbol":"fn","class":"lost-update","severity":"P1","line":42,"summary":"..."}'
```

Close once ALL lenses returned (pass Step 1's `headSha`, never a newer `HEAD`; do NOT mark audited if any lens failed):

```bash
node scripts/bug-hunt-gate.mjs --mark-audited <headSha> --advance-rotation 2 \
  --summary '{"lenses":["delta","<lens0>","<lens1>"],"newP0":0,"newP1":0,"soakOk":true}'
```
