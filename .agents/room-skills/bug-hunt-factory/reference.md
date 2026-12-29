# Bug-Hunt Factory — Manifests, Lens Contracts & CLI Reference

On-demand reference for [`bug-hunt-factory/SKILL.md`](SKILL.md).

## 1. Gate Output Fields (`RUN_FULL`) & Thresholds

`node scripts/bug-hunt-gate.mjs --json` counts only non-test paths under `src/`, `scripts/`, `packages/`, `worker/`
(excludes `tests/`, `*.test.*`, merge commits, and docs). Thresholds are tunable via `--min-commits <n>` and
`--min-loc <n>` (keep defaults on recurring cadence).

Key fields returned on `RUN_FULL`:

- `headSha`, `range` (`<lastAuditedSha>..HEAD`, `null` on initial run), `nonTestCommits`, `nonTestChangedLoc`, `thresholds`.
- `lenses`: every lens in `LENSES` (`scripts/bug-hunt-gate.mjs`), dispatched on `opus` ([SKILL.md Step 2](SKILL.md#step-2--wide-fan-out-cadence-dispatch-run_full)).
- `adtDebtHotspots`: top clusters from the `scripts/check-adt-primitive-debt.mts` scan, also attached to the `golden-arch` entry in `lenses`; paste them into that lens prompt and into matching Step 3d briefs.
- `deltaShards`, `hotspotLenses`, `siblingSweeps`: lens scopes per [SKILL.md Step 2](SKILL.md#step-2--wide-fan-out-cadence-dispatch-run_full).
- `activeLeaseFiles` (+ `activeLeaseFilesTruncated`, `worktrees`): dirty files in non-main worktrees — never overlap.
- `knownOpenFingerprints` (`open` | `in_flight`) and `knownFixedFingerprints` (`fixed` | `wont_fix`): paste into every lens prompt as "already tracked, do not re-report".

## 2. Batch Manifest & Lens Prompt Contract

Precompute + pool split: [SKILL.md Step 2](SKILL.md#step-2--wide-fan-out-cadence-dispatch-run_full). Commands:

```bash
# Lens A: remote read-only audit over attached delta shards (each job sets "attach")
node scripts/kovo-dispatch.mjs --dag "$SCRATCH/bug-hunt-delta-shards.json" --pool remote

# lenses + hotspotLenses + siblingSweeps: remote-eligible wide fan-out batch
node scripts/kovo-dispatch.mjs --dag "$SCRATCH/bug-hunt-batch.json" --pool auto
```

```json
[
  {
    "stream": "bh-<lens>-<short-sha>",
    "promptFile": "lens-<lens>.md",
    "model": "opus",
    "mode": "research",
    "out": "lens-<lens>.out.md"
  },
  {
    "stream": "bh-hotspot-<slug>-<short-sha>",
    "promptFile": "hotspot-<slug>.md",
    "model": "opus",
    "mode": "research",
    "out": "hotspot-<slug>.out.md"
  },
  {
    "stream": "bh-sibling-<short-sha>",
    "promptFile": "sibling-sweep.md",
    "model": "opus",
    "mode": "research",
    "out": "sibling-sweep.out.md"
  }
]
```

Every lens prompt MUST:

- frame as defensive QA review of Kovo's own code (no target apps, no live scans);
- **never tell a `--mode research` worker to run shell commands** (`git log`, `git diff`, `rg`, etc. — `--mode research`
  only exposes read-only `Read`/`Grep`/`Glob` tools with no shell);
- for **Lens A (`deltaShards`)**, point at its attached `delta-commits.txt` and assigned `delta-shard-<id>.diff` (paths listed under "Attached Input Files" in the prompt) to inspect via `Read`/`Grep` (never `git diff <range>`);
- state exact `range` / lens scope, inline a short changed-file / commit list for remote lenses (`lenses`, `hotspotLenses`,
  `siblingSweeps`) so remote workers need neither shell nor local scratch files, and list `knownOpenFingerprints` + `knownFixedFingerprints`;
- enforce slice-only reads (`Grep`/`Glob` first, `Read` in 50–150 line ranges; zero raw debug dumps, benchmark logs, or
  concrete probe strings);
- return structured rows only:
  `{ severity: P0|P1|P2, file, line, symbol, class, summary, failureScenario, confidence }`
  (`class` = short kebab-case failure class: `lost-update`, `lease-leak`, `silent-catch`, `unbounded-cap`, `over-veto`, `recall-drop`, ...;
  `over-veto` and `recall-drop` rows also carry `tpTwin` and `cleanTwin`: one-line exchange summaries of the rejected true positive and its clean twin).

## 3c. Proof-Carrying Lens

```bash
node scripts/kovo-dispatch.mjs --stream "bh-proof-<slug>-<short-sha>" --prompt-file "$SCRATCH/proof-<slug>.md" \
  --model opus --mode implement --hold
```

**Over-veto and recall-drop rows (TP-twin proof):** inline this task in the proof brief, since remote workers cannot see scratch files.

1. Read the veto or reject path at HEAD and at the parent commit (`git show <parent>:<path>`); the true positive must be a real flaw on a real-shaped app with clean, host-attested wire evidence.
2. Write the smallest domain-named test under `tests/` (< 5 s, existing corpus or fixture helpers) with both arms: the TP twin asserts it confirms (fails on HEAD if the candidate is right), and the clean twin (flaw removed) asserts it rejects (must pass on HEAD).
3. Run it on HEAD, then run the TP arm on the parent in a scratch worktree (`git worktree add`; `git stash` is banned).
4. Commit the test even though it fails, so the fix stream can reuse it, and end the commit body and final message with one line:

   ```text
   Proof-verdict: {"verdict":"CONFIRMED|REFUTED|INCONCLUSIVE","kind":"over-veto|recall-drop","test":"<path>","failingAssertion":"<one line>","confirmsAtParent":true|false|null,"cleanTwinRejects":true|false,"notes":"<<=3 lines>"}
   ```

   `CONFIRMED` needs the TP arm to fail on HEAD and the clean twin to reject on HEAD; `REFUTED` if the true positive is not a real flaw or its evidence is not wire-attested. For a kernel row, `CONFIRMED` also needs `confirmsAtParent: true`, or a recorded live-app or benchmark miss, given as `"recordedMiss": "<run id and case>"`.

Lease: new test files under `tests/` only; no production code edits.

## 4. Ledger Recording & Closing Commands

Record each confirmed P0/P1 (upserts keep prior fields; update `status`: `open` → `in_flight` → `fixed` | `wont_fix` + `fixBranch`):

```bash
node scripts/bug-hunt-gate.mjs --record-finding \
  '{"file":"src/server/x.ts","symbol":"fn","class":"lost-update","severity":"P1","line":42,"summary":"..."}'
```

Close once ALL lenses returned (pass Step 1's `headSha`, never a newer `HEAD`; do NOT mark audited if any lens failed):

```bash
node scripts/bug-hunt-gate.mjs --mark-audited <headSha> \
  --summary '{"lenses":["delta",<each gate lenses[] id>,"hotspots","sibling-sweeps"],"newP0":0,"newP1":0,"soakOk":true}'
```
