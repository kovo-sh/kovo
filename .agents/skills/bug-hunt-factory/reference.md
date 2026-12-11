# Bug-Hunt Factory — Manifests, Lens Contracts & CLI Reference

On-demand reference for [`bug-hunt-factory/SKILL.md`](SKILL.md).

## 1. Gate Output Fields (`RUN_FULL`) & Thresholds

`node scripts/bug-hunt-gate.mjs --json` counts only non-test paths under `src/`, `scripts/`, `packages/`, `worker/`
(excludes `tests/`, `*.test.*`, merge commits, and docs). Thresholds are tunable via `--min-commits <n>` and
`--min-loc <n>` (keep defaults on recurring cadence).

Key fields returned on `RUN_FULL`:

- `headSha`, `range` (`<lastAuditedSha>..HEAD`, `null` on initial run), `nonTestCommits`, `nonTestChangedLoc`, `thresholds`.
- `lenses`: all rotating split-brain lenses in `LENSES`, all pinned to regular `opus` (`storage-ui-mcp`,
  `kernel-replay-narrative`, `c16-protocol-floor`, `real-cve-circularity`, `lifecycle-concurrency`, `accel-vel-infra`).
- `deltaShards`: sharded diff partitions for Lens A so each local delta seat inspects a bounded slice (`$SCRATCH/delta-shard-<id>.diff`).
- `hotspotLenses`: dedicated read-only regular `opus` lenses for high-churn/high-risk directories (currently `src/server/verify` and `scripts/lib`).
- `siblingSweeps`: every P0/P1 fixed since the last audit gets a whole-repo sweep for the same defect shape on its first hit.
- `activeLeaseFiles` (+ `activeLeaseFilesTruncated`, `worktrees`): dirty files in non-main worktrees — never overlap.
- `knownOpenFingerprints` (`open` | `in_flight`) and `knownFixedFingerprints` (`fixed` | `wont_fix`): paste into every lens prompt as "already tracked, do not re-report".

## 2. Batch Manifest & Lens Prompt Contract

All audit lenses run on **regular `--model opus`, `--mode research`, `--effort high`** (Fable removed per the routine-audit
rule in `routing-ladder.md`; automatic reactive Tier-1.5 `opus-cyber` fallback on genuine `exit=42`; zero Gemini burn on
recurring cadence; ~15–20 regular `opus` sessions per 2-hour cycle).

Before dispatching, the **host** MUST precompute Lens A's delta files into the run's scratch directory — `--mode research`
is strictly read-only (`Read`/`Grep`/`Glob`, **no shell**), so a worker told to run `git log` or `git diff` returns empty findings:

```bash
SCRATCH="scratch/bug-hunt/<short-sha>" && mkdir -p "$SCRATCH"
git log --no-merges --format='%h %s' <range> -- src scripts packages worker > "$SCRATCH/delta-commits.txt"
# One git diff file per shard in gate output `deltaShards`:
git diff -w <range> -- <shard-paths> ':!**/*.test.*' ':!tests' > "$SCRATCH/delta-shard-<id>.diff"
```

Dispatch **Lens A (`deltaShards`) with `--pool local`** (remote pool workers cannot see untracked local scratch files unless
shipped with the job, and `kovo-dispatch.mjs` applies `--pool` at the CLI level rather than per DAG job) in parallel with
the remote-eligible `--dag` batch on `--pool auto` (every rotating lens in `LENSES`, `hotspotLenses`, and `siblingSweeps`):

```bash
# Lens A: local read-only audit over host-precomputed delta shards
node scripts/kovo-dispatch.mjs --dag "$SCRATCH/bug-hunt-delta-shards.json" --pool local

# Rotating lenses + hotspotLenses + siblingSweeps: remote-eligible wide fan-out batch
node scripts/kovo-dispatch.mjs --dag "$SCRATCH/bug-hunt-batch.json" --pool auto
```

```json
[
  {
    "stream": "bh-<lens>-<short-sha>",
    "promptFile": "lens-<lens>.md",
    "model": "opus",
    "mode": "research",
    "effort": "high",
    "out": "lens-<lens>.out.md"
  },
  {
    "stream": "bh-hotspot-<slug>-<short-sha>",
    "promptFile": "hotspot-<slug>.md",
    "model": "opus",
    "mode": "research",
    "effort": "high",
    "out": "hotspot-<slug>.out.md"
  },
  {
    "stream": "bh-sibling-<short-sha>",
    "promptFile": "sibling-sweep.md",
    "model": "opus",
    "mode": "research",
    "effort": "high",
    "out": "sibling-sweep.out.md"
  }
]
```

Every lens prompt MUST:

- frame as defensive QA review of Kovo's own code (no target apps, no live scans);
- **never tell a `--mode research` worker to run shell commands** (`git log`, `git diff`, `rg`, etc. — `--mode research`
  only exposes read-only `Read`/`Grep`/`Glob` tools with no shell);
- for **Lens A (`deltaShards`)**, point directly at the host-precomputed `$SCRATCH/delta-commits.txt` and its assigned
  `$SCRATCH/delta-shard-<id>.diff` path to inspect via `Read`/`Grep` (never `git diff <range>`);
- state exact `range` / lens scope, inline a short changed-file / commit list for remote lenses (rotating, `hotspotLenses`,
  `siblingSweeps`) so remote workers need neither shell nor local scratch files, and list `knownOpenFingerprints` + `knownFixedFingerprints`;
- enforce slice-only reads (`Grep`/`Glob` first, `Read` in 50–150 line ranges; zero raw debug dumps, benchmark logs, or
  concrete probe strings);
- return structured rows only:
  `{ severity: P0|P1|P2, file, line, symbol, class, summary, failureScenario, confidence }`
  (`class` = short kebab-case failure class: `lost-update`, `lease-leak`, `silent-catch`, `unbounded-cap`, ...).

## 3. On-Demand Milestone Sweep

Only when explicitly requested or after a major council landing (not recurring cadence):

- Wide fan-out already runs Lens A (`deltaShards`), all rotating lenses in `LENSES`, `hotspotLenses`, and `siblingSweeps`
  on regular `opus` every cycle;
- milestone adds the 2 cross-family read-only Gemini seats: Gemini 4 Carbon High (`gemini-4-carbon-high`) + Gemini 4 Neon
  XHigh (`gemini-4-neon-xhigh`) with the same structured prompt;
- 100-seed Synth-LLM soak (`--seeds 50` per policy: `chaos-fuzzer`, `adversarial-liar`);
- close with `--advance-rotation 0`.

## 3b. Prosecutor Pass

For each cluster of high-confidence P2 findings from Step 2, dispatch one regular `opus` `--mode research` seat tasked to
build a concrete failing scenario:

- if a concrete failing scenario is established, promote the finding to P1 (record via `--record-finding`) and route it to
  Step 3c;
- otherwise drop it (do not record speculative P2s).

## 3c. Proof-Carrying Lens

For each P1 candidate, dispatch one `opus` `--mode implement` job with `--hold` on a throwaway `bh-proof-<sha>` branch to
write a failing test or a base-vs-head harness:

```bash
node scripts/kovo-dispatch.mjs --stream "bh-proof-<short-sha>" --prompt-file "$SCRATCH/proof-<slug>.md" \
  --model opus --mode implement --hold
```

- Its result decides confirmation (reproducing failing test / base-vs-head harness → confirmed P1; non-repro → drop).
- The fix stream reuses the proof test as its regression guard, and the throwaway `bh-proof-<sha>` branch never merges.

## 4. Ledger Recording, Auto-Fix & Closing Commands

Record each confirmed P0/P1 (upserts keep prior fields; update `status`: `open` → `in_flight` → `fixed` | `wont_fix` + `fixBranch`):

```bash
node scripts/bug-hunt-gate.mjs --record-finding \
  '{"file":"src/server/x.ts","symbol":"fn","class":"lost-update","severity":"P1","line":42,"summary":"..."}'
```

Dispatch non-kernel auto-fixes with `--preflight-review` so a fresh Opus reviews the fix diff before it lands (kernel fixes
stay on R3-05 `--allow-kernel --kernel-review` and are never blind-landed):

```bash
node scripts/kovo-dispatch.mjs --stream "bh-fix-<slug>" --prompt-file "$SCRATCH/fix-<slug>.md" \
  --model opus --preflight-review --auto-repair 2
```

Close once ALL lenses returned (pass Step 1's `headSha`, never a newer `HEAD`; do NOT mark audited if any lens failed;
pass `--advance-rotation 0` since all lenses run each cycle):

```bash
node scripts/bug-hunt-gate.mjs --mark-audited <headSha> --advance-rotation 0 \
  --summary '{"lenses":["delta","storage-ui-mcp","kernel-replay-narrative","c16-protocol-floor","real-cve-circularity","lifecycle-concurrency","accel-vel-infra","hotspots","sibling-sweeps"],"newP0":0,"newP1":0,"soakOk":true}'
```
