---
name: hygiene-and-retro
description: >-
  Daily 06:00 local (off-peak) Hygiene, Vestigial Code Sweep & Productivity
  Retro playbook for the room host / coordinator, also invocable on demand
  ("run hygiene retro", "vestigial sweep", "velocity retro"). Every night it
  runs the fast `$0`-LLM check of ALL Playbooks A–H, stays silent when all are
  green, and on any red surfaces one morning card plus Opus fix workers.
  A velocity retro, B vestigial sweep, C test health, D baseline ratchet,
  E prompt/runtime/skill drift, F pool GC, G warm-farm / cassette freshness,
  H AGENTS.md + skill meta-hygiene, I idle-cluster single-read file diet.
  Deep sweeps fan out 6–12 read-only Opus lenses in one
  `kovo-dispatch.mjs --batch`; heavy work yields to an active P0 wave.
---

# Hygiene, Vestigial Code Sweep & Productivity Retro

The room host or coordinator runs this skill. It runs every day at **06:00
local**, when no humans are steering and the merge queue is quiet. It is also
the playbook for an on-demand "retro" or "sweep" request. Every heavy step is
delegated, read-only by default, and leaves no trace in chat on green days.

> Loaded alongside [`coordinator/SKILL.md`](../coordinator/SKILL.md) and
> [`room-manager/SKILL.md`](../room-manager/SKILL.md). It never overrides the
> [3-tier ladder](../room-manager/dispatch-and-routing.md): Opus via
> `scripts/kovo-dispatch.mjs`, Gemini Neon only on `exit 42`, OpenCode last.

## Scheduling

- **Daily trigger:** a room-host timer at `0 6 * * *` local (`CronCreate` or a systemd timer), prompt "run hygiene-and-retro".
- **Cadence:** every playbook has a nightly `$0` check (next section); the Monday column's deep LLM passes also
  run on any night that playbook's `$0` check is red.

  | Playbook | Daily 06:00 (`$0` check, always) | Monday 06:00 / post-milestone / on red |
  | :--- | :--- | :--- |
  | A — velocity retro | A1 metrics check | lenses on anomaly; Monday deep lens pass |
  | B — vestigial sweep | B0 unwired / keep-unwired / ledger-age check | 6+ slices |
  | C — test suite health | C1 slow list, C2 census, C3 new flakes, C4 quarantine expiry | C1/C2/C4 lens pass |
  | D — downward ratchet | D0 baseline checks + slack | ratchet branch |
  | E — prompt ↔ runtime ↔ skill drift | E0 `sys-contract-canary` | full lens pass; also after any tool-schema / prompt merge |
  | F — worktree / Docker / log GC | F GC (every pool node) + disk / pool reachability | yes |
  | G — warm-farm & cassette freshness | G1–G3 | yes |
  | H — `AGENTS.md` & skills meta-hygiene | H1 byte budget + H3 stale citations | H2 lenses + H4 diet branch |
| I — single-read file diet | I gate (also `30 */2 * * *` idle-cluster daemon) | Opus modularization splits on `DISPATCH` |

  A milestone merge is a release cut or a P0 acceptance gate flipping green.
- **On demand:** run the same steps. Step 0 still applies.

## Nightly `$0` sweep — ALL Playbooks A–H (every night, unconditional)

Every 06:00 run executes the fast `$0`-LLM check of **all eight playbooks**, whatever the weekday and whatever
Step 0 reports: read-only, no model calls, seconds (F deletes GC targets only after its dry-run). Step 0 "busy"
defers only the **fixes** and the deep fan-out, never the checks. Each check prints one structured JSON line,
classified `green` or `red`; **drift** (baseline slack, stale citations, a stale image) counts as red.

| Playbook | `$0` check (structured output only) | Green when |
| :--- | :--- | :--- |
| A | A1 metrics check | `status: "GREEN"` |
| B | B0: `node scripts/check-unwired.ts --json` (`ok`, `newUnwiredExports`, `invalidKeepUnwired`, `staleKeepUnwired`, `staleDocCitations`) + count `open` rows older than 14 days in `~/.config/kovo/vestigial-ledger.md` | `ok`, the four arrays empty, `0` stale open rows |
| C | C1 one-liner (`>10s` files), C2 `node scripts/lib/fast-test-batches.mjs --json`, C3 one-liner, C4 `bash scripts/run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json` | no new `>10s` file vs last night, `isolated` not up, `0` unrouted new flakes, C4 exit `0` |
| D | D0: `node scripts/check-unwired.ts --json` (`resolvedBaselineExports`), `node scripts/check-function-growth.ts --baseline --json` (`baselineEval.unprunedShrinkCount`), `node scripts/check-empty-catch.ts --json` (`retiredByFile`) | all `ok` **and** no slack (all three empty / `0`) |
| E | E0: `node --test tests/sys-contract-canary.test.ts` (~5s) | pass |
| F | F1–F5 dry-run counts + deletes, `df` free on `/` (every pool node), `node scripts/pool-scheduler.mjs status --json` | nothing refused, `>= 15%` disk free per node, every pool node `online` |
| G | G1 farm status, G2 image freshness, G3 cassette playback | farm `3/3`, image fresh, cassettes pass |
| H | H1 byte budget + H3 stale citations | not `warn`/`over`, `stale: 0` |

- **ALL of A–H green → silent.** Write the 6 log lines (A3) and post nothing.
- **Any red → one morning card + Opus fixes.** Fold every red playbook into the single A4 card (one row each:
  metric, proposed fix branch); for each red with a concrete mechanism, dispatch an Opus implement worker on its
  playbook's fix path (A4 step 2 flakes, B Tier-A batch proposal, C
  `agents/test-batch-*`, D `agents/ratchet-<date>`, E drift batch, F refused
  step on the card only, G G1–G2 retries then card, H `agents/meta-hygiene-<date>` via Gemini Neon per `NEON-ONLY-AGENT-DOCS: a`).
  The deep lenses of every red playbook join the one 06:00 fan-out batch.
- **Busy (Step 0):** still run and log all eight checks; reds go on the card marked `queued behind P0`, fixes
  dispatch only once the P0 queue is empty. Kernel / telemetry rows stay report-only (Step 0).

## Broad fan-out rule (deep sweeps & audits)

06:00 is off-peak and Opus quota is abundant: every deep sweep or audit (A4 deep pass, B, C full pass, E, H)
launches **6–12 parallel read-only Claude Opus lenses** in one background batch, paced by `--pool auto` live +
predicted headroom (`scripts/pool-scheduler.mjs`), not a static cap:

```bash
node scripts/kovo-dispatch.mjs --pool auto --batch lenses.json   # 6–12 jobs total, e.g.
# [{"stream":"b-engine","promptFile":"<brief>","mode":"research","out":"<out>"},
#  {"stream":"e-drift-foundry","promptFile":"<brief>","mode":"research","targetMirror":"/abs/foundry","out":"<out>"}]
```

- **Cover all three layers** with narrow lenses (sharper, grep-provable rows): `guardian` (`src/`, `scripts/`,
  `.agents/skills/`), `foundry` (`"targetMirror"`), and test/CI (`tests/`, `scripts/worker-gate.sh`,
  `scripts/run-fast-tests.sh`, `.github/workflows/`). Due playbooks share one batch (e.g. 6 B + 2 C + 2 E + 2 H).
- **Still bounded:** every lens is `--mode research` (read-only), gets a narrow scope plus the structured metrics
  only, and returns a ≤30-line structured table. No raw logs, bodies, test strings, or secrets (AGENTS.md
  *Gemini Coding Guidelines*). `exit 42` follows the normal ladder.
- **Step 0 still wins for heavy work:** a busy P0/release wave defers the fan-out to the next 06:00 (the nightly
  `$0` checks still run). Quota is abundant; merge bandwidth is not.

## 0. Busy / P0 guardrail (always first, ~1s)

Before doing anything heavy, check whether a P0 recall or release wave is live:

```bash
node -e '
const fs=require("fs"),os=require("os"),p=require("path");const S=process.env.KOVO_STATE_DIR||p.join(os.homedir(),".config/kovo");
const r=Object.values(JSON.parse(fs.readFileSync(p.join(S,"worker-registry.json"),"utf8")).workers||{}).filter(w=>w.status==="running");
const q=(()=>{try{return JSON.parse(fs.readFileSync(p.join(S,"merge-queue-state.json"),"utf8")).queue?.ready?.length||0}catch{return 0}})();
const red=fs.existsSync(p.join(S,"main-red.lock"));const pr=fs.readFileSync(p.join(S,"priorities.md"),"utf8").split("<!-- AUTO:LIVE-END -->").pop();
console.log(JSON.stringify({runningWorkers:r.length,mergeReady:q,mainRed:red,p0Open:/\bP0\b|release cut|RELEASE/.test(pr)}))'
```

- **Busy** means any of: `runningWorkers > 0` on a P0 or release stream,
  `mergeReady > 0`, `mainRed`, or an open P0 / release item in the curated
  (non-AUTO) part of `priorities.md`. When busy, **defer Playbook B, the deep
  lenses, and fix dispatch to the next 06:00**. Always run the nightly `$0`
  A–H checks and write their log lines. Never queue hygiene branches ahead of P0 merges, and
  never consume merge bandwidth that P0 work needs (AGENTS.md *Meta-process*
  §7).
- **Never touch** `src/server/kernel/*`, any confirmation-kernel file
  (`scripts/kernel-manifest.json` / `CONFIRMATION_KERNEL_FILE_RE`), or the
  telemetry privacy surface (`src/server/orchestration/telemetry/*`,
  `tests/telemetry-privacy.test.ts`, AGENTS.md *Telemetry privacy invariant*).
  If a lens or slice flags something there, record it in the ledger as
  `kernel-review-needed` or `telemetry-owner-needed` and leave the code alone.
  That work goes through the R3-05 lane or the telemetry owner, never this
  skill (Playbook I kernel splits ARE that lane: `--kernel-review`).
- Never push, never touch `main` directly. Every change lands through
  `scripts/merge-stream.sh <branch>`.

## Playbook A — Telemetry-grounded velocity retro (daily)

### A1. Structured metrics check (~1s, `$0` LLM, zero raw logs)

Run this check from a repo checkout (it reads `scripts/unwired-baseline.json`
and `git`). It parses **only** structured state: `worker-registry.json`
fields, one-line `worker-gate:` / `run-fast-tests:` / `run-static-checks:`
summary lines from merge logs, and `type` counts plus `swarm` `add` call
arguments from the room transcript. It never prints bodies, prompts, briefs,
diffs, or test output (`unjustified_gemini_spawns` reports worker names only).
Set `RETRO_HOURS=168` for the weekly run.
`KOVO_ROOM_TRANSCRIPT` is the room's `transcript.jsonl` and is optional
(skipped when unset or missing).

```bash
node -e "$(cat <<'JS'
const fs=require('fs'),path=require('path'),cp=require('child_process');
const S=process.env.KOVO_STATE_DIR||path.join(require('os').homedir(),'.config/kovo');
const H=+(process.env.RETRO_HOURS||24),T0=Date.now()-H*36e5;
const q=(a,p)=>{if(!a.length)return 0;const s=[...a].sort((x,y)=>x-y);return s[Math.min(s.length-1,Math.floor(p*s.length))]};
// workers: exit-42 rate + straggler ratio from the registry (never the raw worker-logs)
const W=Object.values(JSON.parse(fs.readFileSync(path.join(S,'worker-registry.json'),'utf8')).workers||{})
  .filter(w=>w.finishedAt&&Date.parse(w.finishedAt)>=T0);
const dur=W.map(w=>(Date.parse(w.finishedAt)-Date.parse(w.startedAt))/6e4),p50=q(dur,.5),p90=q(dur,.9);
const e42=W.filter(w=>w.exitCode===42).length;
// merge gate: summary lines only; flake = fast-test FAIL (no static FAIL) then same-branch PASS within 20 min
const D=path.join(S,'merge-logs'),runs=[];
for(const f of fs.existsSync(D)?fs.readdirSync(D):[]){const st=fs.statSync(path.join(D,f));if(st.mtimeMs<T0)continue;
  const L=fs.readFileSync(path.join(D,f),'utf8').split('\n').filter(l=>/^(worker-gate|run-fast-tests|run-static-checks): (PASS|FAIL)/.test(l));
  const g=L.find(l=>l.startsWith('worker-gate:'));
  if(g)runs.push({b:f.replace(/-\d{8}T.*$/,''),t:st.mtimeMs,pass:/: PASS/.test(g),
    stat:L.some(l=>/^run-static-checks: FAIL|FAIL-FAST/.test(l)),test:L.some(l=>/^run-fast-tests: FAIL/.test(l))})}
runs.sort((a,b)=>a.t-b.t);let fl=0;
runs.forEach((r,i)=>{const n=runs.slice(i+1).find(x=>x.b===r.b);if(r.test&&!r.stat&&n&&n.pass&&n.t-r.t<12e5)fl++});
// room transcript: event-type counts + unjustified_gemini_spawns (OPUS-GUARD: swarm add, model gemini-*,
// excluding read-only c*-carbon/c*-neon seats, NEON-ONLY-AGENT-DOCS agent-docs workers, and proven exit=42)
const tx={},TP=process.env.KOVO_ROOM_TRANSCRIPT,hasTx=!!(TP&&fs.existsSync(TP)),ugW=[],ugSeen=new Set();
const adds=(v,o=[])=>{if(typeof v==='string'&&/^\s*\{/.test(v)){try{v=JSON.parse(v)}catch{return o}}
  if(v&&typeof v==='object'){if(v.action==='add'&&/^gemini-/i.test(String(v.model||'')))o.push(v);else for(const c of Object.values(v))adds(c,o)}return o};
const proven=a=>{const b=JSON.stringify(a);return(/NEON-ONLY-AGENT-DOCS|Agent-docs-author:\s*gemini-4-neon/i.test(b))||(/\bexit=42\b/.test(b)&&/worker-logs\/[^\s"'`]+\.log\b/.test(b)&&/[^\s"'`]+\.kovo-handoff\.json\b/.test(b))};
if(hasTx)for(const l of fs.readFileSync(TP,'utf8').split('\n')){try{const e=JSON.parse(l);
  if(Date.parse(e.timestamp||e.ts||0)>=T0){const k=e.type||e.kind||'?';tx[k]=(tx[k]||0)+1;
    for(const a of adds(e)){const n=String(a.name||'?'),id=JSON.stringify(a);if(ugSeen.has(id))continue;ugSeen.add(id);
      if(/^c[\w-]*-(carbon|neon)$/i.test(n)&&a.workspace!=='share')continue;if(!proven(a))ugW.push(n)}}}catch{}}
const sh=c=>{try{return cp.execSync(c,{encoding:'utf8',stdio:['ignore','pipe','ignore'],timeout:2e4})}catch(e){return String(e.stdout||'')}};
const pend=+(sh('node scripts/check-kernel-review.ts --list-pending').match(/\((\d+) open kernel post-reviews?/)||[,-1])[1];
const nb=j=>{try{const b=JSON.parse(j);return['baselinedExports','ticketedAdditions','keepUnwired'].reduce((s,k)=>s+(b[k]||[]).length,0)}catch{return NaN}};
const old=sh(`git rev-list -1 --before=${H}.hours main`).trim();
const ub=nb(fs.readFileSync('scripts/unwired-baseline.json','utf8'))-(old?nb(sh(`git show ${old}:scripts/unwired-baseline.json`)):NaN);
const m={hours:H,workers:W.length,exit42Pct:+(W.length?100*e42/W.length:0).toFixed(1),p50Min:+p50.toFixed(1),p90Min:+p90.toFixed(1),
  p90p50:+(p50?p90/p50:0).toFixed(2),gateRuns:runs.length,gatePass:runs.filter(r=>r.pass).length,staticFails:runs.filter(r=>r.stat).length,
  testFails:runs.filter(r=>r.test).length,flakes:fl,flakePct:+(runs.length?100*fl/runs.length:0).toFixed(1),
  postReviewPending:pend,unwiredBaselineDelta:ub,unjustified_gemini_spawns:hasTx?ugW.length:null,
  unjustifiedGeminiWorkers:[...new Set(ugW)].slice(0,20),transcript:tx};
const bad=[m.exit42Pct>=5&&'exit42',m.flakePct>=2&&'flakes',m.p90p50>=2.5&&'stragglers',
  m.postReviewPending!==0&&'post-review',!(m.unwiredBaselineDelta<=0)&&'unwired-growth',
  m.unjustified_gemini_spawns>0&&'unjustified-gemini'].filter(Boolean);
console.log(JSON.stringify({...m,status:bad.length?'ANOMALY':'GREEN',anomalies:bad}));
JS
)"
```

### A2. Health thresholds (all must hold for GREEN)

| Metric | Green | Anomaly lens |
| :--- | :--- | :--- |
| `exit42Pct` (Tier 2 handoffs / finished workers) | `< 5%` | `workers/stragglers` |
| `flakePct` (fast-test FAIL → same-branch PASS ≤20 min, no static fail / gate runs) | `< 2%` | `merge/flakes` |
| `p90p50` (worker wall-clock p90 / p50) | `< 2.5x` | `workers/stragglers` + `coordinator/kovo-worker-1` |
| `postReviewPending` (`check-kernel-review.ts --list-pending`) | `0` (`-1` = check failed → anomaly) | report only (R3-05 lane owns it) |
| `unwiredBaselineDelta` (`scripts/unwired-baseline.json` entries vs `main` `RETRO_HOURS` ago) | `<= 0` | Playbook B (`scripts/skills` + owning slice) |
| `unjustified_gemini_spawns` (room-transcript `swarm` `add` calls with `model` `gemini-*` excluding read-only `c*-carbon`/`c*-neon` seats, `NEON-ONLY-AGENT-DOCS: a` agent-docs workers, and briefs citing `exit=42` + `worker-logs/…log` + `.kovo-handoff.json`; `null` = no transcript) | `0` (**`> 0` trips the morning anomaly card**) | `coordinator/kovo-worker-1` (orchestration waste) + card lists `unjustifiedGeminiWorkers` |

Static `FAIL-FAST` guards (kernel-guards ratchet, unwired-export, trailer lint) are deterministic worker errors,
not flakes: count them in `staticFails`; a recurring guard is a skill or brief gap for the
`coordinator/kovo-worker-1` lens.

`unjustified_gemini_spawns` enforces `OPUS-GUARD: a` ([`dispatch-and-routing.md` §2](../room-manager/dispatch-and-routing.md#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a)): agent-docs-only Gemini Neon spawns (`AGENTS.md`, `CLAUDE.md`, `.agents/**`, `NEON-ONLY-AGENT-DOCS: a`) are explicitly authorized and NOT counted, and read-only `consult-neon` stays uncounted. No other "quick/tiny/user-doc/non-kernel" exemptions. Always set
`KOVO_ROOM_TRANSCRIPT` on the nightly run (`null` = not run, logged `n/a`); trips name workers (never briefs) and recommend `scripts/kovo-dispatch.mjs`.

### A2b. `$0` 5-tripwire velocity gate (daily 06:00 retro + 6h Velocity Kaizen cron)

Run `node scripts/velocity-gate.mjs --json` (default `--window-hours 6`; use
`--window-hours 24` inside the daily retro) both in Playbook A and in the
6-hour Velocity Kaizen cron (`0 */6 * * *`). It reads only structured
telemetry (merge-log status lines, `main-red.lock` age, worker-log
`POOL_WAIT`/`POOL_FLOOR` markers, `scripts/fast-test-timings.json`), never
raw bodies. Missing telemetry is `sampleCount: 0`, which is green.

| Tripwire | Trips when |
| :--- | :--- |
| `merge_median_sec` | `>= 3` merges and median `elapsed` `> 75s` |
| `merge_bounce_rate` | `>= 4` merges and `GATE_FAILED`/`BASE_MOVED`/`CONFLICT` share `> 0.20` |
| `red_lock_stall_min` | `main-red.lock` held (+ GHA `timed_out` minutes unless `--skip-gh`) `> 10m` |
| `pool_saturation_rate` | `>= 4` worker logs and `POOL_WAIT`/`POOL_FLOOR` share `> 0.30` |
| `slow_fast_test_sec` | slowest fast-test file `> 15s` (excludes `// @isolated`, `tests/ui/`, `allowSlow`) |

- **`action === "GREEN"`:** stay **100% silent**. Spend `$0` LLM and make
  ZERO edits to `scripts/`.
- **`action === "TRIPPED"`:** yield (log only) while a P0 release cut or an
  active big-bang cutover is in flight. Otherwise dispatch **ONE** targeted
  Opus fix (`scripts/kovo-dispatch.mjs`) scoped strictly to
  the exact tripped metric `id` and its `detail`. If the fix would change core
  merge/CI policy (merge-stream gating, red-lock rules, pool sizing), surface
  one `<pino-action>` proposal card instead of dispatching.

### A3. Green night (ALL of A–H green): silent

Append exactly **6 lines** to `~/.config/kovo/priorities.md` under a
`## Hygiene retro log` heading **below** `<!-- AUTO:LIVE-END -->`. Create the
heading if it is missing. Never write inside the AUTO:LIVE markers.

```text
- 2026-12-04 06:00 retro GREEN (24h): workers=<n> exit42=<x>% p50/p90=<a>/<b>m (<r>x)
  gate: runs=<n> pass=<n> static=<n> test=<n> flakes=<n> (<x>%)
  kernel post-review pending=0 · unwired-baseline delta=<d> · unjustified_gemini_spawns=<0|n/a>
  transcript: <top 3 event types with counts, or "n/a">
  nightly A–H: A=ok B=ok C=ok D=ok E=ok F=ok G=ok H=ok · C2 isolated=<n>/<fast> · F GC=<GB> local/w1 · G farm=<up>/3 cassettes=<pass>/<n>
  next: <Playbook B due date | deferred (P0 busy)>
```

Keep only the most recent 7 entries (42 lines) and trim older ones. **Post
nothing to chat** (room-manager B2: no change, no message).

### A4. Anomaly (A red, or any of B–H red): lenses, auto-fix, one card

Steps 1–2 are A's own lenses and flake fixes. Reds from B–H take their
playbook's fix path (nightly sweep table) in the same batch and fold into the
same step-3 card.

1. **Dispatch the lenses in parallel** as one background batch. Each lens is
   read-only (`--mode research`) and gets only the metrics JSON plus the lens
   brief. Do not paste logs into the brief.

   ```bash
   node scripts/kovo-dispatch.mjs --pool auto --batch retro-lenses.json
   # 3 "mode": "research" jobs: retro-stragglers, retro-flakes, retro-coord
   ```

   | Lens | Question | Returns (structured, ≤30 lines) |
   | :--- | :--- | :--- |
   | `workers/stragglers` | Why did the p90 workers or the `exit 42` handoffs take long or stop? Look at brief scope, file lease size, cold `tsc`, OOM, and safety-stop class. | `{branch, durMin, cause class, fix lease}` |
   | `merge/flakes` | Which test files went FAIL→PASS without a code change? Is the cause order, time, port, shared state, or a timeout? | `{test file, failure class, root-cause file:line, proposed deterministic fix}` |
   | `coordinator/kovo-worker-1` | Look for orchestration waste: lockstep straggler waits, serial merges, gates run twice, idle dispatch gaps, recurring static `FAIL-FAST` brief gaps, and `kovo-worker-1` warm-farm idle or utilization. | `{waste class, minutes lost, rule or skill edit to propose}` |

   Lenses may grep their own log slices internally but return only the structured summary (zero raw bodies,
   test strings, or secrets). An `exit 42` lens follows the normal ladder.

2. **Auto-fix concrete gate flakes.** Each `merge/flakes` row with a concrete root cause (file:line + a
   deterministic fix) gets one implement worker on `agents/fix-gate-flake-<slug>` (`fix(gate):` /
   `test(worker-gate):`). Fix the mechanism (deterministic ordering, isolated state, injected clocks); never bump
   timeouts or add retries, and quarantine (per `tests/QUARANTINE.json` rules) only when the fix is intractable. Gate-repair commits are **`tests/` only**
   unless they carry `Kernel-change:` + `Reviewed-by:` (R3-05 §4). Merge them
   through `scripts/merge-stream.sh` only when the P0 queue is empty.
   Stragglers and coordinator findings are **proposals**, not auto-fixes.

3. **Surface exactly one morning card**, unfenced in the real message. It
   folds the coupled choices into a single decision. Set `supersedes` to
   yesterday's retro card if it is still open. Illustrative shape:

   ```xml
   <pino-action tag="RETRO-2026-12-04" question="06:00 retro: flakes 15.6%, p90/p50 2.8x, exit42 5%. Apply?" supersedes="RETRO-2026-12-03">
     <option key="a" recommended>Merge the 2 flake fixes + adopt the 1 proposed pacing rule</option>
     <option key="b">Merge the flake fixes only</option>
     <option key="c">Hold everything until the P0 wave lands</option>
   </pino-action>
   ```

   Also append the 6-line log entry (status `ANOMALY`, anomaly list on
   line 1, `<letter>=RED` on the nightly A–H line).

## Playbook B — 6-slice vestigial code & dead-path sweep (B0 nightly; sweep weekly / post-milestone / on red)

Run Playbook B only when Step 0 reports not busy and `main` is green
(`main-red.lock` clear, last merge-gate PASS).

1. **Dispatch 6–12 parallel read-only Opus slices** (`--mode research`, one
   `kovo-dispatch.mjs --batch`). Each slice reads only its scope.
   Split a large slice (for example `engine` or `tests`) into two narrower
   lenses, and add a `foundry` slice (`"targetMirror"` = absolute `~/foundry` path) for `~/foundry/scripts/`:

   | Slice | Scope |
   | :--- | :--- |
   | `engine` | `src/server/engine*/`, planners, Lead Market / hunters |
   | `verify` | `src/server/verify/`, oracles, choreography (kernel files are **report-only**) |
   | `core/discovery` | discovery, surface / route enrichment, protocol codecs |
   | `orchestration/ui` | `src/server/orchestration/` (telemetry **excluded**), `src/components/`, RPC |
   | `scripts/skills` | `scripts/`, `.agents/skills/`, `scripts/unwired-baseline.json` |
   | `tests` | `tests/` orphan suites, dead fixtures, stale `QUARANTINE.json` entries |

2. **Mandatory grep-caller proof.** A slice may not list a symbol without
   proof. Each candidate carries the exact `grep -rn` / `check-unwired`
   (`reachability.testOnlyKeys`) evidence and is classified into one tier:
   - **Tier A — 0 live callers:** no production importer or caller (test-only
     or none). Dynamic/string dispatch, prompt/skill references, RPC
     selectors, and `keepUnwired` entries were checked and none matched.
     Deletable.
   - **Tier B — dual-path:** two mechanisms doing one job (AGENTS.md *Systemic
     fixes* §2). Name the authoritative path, the legacy path, the flag gating
     it, and the static guard needed to retire it.
   - **Tier C — dead flags / docs:** env flags that are always on or always
     off, defaults that are never read, and docs, skills, or prompts that
     describe removed behavior.

   Slices return a structured table `{tier, symbol, file:line, proof,
   est LOC}` with no code bodies.

3. **Update `~/.config/kovo/vestigial-ledger.md`.** This is an append/merge
   ledger outside the repo with one row per candidate:
   `id · tier · file:line · proof cmd · first-seen · status (open | batched | deleted | rejected: <why>)`.
   Dedupe against existing rows. Re-verify the proof of every `open` row each
   sweep and close rows that no longer hold.

4. **Propose bounded Tier-A deletion batches**, on green `main` only: one `<pino-action>` card offering ≤3
   batches, each with disjoint leases, ≤~1.5k deleted LOC, and one `agents/vestigial-<slice>-<n>` branch. After
   approval each worker deletes, prunes `scripts/unwired-baseline.json` / fixture inlines, validates (targeted
   tests, `npx tsc --noEmit --incremental`, `bash scripts/worker-gate.sh --preflight`, `bash scripts/sim-gate.sh`),
   and merges via `scripts/merge-stream.sh`.
   Tier B goes out as a refactor ticket with reviewer sign-off (*Systemic
   fixes* §6). Tier C items ride along in the slice's batch only when they are
   pure doc or flag removals with a guard. Any change to kernel or telemetry
   files is excluded from the batches and stays in the ledger (Step 0).

## Playbook C — Test suite health (C1–C4 `$0` checks nightly; lens pass weekly / on red)

Goal: keep the fast gate fast and trustworthy. **Never weaken a kernel,
verdict, or `0`-FP assertion to make a test faster or greener.** Any
`confirmed`/verdict flip or TP/FP fixture edit needs the R3-05 §4
`Verdict-flip:` trailer and stays out of this playbook's batches.

1. **C1 — Top-5 slowest fast tests (`>10s`).** Read the host timing history
   (per-file ms, falls back to the checked-in seed):

   ```bash
   node -e 'const fs=require("fs"),os=require("os");const p=process.env.FAST_TEST_TIMINGS_PATH||os.homedir()+"/.cache/kovo/fast-test-timings.json";
   const f=JSON.parse(fs.readFileSync(fs.existsSync(p)?p:"scripts/fast-test-timings.json","utf8")).files;
   console.log(JSON.stringify(Object.entries(f).filter(([,ms])=>ms>1e4).sort((a,b)=>b[1]-a[1]).slice(0,5)))'
   ```

   Each `>10s` file gets one lens row `{file, ms, cost class (real sleep |
   Chromium | cold tsc | serial fixture setup | fuzz iterations), proposed fix}`.
   Fix the mechanism (inject clocks, share fixtures, shrink fuzz to a seeded
   corpus with the full sweep in `sim-gate`), never the assertion.
2. **C2 — Isolated vs batched census.** Run
   `node scripts/lib/fast-test-batches.mjs --json` and log `fastFiles`,
   `isolated`, `batched`, and the top 3 `byReason` counts. Flag any increase in
   `isolated` against last week's log line. Propose batching for files that
   are isolated only for `slow` or `global:*` reasons with a scoped,
   self-restoring fix (one `agents/test-batch-<slug>` lease per file group).
3. **C3 — New flakes within 24h (daily).** From merge logs, extract only
   per-file failure names (`  FAIL tests/<file>.test.ts`) and pair each with a
   same-branch PASS ≤20 min later, without printing anything else:

   ```bash
   node -e 'const fs=require("fs"),p=require("path"),os=require("os");const D=p.join(process.env.KOVO_STATE_DIR||p.join(os.homedir(),".config/kovo"),"merge-logs"),T0=Date.now()-864e5,c={};
   for(const f of fs.readdirSync(D)){const st=fs.statSync(p.join(D,f));if(st.mtimeMs<T0)continue;
   for(const m of fs.readFileSync(p.join(D,f),"utf8").matchAll(/^\s+FAIL (tests\/[\w./-]+\.test\.ts)/gm))c[m[1]]=(c[m[1]]||0)+1}
   console.log(JSON.stringify(c))'
   gh run list --workflow verify.yml --status failure --limit 20 --json databaseId,headBranch,createdAt,conclusion
   ```

   Any file not already on a fix branch or in `tests/QUARANTINE.json` goes to the `merge/flakes` lens and the
   A4 step 2 auto-fix path.
4. **C4 — Dead / never-run tests.** A lens lists `tests/**/*.test.ts` files
   that no runner discovers (not in fast discovery, `sim-gate.sh`, the UI
   suites, or a CI workflow), `QUARANTINE.json` entries past their expiry
   (`bash scripts/run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json`),
   and suites whose only cases are `skip`/`todo`. Rows go to the Playbook B
   ledger as Tier C. A dead test that guards a kernel or `0`-FP property is
   **re-wired**, never deleted.

## Playbook D — Downward baseline ratchet (D0 nightly; ratchet after deletions / weekly / on slack)

Goal: repo complexity only goes down. After any deletion batch merges (and on
the Monday run), tighten each baseline on one `agents/ratchet-<date>` branch:

| Baseline | Tighten with | Proof it is tighter |
| :--- | :--- | :--- |
| `scripts/unwired-baseline.json` | `node scripts/check-unwired.ts --write-baseline` (removal-only) | entry count drops; `node scripts/check-unwired.ts` green |
| `scripts/size-baseline.json` | `node scripts/check-function-growth.ts --write-baseline` (shrink-only) | `--baseline` green; no `prune-fail` |
| `check-empty-catch.ts` `BASELINE_EMPTY_CATCH_BY_FILE` | lower each per-file count to the "retired" count `node scripts/check-empty-catch.ts` prints; drop zeroed keys | `BASELINE_EMPTY_CATCH_TOTAL` drops; check green |

- **Removal-only.** Never raise a count or add an entry in this playbook. Any
  growth needs a `Split-ticket:` / `--allow-add-with-ticket` path owned by the
  feature stream, not hygiene.
- Keep edits line-neutral where a file sits at a ledger fingerprint or size
  cap (see the static-gate gotchas in memory). Record a moved file in
  `scripts/path-moves.json` rather than dropping its baseline entry.
- Log before/after totals; validate with `bash scripts/worker-gate.sh --preflight`; merge via
  `scripts/merge-stream.sh` only when the P0 queue is empty.

## Playbook E — Prompt ↔ runtime ↔ skill drift audit (E0 nightly; lenses weekly / after schema/prompt merges / on red)

Goal: catch stale tool names, dead caps, and wrong descriptions before they
waste scan budget. Run as **3–4 parallel read-only Opus lenses** (fan-out
rule):

| Lens | Source of truth (runtime) | Checked against |
| :--- | :--- | :--- |
| `tool-schemas` | tool names, params, and caps registered in `src/server/engine/live-turn-driver.ts` and the handlers it routes to | tool lists and examples in `src/server/engine/prompt-views.ts` and `src/server/runtime/agent/agent-prompts.ts` |
| `prompts` | budgets and ceilings in `src/server/run-safety-budgets.ts`, receipt stages, RPC selectors | every numeric cap, stage name, and selector quoted in prompt text |
| `skills` | the same runtime surfaces | `.agents/skills/**/*.md`; cited script paths and flags are Playbook H3's job |
| `foundry` (optional) | `~/foundry/scripts/*.sh` usage blocks | flags cited in guardian skills and AGENTS.md |

- Each row is `{surface, file:line, drift class (stale tool name | removed
  param | dead cap | wrong cap value | wrong description | missing tool),
  runtime proof file:line}`. No prompt bodies in the return.
- Fix drift by changing the prompt or skill to match the runtime, in one batch
  that keeps `tests/sys-contract-canary.test.ts` green (AGENTS.md *Systemic
  fixes* §3). Add a canary assertion when the drift class was not already
  guarded.
- Option 7 system prompts must stay byte-stable (prompt-stability gotchas in
  memory). Drift there is a proposal in the morning card, not an auto-fix.

## Playbook F — Every pool node: worktree / Docker / log GC (daily)

Goal: reclaim disk and remove stale state without ever touching live work.
Dry-run first, print counts only, then delete.

1. **Merged branches:** `git branch --merged main --list 'agents/*'` minus any
   branch in `worker-registry.json` with `status: "running"` or a queued
   merge. Delete with `git branch -d` (never `-D`).
2. **Orphaned worktrees:** `git worktree prune`, then for each `/tmp/wt-*` in
   `git worktree list`, remove it (`git worktree remove`, no `--force`) only
   when its branch is merged or deleted, it has no uncommitted changes, and no
   running worker owns it. Never touch `~/.cache/kovo/merge-slots/*`.
3. **Logs older than 14 days:** `find ~/.config/kovo/{worker-logs,merge-logs,merge-queue-logs} -type f -mtime +14`
   (count, then `-delete`). Run the A1 check first so the retro window never
   loses data.
4. **Docker:** `docker builder prune --filter until=168h -f` and
   `docker image prune -f` (dangling only). Never prune volumes, the warm-farm
   containers, or tagged `kovo*:local-dev` images.
5. **Every remote pool node** (iterate `node scripts/pool-scheduler.mjs status --json`
   `.nodes[]` where `name != "local"` — today `kovo-worker-1..3`;
   never a hardcoded host list): run the same steps over BatchMode SSH
   (`ssh -o BatchMode=yes -- <node> '<cmd>'`; Docker GC via
   `node scripts/pool-scheduler.mjs gc [--node-name <node>] --dry-run` first), extended through
   `foundry/scripts/remote-lab-exec.sh` when a subcommand exists. Also clear
   bundle/result `mktemp` dirs older than 14 days. Never delete under the
   warm-farm dir (`~/warm-farm`) except via `warm-oss-farm.sh down --purge`.
6. **Capacity:** `df -P /` free `>= 15%` on each host, and
   `node scripts/pool-scheduler.mjs status --json` shows every pool node
   `online` (an `offline` node silently shrinks batch capacity).
7. Log `{branchesDeleted, worktreesRemoved, logsDeleted, dockerReclaimedGB}` per host. Card only on a refused
   step (dirty worktree, owner unknown), `< 15%` disk free, or an offline pool node.

## Playbook G — Warm-farm & `$0`-cassette freshness (daily)

Goal: the 2–3 min inner loop (AGENTS.md *Meta-process* §4, §6) is ready
before anyone needs it.

1. **Warm farm healthy:** `foundry/scripts/warm-oss-farm.sh status --json` from each headless node's foundry
   checkout (`ssh -o BatchMode=yes -- <node> …`); the split lives in `~/.config/kovo/warm-farm-topology.json` (`appToNode`). Expect every app mapped to that node up and healthy, with
   standing containers `<= maxStandingContainers` (pulse `CONTAINERS_OVER_CAP`). A down
   or unhealthy target gets one `warm-oss-farm.sh up --targets <app>` retry,
   then a `reset --target <app>`. A second failure goes on the card.
2. **`kovo:local-dev` matches `origin/main`:** after `git fetch origin main`,
   compare `docker image inspect kovo:local-dev --format '{{.Created}}'` on
   `kovo-worker-1` with the newest `origin/main` commit touching `src/`,
   `worker/`, `Dockerfile`, or `package*.json`
   (`git log -1 --format=%cI origin/main -- src worker Dockerfile package.json package-lock.json`).
   If the image is older, sync with `remote-lab-exec.sh --host kovo-worker-1 --sync-repo`
   and rebuild through the `--local-images` path. Never pull GHCR images for
   this (release cuts only).
3. **Committed cassettes green in `$0` playback:**
   `node --test tests/sim/v9-cassette-replay.test.ts tests/sim/recall-default-on-replay.test.ts`
   (~3s, no network, no model calls), or the full `bash scripts/sim-gate.sh`.
   A red replay = runtime drifted from a recorded cassette: route it to the `merge/flakes` lens as a deterministic
   regression (find the commit range) and never re-record over it until the cause is known. Keep the `<= 8`
   cassette / `<= 100 KB` caps.
4. Log `{farm: up/total, imageFresh, cassettes: pass/total}` in the retro log
   line. Silent when all three are green.

## Playbook H — Meta-hygiene: `AGENTS.md` & `.agents/skills/**` dedup, byte budget & drift (H1 + H3 nightly; H2/H4 weekly / post-milestone / on red)

Goal: `AGENTS.md` and every `.agents/skills/**/*.md` stay small, non-contradictory, and point only at things
that still exist. E owns prompt ↔ runtime drift; H owns doc ↔ doc duplication and citations of repo paths,
scripts, and flags. H1 and H3 run inline (`$0`, ~1s each); H2 runs as **2–3 read-only Opus lenses** in the 06:00
fan-out batch (e.g. `h-dedup-agents-vs-coord-room`, `h-dedup-agents-vs-other-skills`, `h-conflicts`).

1. **H1 — `AGENTS.md` byte budget.** `agy` truncates `AGENTS.md` near ~24 KB, so
   `node scripts/check-agents-md-size.ts` fails closed above **22528 bytes**. Log headroom and per-skill sizes:

   ```bash
   node -e 'const fs=require("fs"),b=fs.statSync("AGENTS.md").size;
   console.log(JSON.stringify({agentsMd:b,cap:22528,headroom:22528-b,warn:b>=21000,over:b>22528,skills:Object.fromEntries(fs.globSync(".agents/skills/**/*.md").map(f=>[f.slice(15),fs.statSync(f).size]))}))'
   ```

   - **Single-read telemetry (informational):** log `node scripts/check-skill-read-limits.ts --json`; any skill doc
     near the `read_file` boundary (46,080 B / 800 lines) gets an H2 split proposal before `worker-gate` hard-fails it.

   - `over` = `worker-gate` red for every branch touching `AGENTS.md`: treat it as Step 0 busy, diet branch first.
   - `warn` (`>= 21000` bytes): the next H run **must** propose a net-negative `AGENTS.md` diet (move
     orchestrator-only content to the `room-manager` docs behind a one-line pointer, collapse H2 duplicates, drop
     H3 stale lines). Never trim by deleting a rule outright (H4).
   - Log week-over-week skill growth; a skill that grew `> 15%` with no new playbook or stage gets an H2 lens pass.
2. **H2 — Duplicated or conflicting rules (single source of truth).** Each
   rule has exactly one owner, which holds the full text. Every other file
   carries at most a pointer (`see AGENTS.md *Section* §n` or
   `room-manager §6`):

   | Owner | Rules it owns |
   | :--- | :--- |
   | `AGENTS.md` | every-worker invariants: defensive framing, credentials, telemetry privacy, flip gate, R3-05 kernel lane, systemic fixes, meta-process, coding/UI guidelines |
   | `room-manager/SKILL.md` | room identity, thin-orchestrator role, trivial-edit escape hatch |
   | `room-manager/dispatch-and-routing.md` | Opus-first ladder, `OPUS-GUARD`, `NEON-ONLY-AGENT-DOCS: a`, bridge, memory caps, safe prompts, host model, R3-05 dispatch |
   | `room-manager/cadence-and-autonomy.md` | consult & push cadence, parallelization, pace rules, Anti-Debt, reflexes, pulse, lease, priorities |
   | `room-manager/pino-protocol.md` | handoffs, rooms, `DELEGATE`, `<pino-action>` cards, secrets |
   | `coordinator` | 1-call budget, `DELEGATE` intake, benchmark hygiene, arena fairness gate |
   | `max-throughput`, `council-plan`, `release-kovo`, `hygiene-and-retro` | their own workflow only; they cite `AGENTS.md` invariants and never restate them |

   Lenses return `{class (duplicate | conflict | orphan-pointer), rule, locations file:line, owner, action}`, no
   rule bodies. A **duplicate** collapses to the owner. A **conflict** (different number, order, tier, flag, or
   trailer for the same rule) is never auto-resolved: match the runtime/gate script if it settles it (cite
   `file:line`), else card it; on safety, telemetry, kernel, or `0`-FP rules the **stricter reading stays in
   force** until a human decides.
3. **H3 — Stale citations.** Find backticked repo paths that no longer exist
   (with the commit that deleted or renamed them) and `--flags` that the
   cited script no longer contains:

   ```bash
   node -e '
const fs=require("fs"),os=require("os"),p=require("path"),{execFileSync:x}=require("child_process");
const F=["AGENTS.md",...fs.globSync(".agents/skills/**/*.md")];
const abs=r=>r.startsWith("foundry/")?p.join(process.env.FOUNDRY_DIR||p.join(os.homedir(),"foundry"),r.slice(8)):r;
const ok=r=>{const a=abs(r);return a.includes("*")?fs.globSync(a).length>0:fs.existsSync(a)};
const gone=r=>r.startsWith("foundry/")?"":x("git",["log","-1","--diff-filter=DR","--format=%h","--","*"+r.replace(/\*.*$/,"").replace(/^.*\//,"/")+"*"],{encoding:"utf8"}).trim();
const rows=[];for(const f of F)fs.readFileSync(f,"utf8").split("\n").forEach((l,i)=>{for(const[,s]of l.matchAll(/`([^`]+)`/g)){
 const refs=[...s.matchAll(/(?:^|[\s(=])((?:foundry\/)?(?:scripts|tests|src|worker|\.agents|benchmarks|local-lab|\.github)\/[\w.*\/-]*(?:\.\w+|\*|\/))(?=$|[\s),:])/g)].map(m=>m[1]);
 for(const r of refs)if(!ok(r))rows.push({file:f,line:i+1,kind:"missing-path",ref:r,goneIn:gone(r)});
 const sc=refs.find(r=>/scripts\/[\w.-]+\.(ts|mjs|js|sh)$/.test(r)&&ok(r));
 if(sc)for(const[,fl]of s.matchAll(/\s(--[a-z][\w-]+)/g))if(!fs.readFileSync(abs(sc),"utf8").includes(fl))rows.push({file:f,line:i+1,kind:"unknown-flag",ref:`${sc} ${fl}`})}});
console.log(JSON.stringify({files:F.length,stale:rows.length,rows:rows.slice(0,40)}))'
   ```

   Fix each row: point at the successor (`goneIn`'s commit or `git log --follow`), or delete the line if the
   workflow was retired. `foundry/` paths resolve against `FOUNDRY_DIR` (default `~/foundry`). Verify a flagged
   `--flag` with `--help` first (it may live in a sourced helper). Bare-word workflow names go to an H2 lens.
4. **H4 — Tighten only, diff-verified.** H proposes **one**
   `agents/meta-hygiene-<date>` branch (authored by Gemini Neon `gemini-4-neon-high`, `workspace="share"`, `NEON-ONLY-AGENT-DOCS: a`, NOT counted as `unjustified_gemini_spawns`), never an auto-merge. It must:
   - **never weaken** a safety, telemetry, kernel, or `0`-FP invariant; the `AGENTS.md` *Telemetry privacy
     invariant* and *Independent kernel review lane* are **report-only** here (rows go to their owners);
   - keep `AGENTS.md` bytes **net-negative or equal**. It must never grow;
   - before removing any phrase, `grep -rln '<phrase>' tests scripts` for string-pinning tests
     (`check-agents-md-size`, `release-kovo-skill`, `telemetry-privacy`, `r3-kernel-cosmetic-gate`,
     `suite-governance-ratchets`). Move the phrase, never break the pin;
   - pass the **dropped-normative-sentence check** against `main`. Every
     sentence that carries never / must / only / fail-closed / opt-in /
     `0` FP / a governance trailer and vanished from the union of all in-scope
     files is listed:

     ```bash
     BASE=main node -e '
const fs=require("fs"),{execFileSync:x}=require("child_process"),B=process.env.BASE||"main";
const F=[...new Set(["AGENTS.md",...fs.globSync(".agents/skills/**/*.md"),...x("git",["ls-tree","-r","--name-only",B,".agents/skills"],{encoding:"utf8"}).split("\n").filter(f=>f.endsWith(".md"))])];
const RX=/\b(never|must|only|fail[- ]closed|kill-switch|opt-in|default[- ]off|0`? (?:TP\/)?FP|Reviewed-by|Verdict-flip|Kernel-|Expedited-|Post-review|NEVER)\b/i;
const sents=t=>t.replace(/^[ \t]*>[ \t]?/gm,"").replace(/\s+/g," ").split(/(?<=[.;:!?])\s+(?=[A-Z`*(\[\d])|\s(?=\d+\. |- |#+ )/).map(s=>s.replace(/^[-*>#\d. ]+/,"").trim()).filter(s=>s.length>24&&RX.test(s));
const all=get=>new Set(F.flatMap(f=>sents(get(f))));
const before=all(f=>{try{return x("git",["show",`${B}:${f}`],{encoding:"utf8",stdio:["ignore","pipe","ignore"]})}catch{return""}});
const after=all(f=>fs.existsSync(f)?fs.readFileSync(f,"utf8"):"");
const dropped=[...before].filter(s=>!after.has(s));
console.log(JSON.stringify({base:B,normativeBefore:before.size,normativeAfter:after.size,dropped:dropped.length,sample:dropped.slice(0,20).map(s=>s.slice(0,140))}))'
     ```

     `dropped` must be `0`, or the PR body justifies each listed sentence as a duplicate whose owner copy still
     exists (`file:line`). An unjustified drop rejects the batch;
   - validate with `node scripts/check-agents-md-size.ts`,
     `node scripts/check-skill-read-limits.ts`,
     `node --test tests/check-agents-md-size.test.ts tests/check-skill-read-limits.test.ts tests/release-kovo-skill.test.ts tests/sys-contract-canary.test.ts`,
     and `bash scripts/worker-gate.sh --preflight`, then merge via
     `scripts/merge-stream.sh` only when the P0 queue is empty.
5. Log `{agentsMdBytes, headroom, dupes, conflicts, stale, dropped}` in the
   retro log line. Card only on `over`, an unresolved conflict, or a
   proposed diet branch.

## Playbook I — Idle-Cluster Single-Read File Diet (`scripts/single-read-diet-gate.mjs`, `BG-FILE-DIET: b`)

Triggered on the daily 06:00 run AND the recurring idle-cluster daemon (`30 */2 * * *`):
`node scripts/single-read-diet-gate.mjs --json`.

- **`YIELD`** (red main, an active P0 recall/cutover wave, low headless headroom, or high Claude weekly quota use):
  stay 100% silent — no card, no dispatch.
- **`DISPATCH`:** dispatch disjoint Opus modularization splits (one candidate per stream, never one of its active
  leases) that bring each hot `> 800L / > 46,080B` file — `src/server/kernel/**` included — under both `read_file`
  boundaries, ratcheting `scripts/size-baseline.json` downward in the same branch.
- **Kernel candidates (`isKernel: true`)** ALWAYS run with `--kernel-review --auto-merge` (fresh independent Opus
  R3-05 review + `check-kernel-review.ts --fail-on-pending`, zero open post-reviews), or carry an AST-verified
  `Kernel-cosmetic:` trailer when the extraction is purely mechanical. Non-kernel candidates run with `--auto-merge`.

## Exit checklist

- [ ] Step 0 ran first; heavy work deferred if P0 or release was busy.
- [ ] Nightly `$0` checks ran for ALL of A–H, busy or not: silent only when all eight were green, else one card +
      Opus fix workers (A lenses if A red). Metrics came only from the A1 structured check — no raw logs.
- [ ] Sweep (if due): 6–12 slices with grep proof, ledger updated, Tier-A batches bounded and proposed (not
      auto-merged); deep sweeps fanned out via `kovo-dispatch.mjs --batch` across guardian, foundry, and test/CI.
- [ ] C3 new-flake check ran; weekly C1/C2/C4; zero kernel or `0`-FP assertions weakened.
- [ ] D: baselines only moved down. E (if due): drift rows carry runtime proof; `sys-contract-canary` green.
- [ ] F: GC dry-run counted first; nothing live, unmerged, dirty, or merge-slot touched, locally or on `kovo-worker-1`.
- [ ] G: farm, `kovo:local-dev` freshness, and cassette playback logged.
- [ ] H (if due): `AGENTS.md` ≤ 22528 bytes (diet at ≥ 21000); duplicates collapsed to one owner; stale citations
      fixed; diet branch shows `dropped: 0` (or a justified owner copy) with no invariant weakened.
- [ ] I: diet gate ran; silent on `YIELD`; kernel splits only via `--kernel-review` or `Kernel-cosmetic:`.
- [ ] No kernel or telemetry edits outside Playbook I's R3-05-reviewed splits. No pushes; `main` only via
      `merge-stream.sh`.
