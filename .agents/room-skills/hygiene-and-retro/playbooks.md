# Hygiene, Vestigial Sweep & Productivity Retro — Playbooks A–G, I, J

On-demand reference for [`hygiene-and-retro/SKILL.md`](SKILL.md).

## 0. Busy / P0 guardrail (always first, ~1s)

Before doing anything heavy, check whether a P0 recall or release wave is live:

```bash
node -e '
const fs=require("fs"),os=require("os"),p=require("path");const S=process.env.KOVO_STATE_DIR||p.join(os.homedir(),".config/kovo");
const r=(()=>{try{const j=JSON.parse(fs.readFileSync(p.join(S,"pool-leases.json"),"utf8"));return Object.values(j.leases||j).filter(l=>l.expiresAt>Date.now()&&!/^(merge|pre-enqueue)/.test(l.jobKind)).length}catch{return null}})();
const q=(()=>{try{return JSON.parse(fs.readFileSync(p.join(S,"merge-train-queue.json"),"utf8")).entries.filter(e=>e.state==="queued"||e.state==="in_flight").length}catch{return null}})();
const red=fs.existsSync(p.join(process.env.KOVO_GATE_STATE_DIR||p.join(os.homedir(),".config/kovo"),"main-red.lock"));const pr=fs.readFileSync(p.join(S,"priorities.md"),"utf8").split("<!-- AUTO:LIVE-END -->").pop().replace(/^## Hygiene retro log[\s\S]*?(?=^## |(?![\s\S]))/m,"");
console.log(JSON.stringify({runningWorkers:r,mergeReady:q,mainRed:red,p0Open:/\bP0\b|release cut|RELEASE/.test(pr)}))'
```

- **Busy** = any of: `runningWorkers > 0` on a P0 or release stream, `mergeReady > 0`, `mainRed`, or an open P0 / release item in the curated (non-AUTO) part of `priorities.md`. `runningWorkers` counts live pool leases; a `null` count means no data, so treat it as busy. When busy, **defer Playbook B, deep lenses, and fix dispatch to the next 06:00**. Always run the nightly `$0` A–G checks and write their log lines. Never queue hygiene branches ahead of P0 merges or consume P0 merge bandwidth.
- **Never touch** `src/server/kernel/*`, any confirmation-kernel file (`scripts/kernel-manifest.json`), or the telemetry privacy surface (every glob in [`telemetry-privacy.md`](../../rules/telemetry-privacy.md), including `Dockerfile*`). Record flagged items in the ledger as `kernel-review-needed` or `telemetry-owner-needed` and leave the code alone (Playbook I kernel splits ARE the R3-05 lane: `--kernel-review`).
- Every change lands through the merge train (`kovo-dispatch.mjs` auto-merge, lane P3); never push, never touch `main` directly.

## Playbook A — Telemetry-grounded velocity retro (daily)

### A1. Structured metrics check (~40s, `$0` LLM, zero raw logs)

Run from a repo checkout (reads `scripts/unwired-baseline.json` and `git`). Parses **only** structured state: the last `[dispatch-worker] DONE` line of each per-run Claude log in `<state>/worker-logs/` (never `worker-registry.json`: workers register on their own node and old rows are pruned), one-line `worker-gate:` / `run-fast-tests:` / `run-static-checks:` summary lines from merge logs, and `type` counts plus `swarm` `add` arguments from the room transcript. Never prints bodies, prompts, briefs, diffs, or test output (`unjustified_gemini_spawns` reports worker names only). Set `RETRO_HOURS=168` for weekly. Nightly runs must set `KOVO_ROOM_TRANSCRIPT` (without it `unjustified_gemini_spawns` is `null`). Ops-mode live jobs (`mode: 'ops'`, e.g. `ops:oss-verify-*`) are reported as `opsWorkers` and excluded from exit-42 and straggler metrics.

```bash
node -e "$(cat <<'JS'
const fs=require('fs'),path=require('path'),cp=require('child_process');
const S=process.env.KOVO_STATE_DIR||path.join(require('os').homedir(),'.config/kovo');
const H=+(process.env.RETRO_HOURS||24),T0=Date.now()-H*36e5;
const q=(a,p)=>{if(!a.length)return null;const s=[...a].sort((x,y)=>x-y);return s[Math.min(s.length-1,Math.floor(p*s.length))]};
const LD=path.join(S,'worker-logs'),Wall=[];
for(const f of fs.existsSync(LD)?fs.readdirSync(LD):[]){const lp=path.join(LD,f);if(!/^batch-.*\.log$/.test(f)||fs.statSync(lp).mtimeMs<T0)continue;
  const l=(fs.readFileSync(lp,'utf8').match(/^\[dispatch-worker\] DONE status=.*$/gm)||[]).at(-1);
  const d=l&&/ exit=(\d+)\b.* mode=(\S+).* dur=(?:(\d+)m)?(\d+)s/.exec(l);if(d)Wall.push({exitCode:+d[1],mode:d[2],min:+(d[3]||0)+d[4]/60})}
const W=Wall.filter(w=>w.mode!=='ops'),opsN=Wall.length-W.length;
const I=W.filter(w=>w.mode==='implement'),dur=I.map(w=>w.min),p50=q(dur,.5),p90=q(dur,.9),r1=x=>x==null?null:+x.toFixed(1);
const e42=W.filter(w=>w.exitCode===42).length;
const D=path.join(process.env.KOVO_GATE_STATE_DIR||path.join(require('os').homedir(),'.config/kovo'),'merge-logs'),runs=[];
for(const f of fs.existsSync(D)?fs.readdirSync(D):[]){const st=fs.statSync(path.join(D,f));if(!st.isFile()||st.mtimeMs<T0)continue;
  const L=fs.readFileSync(path.join(D,f),'utf8').split('\n').filter(l=>/^(worker-gate|run-fast-tests|run-static-checks): (PASS|FAIL)/.test(l));
  const g=L.find(l=>l.startsWith('worker-gate:'));
  if(g)runs.push({pass:/: PASS/.test(g),
    stat:L.some(l=>/^run-static-checks: FAIL|FAIL-FAST/.test(l)),test:L.some(l=>/^run-fast-tests: FAIL/.test(l))})}
const FL=(()=>{try{return fs.readFileSync(path.join(process.env.KOVO_GATE_STATE_DIR||S,'flake-ledger.jsonl'),'utf8').split('\n').flatMap(l=>{try{const r=JSON.parse(l);return[{...r,t:Date.parse(r.ts)}]}catch{return[]}})}catch{return null}})();
const ff={},ago=h=>Date.now()-h*36e5;for(const r of FL||[])if(r.t>=ago(24)){const e=ff[r.file]??={c:new Set(),last:0};e.c.add(r.sha);e.last=Math.max(e.last,r.t)}
const live=FL&&Object.keys(ff).filter(f=>ff[f].c.size>=5&&ff[f].last>=ago(6));
const tx={},TP=process.env.KOVO_ROOM_TRANSCRIPT,hasTx=!!(TP&&fs.existsSync(TP)),ugW=[],ugSeen=new Set();
const adds=(v,o=[])=>{if(typeof v==='string'&&/^\s*\{/.test(v)){try{v=JSON.parse(v)}catch{return o}}
  if(v&&typeof v==='object'){if(v.action==='add'&&/^gemini-/i.test(String(v.model||'')))o.push(v);else for(const c of Object.values(v))adds(c,o)}return o};
const proven=a=>{const b=JSON.stringify(a);return(/Agent-docs-author:\s*gemini-4-neon/i.test(b))||(/\bexit=42\b/.test(b)&&/worker-logs\/[^\s"'`]+\.log\b/.test(b)&&/[^\s"'`]+\.kovo-handoff\.json\b/.test(b))};
if(hasTx)for(const l of fs.readFileSync(TP,'utf8').split('\n')){try{const e=JSON.parse(l);
  if(Date.parse(e.timestamp||e.ts||0)>=T0){const k=e.type||e.kind||'?';tx[k]=(tx[k]||0)+1;
    for(const a of adds(e)){const n=String(a.name||'?'),id=JSON.stringify(a);if(ugSeen.has(id))continue;ugSeen.add(id);
      if(/^c[\w-]*-(carbon|neon)$/i.test(n)&&a.workspace!=='share')continue;if(!proven(a))ugW.push(n)}}}catch{}}
const sh=c=>{try{return cp.execSync(c,{encoding:'utf8',stdio:['ignore','pipe','ignore'],timeout:12e4,maxBuffer:256<<20})}catch(e){return String(e.stdout||'')}};
const pend=+(sh('node scripts/check-kernel-review.ts --list-pending').match(/\((\d+) open kernel post-reviews?/)||[,-1])[1];
const p0=(()=>{try{return JSON.parse(sh('node scripts/check-post-merge-review.mts --list-open --json')).openP0Count}catch{return -1}})();
const hf=path.join(process.env.KOVO_GATE_STATE_DIR||require('os').homedir()+'/.config/kovo','post-merge-review-health.json');
const outage=fs.existsSync(hf)?(()=>{try{return JSON.parse(fs.readFileSync(hf,'utf8')).status==='auth_outage'}catch{return true}})():false;
const nb=j=>{try{const b=JSON.parse(j);return['baselinedExports','ticketedAdditions','keepUnwired'].reduce((s,k)=>s+(b[k]||[]).length,0)}catch{return NaN}};
const old=sh(`git rev-list -1 --before=${H}.hours main`).trim();
const ub=nb(fs.readFileSync('scripts/unwired-baseline.json','utf8'))-(old?nb(sh(`git show ${old}:scripts/unwired-baseline.json`)):NaN);
const m={hours:H,workers:W.length,opsWorkers:opsN,exit42Pct:r1(W.length?100*e42/W.length:null),p50Min:r1(p50),p90Min:r1(p90),
  over30Pct:r1(I.length?100*I.filter(w=>w.min>30).length/I.length:null),gateRuns:runs.length,gatePass:runs.filter(r=>r.pass).length,staticFails:runs.filter(r=>r.stat).length,
  testFails:runs.filter(r=>r.test).length,liveFlakyFiles:live&&live.length,liveFlaky:live,
  flakeRowsPer100Gates:r1(FL&&runs.length?100*FL.filter(r=>r.t>=T0).length/runs.length:null),
  postReviewPending:pend,postReviewOpenP0:p0,reviewerOutage:outage,unwiredBaselineDelta:ub,unjustified_gemini_spawns:hasTx?ugW.length:null,
  unjustifiedGeminiWorkers:[...new Set(ugW)].slice(0,20),transcript:tx};
const bad=[m.exit42Pct>=5&&'exit42',m.liveFlakyFiles>0&&'flakes',m.over30Pct>=2&&'stragglers',
  (m.postReviewPending<0||m.postReviewOpenP0!==0||m.reviewerOutage)&&'post-review',!(m.unwiredBaselineDelta<=0)&&'unwired-growth',
  m.unjustified_gemini_spawns>0&&'unjustified-gemini'].filter(Boolean);
const noData=[!I.length&&'workers',!runs.length&&'gate',!FL&&'flake-ledger'].filter(Boolean);
console.log(JSON.stringify({...m,status:bad.length?'ANOMALY':noData.length?'NO_DATA':'GREEN',anomalies:bad,noData}));
JS
)"
```

### A2. Health thresholds (all must hold for GREEN)

**0 samples means no data, never green** (every playbook): log the playbook as `NO_DATA` with the empty source, and file the broken reader to coord-backlog.

- `exit42Pct` (handoffs / finished workers): **green** `< 5%`; lens: `workers/stragglers`.
- `liveFlakyFiles` (test files in `<state>/flake-ledger.jsonl` that flaked on 5 or more commits in the last 24 h and at least once in the last 6 h, listed in `liveFlaky`; a missing or unreadable ledger is `NO_DATA`): **green** `0`; `flakeRowsPer100Gates` is report-only; lens: `merge/flakes`.
- `over30Pct` (share of `implement` runs over 30 min; `p50Min` / `p90Min` cover the same runs, report-only): **green** `< 2%`; lens: `workers/stragglers` + `coord`.
- `postReviewPending` (`check-kernel-review.ts --list-pending`): report-only count (a pending review is the normal state after every kernel landing; R3-05 rule 6). **Red** only on `postReviewOpenP0 > 0` (`check-post-merge-review.mts --list-open --json`), `reviewerOutage` (`post-merge-review-health.json` status `auth_outage`), or `-1` (a check failed).
- `unwiredBaselineDelta` (`scripts/unwired-baseline.json` entries vs `main` `RETRO_HOURS` ago): **green** `<= 0`; lens: Playbook B (`scripts/skills` + owning slice).
- `unjustified_gemini_spawns` (room-transcript `swarm` `add` with `model` `gemini-*` excluding read-only `c*-carbon`/`c*-neon` seats, agent-docs workers carrying `Agent-docs-author: gemini-4-neon`, and briefs citing `exit=42` + `worker-logs/…log` + `.kovo-handoff.json`; `null` = no transcript): **green** `0` (`> 0` trips the morning anomaly card); lens: `coord` + card lists `unjustifiedGeminiWorkers`.

Static `FAIL-FAST` guards are deterministic worker errors, not flakes: count them in `staticFails`; recurring guards go to `coord`.

### A2b. `$0` 5-tripwire velocity gate (daily 06:00 retro + 6h Velocity Kaizen cron)

Run `node scripts/velocity-gate.mjs --json` (default `--window-hours 6`; `--window-hours 24` in daily retro) in Playbook A and in the 6h Velocity Kaizen cron (`0 */6 * * *`). Reads only structured telemetry (the script reports missing telemetry as `sampleCount: 0` and green; log that tripwire as `NO_DATA`):

- `merge_overhead_median_sec`: `>= 3` landings and median claim→land time outside gate runs (`LANDING_TIMING` total minus gate, spec_gate, split_gate and regate) `> 60s`.
- `merge_bounce_rate`: `>= 4` decided attempts and `BOUNCE_STATUSES` share (`scripts/lib/merge-status.mts`) `> 0.20`.
- `red_lock_stall_min`: `main-red.lock` held (+ GHA `timed_out` minutes unless `--skip-gh`) `> 10m`.
- `pool_saturation_rate`: `>= 4` worker logs and `POOL_WAIT`/`POOL_FLOOR` share `> 0.30`.
- `slow_fast_test_sec`: slowest fast-test file `> 15s` (excludes `// @isolated`, `tests/ui/`, `allowSlow`).

- **`action === "GREEN"`:** **100% silent**, `$0` LLM, ZERO `scripts/` edits.
- **`action === "TRIPPED"`:** yield (log only) while a P0 release cut or big-bang cutover is in flight. Otherwise dispatch **ONE** targeted Opus fix (`scripts/kovo-dispatch.mjs`) scoped strictly to the tripped `id` and `detail`; fixes inside the `@merge-ops` lease ([`merge-train-ci` §5](../merge-train-ci/SKILL.md#5-ownership--leases)) go to `@merge-ops`. Core merge/CI policy changes → one `<pino-action>` card instead of dispatching.

### A2c. R305GAP: kernel P0 mutator coverage (daily)

The hygiene runner checks every merged `fix-p0-kernel-*` branch: each needs a clean-twin mutator citing its P0 id ([R3-05 rule 8](../../rules/r3-05-kernel-review.md)). File uncovered P0s to coord-backlog as infra p2 items, batched 5 per row. Owner: `@qa-bug-hunt-hygiene-ops`.

### A3. Green night (ALL of A–G green): silent

Append exactly **6 lines** to `~/.config/kovo/priorities.md` under `## Hygiene retro log` at the end of the file (create heading if missing; keep only the latest 7 entries = 42 lines). **Post nothing to chat** ([`quiet-turns-and-memory.md`](../room-manager/rules/quiet-turns-and-memory.md)).

```text
- 2026-12-04 06:00 retro GREEN (24h): workers=<n> exit42=<x>% implement p50/p90=<a>/<b>m over30=<x>%
  gate: runs=<n> pass=<n> static=<n> test=<n> live flaky files=<n> flake rows/100 gates=<x>
  kernel post-review pending=<n> open P0=<n> reviewer outage=<no|yes> · unwired-baseline delta=<d> · unjustified_gemini_spawns=<0|n/a>
  transcript: <top 3 event types with counts, or "n/a">
  nightly A–G: A=ok B=ok C=ok D=ok E=ok F=ok G=ok · C2 isolated=<n>/<fast> · F GC=<GB> per node · G farm=<up>/<total> cassettes=<pass>/<n>
  next: <Playbook B due date | deferred (P0 busy)>
```

### A4. Anomaly (A red, or any of B–G red): lenses, auto-fix, one card

1. **Dispatch the lenses in parallel** as one background batch (`node scripts/kovo-dispatch.mjs --pool auto --dag retro-lenses.json`, 3 read-only `--mode research` jobs: `retro-stragglers`, `retro-flakes`, `retro-coord`; pass metrics JSON + lens brief only, never raw logs; ≤30-line structured return):
   - `workers/stragglers`: `{branch, durMin, cause class, fix lease}`
   - `merge/flakes`: `{test file, failure class, root-cause file:line, proposed deterministic fix}`
   - `coord`: `{waste class, minutes lost, rule or skill edit to propose}`
2. **Auto-fix concrete gate flakes.** The host already dispatches one `fix-flaky-<slug>` worker per recurring flake (`scripts/lib/flaky-test-dispatch.mts`, ledger `~/.config/kovo/flaky-tests.jsonl`), so skip any file with a live owner there, or marked `load_only` in `merge-queue-daemon.mjs --status` (timeouts only; `@perf-velocity-ops` shortens those). Each remaining `merge/flakes` row with a concrete root cause gets one implement worker on `agents/fix-gate-flake-<slug>` (`fix(gate):` / `test(worker-gate):`). Fix the mechanism (deterministic ordering, isolated state, injected clocks); never bump timeouts or add retries; never quarantine (`tests/QUARANTINE.json` is capped at 0 cases). Gate-repair commits are **`tests/` only** unless carrying `Kernel-change:` + `Reviewed-by:` (R3-05 §4). Stragglers and coordinator findings are **proposals**, not auto-fixes.
3. **Surface exactly one morning card** (unfenced in the real message; set `supersedes` to yesterday's open retro card) and append the 6-line log entry (`ANOMALY` + `<letter>=RED`):

   ```xml
   <pino-action tag="RETRO-2026-12-04" question="06:00 retro: 3 test files flaking now, 3.7% of coding jobs over 30 min, exit42 5%. Apply?" supersedes="RETRO-2026-12-03">
     <evidence>test files flaking now 3 (target 0) · coding jobs over 30 min 3.7% (target < 2%) · exit42 5% (target < 5%)
     2 flake fixes ready on agents/fix-gate-flake-* · 1 pacing rule proposed by the coord lens</evidence>
     <option key="a" title="Merge flake fixes + adopt pacing rule" recommended>Merge the 2 flake fixes + adopt the 1 proposed pacing rule</option>
     <option key="b" title="Merge flake fixes only">Merge the flake fixes only</option>
     <option key="c" title="Hold until the P0 wave lands">Hold everything until the P0 wave lands</option>
   </pino-action>
   ```

## Playbook B — Vestigial code & dead-path sweep

Run only when Step 0 is not busy and `main` is green (`main-red.lock` clear, last merge-gate PASS).

1. **Dispatch 8–16 parallel read-only Opus slices** (`--mode research`, one `kovo-dispatch.mjs --dag`; split large slices; add `foundry` slice via `"targetMirror"`):
   - `engine`: `src/server/engine/`, `src/server/runtime/`
   - `verify`: `src/server/verify/`, oracles, choreography (kernel files **report-only**)
   - `core/discovery`: discovery, surface / route enrichment, protocol codecs
   - `orchestration/ui`: `src/server/orchestration/` (telemetry **excluded**), `src/components/`, RPC
   - `scripts/skills`: `scripts/`, `.agents/{skills,room-skills}/`, `scripts/unwired-baseline.json`
   - `tests`: `tests/` orphan suites, dead fixtures, stale `QUARANTINE.json` entries
2. **Mandatory grep-caller proof** (`grep -rn` / `check-unwired` `reachability.testOnlyKeys`) classified into:
   - **Tier A — 0 live callers** (no production caller; dynamic/RPC/prompt/`keepUnwired` checked) → deletable.
   - **Tier B — dual-path** (two mechanisms doing one job) → name authoritative path, legacy path, flag, and static guard.
   - **Tier C — dead flags / docs** → always-on/off flags, unread defaults, retired doc/prompt descriptions.
     Return `{tier, symbol, file:line, proof, est LOC}` with no code bodies.
3. **Update `~/.config/kovo/vestigial-ledger.md`** (deduped rows: `id · tier · file:line · proof cmd · first-seen · status (open | batched | deleted | rejected: <why>)`). Re-verify every `open` row each sweep and close stale rows.
4. **Propose bounded Tier-A deletion batches** (green `main` only): one `<pino-action>` card offering ≤3 batches, disjoint leases, ≤~1.5k deleted LOC, one `agents/vestigial-<slice>-<n>` branch each. After approval, workers delete, prune `scripts/unwired-baseline.json` / fixtures, and validate (`bash scripts/worker-self-check.sh --fix`, plus `bash scripts/sim-gate.sh` only when the diff touches sim, chaos, kernel, transport or coding-prove paths). Tier B → refactor ticket + reviewer sign-off; Tier C → rides in slice batch only for pure doc/flag removals with guard (agent docs: hand off to `@meta-agent-docs-skills` per [`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)). Kernel/telemetry stays report-only.
5. **Weekly stale-script sweep (`~/guardian`, `~/foundry`, `~/dev-aux`; standing approval, so no step 4 card):** `@qa-bug-hunt-hygiene-ops` keeps the script invocation ledger and opens the sweep PRs, one per repo, landing through each repo's owner room.
   - **Run** `node scripts/stale-script-sweep.mts --repo ~/guardian --repo ~/foundry --repo ~/dev-aux --json`, then again with `--apply`, which commits each repo's plan to a local `agents/stale-scripts-<yyyymmdd>` branch and never pushes. The script owns the policy: caller rules, usage beacons, the 14-day window (7 days when no doc or test mentions the script) and the `scripts/archived-scripts.md` row. Never delete a `held` script by hand; missing ledger history is not proof of 0 runs.
   - **Private names:** private foundry names never go in the public guardian archive file.
   - **Opt out** rare but critical scripts (release cuts, onboarding, P0 recovery) with a one-line `// @keep-rare: <reason>` or `# @keep-rare: <reason>` header, never a central exemption list.

## Playbook C — Test suite health

**Never weaken a kernel, verdict, or `0`-FP assertion to make a test faster or greener.** Any `confirmed`/verdict flip or TP/FP fixture edit needs R3-05 `Verdict-flip:` and stays out of this playbook.

1. **C1 — Top-5 slowest fast tests (`>10s`):**

   ```bash
   node -e 'const fs=require("fs"),os=require("os");const p=process.env.KOVO_FAST_TEST_TIMINGS||os.homedir()+"/.cache/kovo/fast-test-timings-live.json";
   const f=JSON.parse(fs.readFileSync(fs.existsSync(p)?p:"scripts/fast-test-timings.json","utf8")).files;
   console.log(JSON.stringify(Object.entries(f).filter(([,ms])=>ms>1e4).sort((a,b)=>b[1]-a[1]).slice(0,5)))'
   ```

   Lens returns `{file, ms, cost class (real sleep | Chromium | cold tsc | serial fixture setup | fuzz iterations), proposed fix}`. Fix the mechanism (inject clocks, share fixtures, seeded corpus + full sweep in `sim-gate`), never the assertion.

2. **C2 — Isolated vs batched census:** `node scripts/lib/fast-test-batches.mjs --json`; log `fastFiles`, `isolated`, `warm`, top 3 `byReason`. Flag increases in `isolated`; propose `agents/test-batch-<slug>` for `global:*` / `header:@isolated` files with self-restoring fixes.
3. **C3 — Test files failing across branches now (daily):** 3 or more branches in 24 h and again in the last 6 h, so one-branch breakage and fixed files drop out. `logs: 0` is `NO_DATA`.

   ```bash
   node -e 'const fs=require("fs"),p=require("path"),os=require("os");const D=p.join(process.env.KOVO_GATE_STATE_DIR||p.join(os.homedir(),".config/kovo"),"merge-logs"),T0=Date.now()-864e5,c={};let logs=0;
   for(const f of fs.readdirSync(D)){const st=fs.statSync(p.join(D,f));if(!st.isFile()||st.mtimeMs<T0)continue;logs++;const b=(/agents_(.+?)-\d{13}/.exec(f)||[0,f.replace(/\.log.*/,"")])[1];
   for(const m of fs.readFileSync(p.join(D,f),"utf8").matchAll(/^\s+FAIL (tests\/[\w./-]+\.test\.ts)/gm)){const e=c[m[1]]??={b:new Set(),last:0};e.b.add(b);e.last=Math.max(e.last,st.mtimeMs)}}
   console.log(JSON.stringify({logs,failing:Object.fromEntries(Object.entries(c).filter(([,e])=>e.b.size>=3&&e.last>=Date.now()-216e5).map(([f,e])=>[f,e.b.size]))}))'
   gh run list --workflow verify.yml --status failure --limit 20 --json databaseId,headBranch,createdAt,conclusion
   ```

   Unrouted files (not on a fix branch or in `tests/QUARANTINE.json`) → `merge/flakes` lens + A4 step 2.

4. **C4 — Dead / never-run tests:** lens lists undiscovered `tests/**/*.test.ts`, expired `QUARANTINE.json` entries (`bash scripts/run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json`), and `skip`/`todo`-only suites → Playbook B Tier C. Dead tests guarding a kernel or `0`-FP property are **re-wired**, never deleted.

## Playbook D — Downward baseline ratchet

Tighten baselines removal-only on one `agents/ratchet-<date>` branch after deletions, Monday, or on slack:

- `scripts/unwired-baseline.json`: `node scripts/check-unwired.ts --write-baseline` (entry count drops; `check-unwired.ts` green).
- `scripts/check-empty-catch.ts` `BASELINE_EMPTY_CATCH_BY_FILE`: lower per-file counts to retired counts printed by `node scripts/check-empty-catch.ts`; drop zeroed keys (`BASELINE_EMPTY_CATCH_TOTAL` drops; check green).

Never raise a count or add an entry here (`--allow-add-with-ticket` belongs to feature streams). Record moved files as a `scripts/path-moves.d/<slug>.json` drop-in. Log before/after totals; validate with `bash scripts/worker-self-check.sh --fix`.

## Playbook E — Prompt ↔ runtime ↔ skill drift audit

Run **one read-only Opus lens per surface below** (split large surfaces; [`audit-fanout.md`](../room-manager/rules/audit-fanout.md)):

- `tool-schemas`: `src/server/engine/live-turn-tool-surface.ts` and `src/server/engine/coding-swarm/{tool-surface,coordinator-tool-surface}.ts` (names, params, caps, handlers) vs `src/server/engine/coding-swarm/{coordinator-prompts,swarm-prompt-doctrine}.ts` and `src/server/runtime/agent/agent-prompts.ts`.
- `prompts`: `src/server/run-safety-budgets.ts`, receipt stages, RPC selectors vs quoted numeric caps, stage names, and selectors in prompt text.
- `skills`: same runtime surfaces vs `.agents/{skills,room-skills}/**/*.md` (cited script paths/flags are owned by [`agent-docs-daily-audit.md`](../room-manager/rules/agent-docs-daily-audit.md)).
- `foundry` (optional): `~/foundry/scripts/*.sh` usage blocks vs flags cited in guardian skills and `AGENTS.md`.

Return `{surface, file:line, drift class (stale tool name | removed param | dead cap | wrong cap value | wrong description | missing tool), runtime proof file:line}` (no prompt bodies). Fix prompts/skills to match runtime (keeping `tests/sys-contract-canary.test.ts` green; add a canary for new drift classes; `.agents/**` edits hand off to `@meta-agent-docs-skills` per [`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)). Option 7 system prompts stay byte-stable — propose drift there on the morning card, never auto-fix.

Run `sys-contract-canary` on a pool node, never the Pino host ([`max-throughput/SKILL.md`](../max-throughput/SKILL.md) §1), via `bash scripts/run-fast-tests.sh` (it re-execs under the `mise.toml` Node pin); an off-pin `node` fails it with `host_promise_hooks_active`.

## Playbook F — Every pool node: worktree / Docker / log GC (daily)

Dry-run first, print counts only, then delete (never touch live work):

1. **Branches, worktrees, logs:** `kovo-dispatch` already runs `node scripts/kovo-housekeeping.mts --apply` every 6 h. Nightly, run it with `--dry-run --json` and log what it plans or keeps; never repeat its deletions by hand. It skips two places: remove `/tmp/wt-*` (`git worktree remove`, no `--force`) only if the branch is merged/deleted, the tree is clean and no running worker owns it; and count, then `-delete`, `~/.config/kovo/merge-queue-logs` files older than 14 days. Never touch `~/.cache/kovo/merge-slots/*`.
2. **Docker:** `docker builder prune --filter until=168h -f` and `docker image prune -f` (dangling only). Never prune volumes by hand (`pool-scheduler.mjs gc` removes only unused ones labelled `dev.kovo.lab=1`), and never remove warm-farm containers or tagged `kovo*:local-dev` images.
3. **Every remote pool node** (iterate `node scripts/pool-scheduler.mjs status --json` `.nodes[]` where `name != "local"`, never hardcode hosts): run via `ssh -o BatchMode=yes -- <node> '<cmd>'` (Docker GC via `node scripts/pool-scheduler.mjs gc [--node-name <node>] --dry-run` first; extend `foundry/scripts/remote-lab-exec.sh` when applicable). Clear bundle/result `mktemp` dirs >14 days. Never delete under `~/warm-farm` except via `warm-oss-farm.sh down --purge`.
4. **Capacity:** `df -P /` free `>= 15%` per host and every pool node `online` in `pool-scheduler.mjs status --json`.
5. Log `{branchesDeleted, worktreesRemoved, logsDeleted, dockerReclaimedGB}` per host. Card only on refused step, `< 15%` free, or offline node.

## Playbook G — Warm-farm & `$0`-cassette freshness (daily)

1. **Warm farm healthy:** `foundry/scripts/warm-oss-farm.sh status --json` on each headless node per `~/.config/kovo/warm-farm-topology.json` (`appToNode`, `<= maxStandingContainers`). Down/unhealthy target → one `warm-oss-farm.sh up --targets <app>` retry, then `reset --target <app>`; second failure → card.
2. **`kovo:local-dev` matches `origin/main`:** after `git fetch origin main`, compare `docker image inspect kovo:local-dev --format '{{.Created}}'` on each warm-farm node (`~/.config/kovo/warm-farm-topology.json`, as in G1) vs `git log -1 --format=%cI origin/main -- src worker Dockerfile package.json package-lock.json`. If older, sync with `~/foundry/scripts/remote-lab-exec.sh --host <node> --sync-repo` and rebuild via `--local-images` (never pull GHCR for dev).
3. **Committed cassettes green in `$0` playback** (on a pool node, never the Pino host: [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) §1): `node --test tests/sim/v9-cassette-replay.test.ts tests/sim/recall-default-on-replay.test.ts` (~3s) or `bash scripts/sim-gate.sh`. Red replay → `merge/flakes` lens as a deterministic regression; never re-record until root cause is known.
4. Log `{farm: up/total, imageFresh, cassettes: pass/total}`. Silent when all three green.

## Playbook I — Idle-Cluster Single-Read File Diet (`scripts/single-read-diet-gate.mjs`)

Triggered on the daily 06:00 run AND the recurring idle-cluster daemon (`30 */2 * * *`):
`node scripts/single-read-diet-gate.mjs --json`.

- **`YIELD`** (any `reason`): **100% silent** — no card, no dispatch.
- **`DISPATCH`:** dispatch disjoint Opus modularization splits (one candidate per stream, never overlapping active leases) bringing each hot `> 800L / > 46,080B` file — `src/server/kernel/**` included — under both `read_file` boundaries.
- **Kernel candidates (`isKernel: true`)** ALWAYS run with `--allow-kernel --kernel-review` (R3-05 lane unchanged: [rules 2 and 6](../../rules/r3-05-kernel-review.md), async post-merge review by default) or an AST-verified `Kernel-cosmetic:` trailer when purely mechanical.

## Playbook J — Daily Merge-Gate & Test-Speed Audit (`scripts/test-speed-gate.mts`)

Runs daily at **06:37 local** in `@qa-bug-hunt-hygiene-ops`.

- **Step 0 — Yield:** stop silently on gate `YIELD_RED_MAIN` or diet-gate `active_p0_wave`.
- **Step 1 — `$0` gate:** run `node scripts/test-speed-gate.mts --json` (first run: `--init <sha>`; ledger: `~/.config/kovo/test-speed-audit-ledger.json`). On `GREEN`, run `node scripts/test-speed-gate.mts --mark-audited <headSha>` and stay silent.
- **Step 2 — Audit:** on `RUN_AUDIT`, run up to **4 read-only Opus lenses** (`--mode research --pool remote`), each scoped strictly to the gate's signals: `newSlowTests`, `grownTests`, `addedSleepFiles`, `addedSpawnFiles`, `gatePhaseRegressions`.
- **Step 3 — Track A (zero-tradeoff speedups):** no deleted assertions, no fidelity loss, no confirmation-kernel (`kernel-manifest.json`) or Harness Design Law edits. Auto-dispatch disjoint Opus streams of `<= 5` files on `--pool remote` after a lease check. Edits inside the `@merge-ops` lease ([`merge-train-ci` §5](../merge-train-ci/SKILL.md#5-ownership--leases)) route to `@merge-ops`; lease overlaps route to `@coordinator`.
- **Step 4 — Track B (tradeoffs, human-only):** lowering seed/fuzz counts, moving tests out of the merge gate, shortening drain/timeout windows, or narrowing gate scope are **never** auto-fixed — emit ONE human-only `<pino-action>` card per [`human-only-decisions.md#3`](../room-manager/rules/human-only-decisions.md) (timeouts and seed counts are numeric caps) with **no `recommended` option**, a `Lean:` evidence line, and per-option `lean=`, stating measured seconds saved and the exact fidelity tradeoff. Retiring superseded tests and slow-test diets are not human-only: they follow the `tests/**`-only exemption in [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) (diets go to `@perf-velocity-ops`).
- **Step 5 — Close:** run `node scripts/test-speed-gate.mts --mark-audited <headSha>`, then post one concise report only if something was dispatched or carded.

## Exit checklist

- [ ] Step 0 ran first; heavy work deferred if P0 or release was busy.
- [ ] Nightly `$0` checks ran for ALL of A–G, busy or not: silent only when all seven green, else one card + Opus fix workers. Metrics from A1 only — no raw logs.
- [ ] Sweep (if due): 8–16 slices with grep proof, ledger updated, Tier-A batches bounded & proposed (not auto-merged); deep sweeps fanned out via `kovo-dispatch.mjs --dag` across guardian, foundry, and test/CI.
- [ ] C: nightly `$0` C1–C4 checks ran (lens passes weekly/red); zero kernel or `0`-FP assertions weakened.
- [ ] D: baselines only moved down. E (if due): drift rows carry runtime proof; `sys-contract-canary` green.
- [ ] F: GC dry-run counted first; nothing live, unmerged, dirty, or merge-slot touched across local and remote nodes.
- [ ] G: farm, `kovo:local-dev` freshness, and cassette playback logged.
- [ ] I: diet gate ran; silent on `YIELD`; kernel splits only via `--kernel-review` or `Kernel-cosmetic:`.
- [ ] J: test-speed gate ran (`06:37`) per Playbook J Steps 0–5 (Track B tradeoffs only via a human-only card, never auto-fixed); `--mark-audited <headSha>` recorded.
- [ ] No kernel/telemetry edits outside Playbook I's R3-05-reviewed splits. No pushes; `main` only via the merge train (lane P3), never ahead of P0 merges.
