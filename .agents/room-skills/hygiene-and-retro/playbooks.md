# Hygiene, Vestigial Sweep & Productivity Retro — Playbooks A–I

On-demand reference for [`hygiene-and-retro/SKILL.md`](SKILL.md). Contains the full `$0` check commands,
lens contracts, fix workflows, and exit checklist for Step 0 and Playbooks A–I.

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

- **Busy** = any of: `runningWorkers > 0` on a P0 or release stream, `mergeReady > 0`, `mainRed`, or an open P0 / release item in the curated (non-AUTO) part of `priorities.md`. When busy, **defer Playbook B, deep lenses, and fix dispatch to the next 06:00**. Always run the nightly `$0` A–H checks and write their log lines. Never queue hygiene branches ahead of P0 merges or consume P0 merge bandwidth.
- **Never touch** `src/server/kernel/*`, any confirmation-kernel file (`scripts/kernel-manifest.json` / `CONFIRMATION_KERNEL_FILE_RE`), or the telemetry privacy surface (`src/server/orchestration/telemetry/*`, `tests/telemetry-privacy.test.ts`). Record flagged items in the ledger as `kernel-review-needed` or `telemetry-owner-needed` and leave the code alone (Playbook I kernel splits ARE the R3-05 lane: `--kernel-review`).
- Never push, never touch `main` directly. Every change lands through `scripts/merge-stream.sh <branch>`.

## Playbook A — Telemetry-grounded velocity retro (daily)

### A1. Structured metrics check (~1s, `$0` LLM, zero raw logs)

Run from a repo checkout (reads `scripts/unwired-baseline.json` and `git`). Parses **only** structured state: `worker-registry.json` fields, one-line `worker-gate:` / `run-fast-tests:` / `run-static-checks:` summary lines from merge logs, and `type` counts plus `swarm` `add` arguments from the room transcript. Never prints bodies, prompts, briefs, diffs, or test output (`unjustified_gemini_spawns` reports worker names only). Set `RETRO_HOURS=168` for weekly. `KOVO_ROOM_TRANSCRIPT` is optional. Ops-mode live jobs (`mode: 'ops'`, e.g. `ops:oss-verify-*`) are reported as `opsWorkers` and excluded from exit-42 and straggler metrics.

```bash
node -e "$(cat <<'JS'
const fs=require('fs'),path=require('path'),cp=require('child_process');
const S=process.env.KOVO_STATE_DIR||path.join(require('os').homedir(),'.config/kovo');
const H=+(process.env.RETRO_HOURS||24),T0=Date.now()-H*36e5;
const q=(a,p)=>{if(!a.length)return 0;const s=[...a].sort((x,y)=>x-y);return s[Math.min(s.length-1,Math.floor(p*s.length))]};
const Wall=Object.values(JSON.parse(fs.readFileSync(path.join(S,'worker-registry.json'),'utf8')).workers||{})
  .filter(w=>w.finishedAt&&Date.parse(w.finishedAt)>=T0);
const W=Wall.filter(w=>w.mode!=='ops'),opsN=Wall.length-W.length;
const dur=W.map(w=>(Date.parse(w.finishedAt)-Date.parse(w.startedAt))/6e4),p50=q(dur,.5),p90=q(dur,.9);
const e42=W.filter(w=>w.exitCode===42).length;
const D=path.join(S,'merge-logs'),runs=[];
for(const f of fs.existsSync(D)?fs.readdirSync(D):[]){const st=fs.statSync(path.join(D,f));if(!st.isFile()||st.mtimeMs<T0)continue;
  const L=fs.readFileSync(path.join(D,f),'utf8').split('\n').filter(l=>/^(worker-gate|run-fast-tests|run-static-checks): (PASS|FAIL)/.test(l));
  const g=L.find(l=>l.startsWith('worker-gate:'));
  if(g)runs.push({b:f.replace(/-\d{8}T.*$/,''),t:st.mtimeMs,pass:/: PASS/.test(g),
    stat:L.some(l=>/^run-static-checks: FAIL|FAIL-FAST/.test(l)),test:L.some(l=>/^run-fast-tests: FAIL/.test(l))})}
runs.sort((a,b)=>a.t-b.t);let fl=0;
runs.forEach((r,i)=>{const n=runs.slice(i+1).find(x=>x.b===r.b);if(r.test&&!r.stat&&n&&n.pass&&n.t-r.t<12e5)fl++});
const tx={},TP=process.env.KOVO_ROOM_TRANSCRIPT,hasTx=!!(TP&&fs.existsSync(TP)),ugW=[],ugSeen=new Set();
const adds=(v,o=[])=>{if(typeof v==='string'&&/^\s*\{/.test(v)){try{v=JSON.parse(v)}catch{return o}}
  if(v&&typeof v==='object'){if(v.action==='add'&&/^gemini-/i.test(String(v.model||'')))o.push(v);else for(const c of Object.values(v))adds(c,o)}return o};
const proven=a=>{const b=JSON.stringify(a);return(/Agent-docs-author:\s*gemini-4-neon/i.test(b))||(/\bexit=42\b/.test(b)&&/worker-logs\/[^\s"'`]+\.log\b/.test(b)&&/[^\s"'`]+\.kovo-handoff\.json\b/.test(b))};
if(hasTx)for(const l of fs.readFileSync(TP,'utf8').split('\n')){try{const e=JSON.parse(l);
  if(Date.parse(e.timestamp||e.ts||0)>=T0){const k=e.type||e.kind||'?';tx[k]=(tx[k]||0)+1;
    for(const a of adds(e)){const n=String(a.name||'?'),id=JSON.stringify(a);if(ugSeen.has(id))continue;ugSeen.add(id);
      if(/^c[\w-]*-(carbon|neon)$/i.test(n)&&a.workspace!=='share')continue;if(!proven(a))ugW.push(n)}}}catch{}}
const sh=c=>{try{return cp.execSync(c,{encoding:'utf8',stdio:['ignore','pipe','ignore'],timeout:2e4})}catch(e){return String(e.stdout||'')}};
const pend=+(sh('node scripts/check-kernel-review.ts --list-pending').match(/\((\d+) open kernel post-reviews?/)||[,-1])[1];
const nb=j=>{try{const b=JSON.parse(j);return['baselinedExports','ticketedAdditions','keepUnwired'].reduce((s,k)=>s+(b[k]||[]).length,0)}catch{return NaN}};
const old=sh(`git rev-list -1 --before=${H}.hours main`).trim();
const ub=nb(fs.readFileSync('scripts/unwired-baseline.json','utf8'))-(old?nb(sh(`git show ${old}:scripts/unwired-baseline.json`)):NaN);
const m={hours:H,workers:W.length,opsWorkers:opsN,exit42Pct:+(W.length?100*e42/W.length:0).toFixed(1),p50Min:+p50.toFixed(1),p90Min:+p90.toFixed(1),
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

- `exit42Pct` (handoffs / finished workers): **green** `< 5%`; lens: `workers/stragglers`.
- `flakePct` (fast-test FAIL → same-branch PASS ≤20 min, no static fail / gate runs): **green** `< 2%`; lens: `merge/flakes`.
- `p90p50` (worker wall-clock p90 / p50): **green** `< 2.5x`; lens: `workers/stragglers` + `coordinator/kovo-worker-1`.
- `postReviewPending` (`check-kernel-review.ts --list-pending`): **green** `0` (`-1` = check failed → anomaly); report only (R3-05 lane owns it).
- `unwiredBaselineDelta` (`scripts/unwired-baseline.json` entries vs `main` `RETRO_HOURS` ago): **green** `<= 0`; lens: Playbook B (`scripts/skills` + owning slice).
- `unjustified_gemini_spawns` (room-transcript `swarm` `add` with `model` `gemini-*` excluding read-only `c*-carbon`/`c*-neon` seats, agent-docs workers carrying `Agent-docs-author: gemini-4-neon`, and briefs citing `exit=42` + `worker-logs/…log` + `.kovo-handoff.json`; `null` = no transcript): **green** `0` (`> 0` trips the morning anomaly card); lens: `coordinator/kovo-worker-1` + card lists `unjustifiedGeminiWorkers`.

Static `FAIL-FAST` guards are deterministic worker errors, not flakes: count them in `staticFails`; recurring guards go to `coordinator/kovo-worker-1`. `unjustified_gemini_spawns` enforces [`gemini-workers.md`](../room-manager/rules/gemini-workers.md): agent-docs-only Gemini Neon spawns ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)) and read-only `consult-neon` stay uncounted. Always set `KOVO_ROOM_TRANSCRIPT` on nightly runs.

### A2b. `$0` 5-tripwire velocity gate (daily 06:00 retro + 6h Velocity Kaizen cron)

Run `node scripts/velocity-gate.mjs --json` (default `--window-hours 6`; `--window-hours 24` in daily retro) in Playbook A and in the 6h Velocity Kaizen cron (`0 */6 * * *`). Reads only structured telemetry (missing telemetry = `sampleCount: 0`, green):

- `merge_median_sec`: `>= 3` merges and median `elapsed` `> 75s`.
- `merge_bounce_rate`: `>= 4` merges and `GATE_FAILED`/`BASE_MOVED`/`CONFLICT` share `> 0.20`.
- `red_lock_stall_min`: `main-red.lock` held (+ GHA `timed_out` minutes unless `--skip-gh`) `> 10m`.
- `pool_saturation_rate`: `>= 4` worker logs and `POOL_WAIT`/`POOL_FLOOR` share `> 0.30`.
- `slow_fast_test_sec`: slowest fast-test file `> 15s` (excludes `// @isolated`, `tests/ui/`, `allowSlow`).

- **`action === "GREEN"`:** **100% silent**, `$0` LLM, ZERO `scripts/` edits.
- **`action === "TRIPPED"`:** yield (log only) while a P0 release cut or big-bang cutover is in flight. Otherwise dispatch **ONE** targeted Opus fix (`scripts/kovo-dispatch.mjs`) scoped strictly to the tripped `id` and `detail`. Core merge/CI policy changes → one `<pino-action>` card instead of dispatching.

### A3. Green night (ALL of A–H green): silent

Append exactly **6 lines** to `~/.config/kovo/priorities.md` under `## Hygiene retro log` **below** `<!-- AUTO:LIVE-END -->` (create heading if missing; never write inside AUTO:LIVE markers; keep only the latest 7 entries = 42 lines). **Post nothing to chat** ([`quiet-turns-and-memory.md`](../room-manager/rules/quiet-turns-and-memory.md)).

```text
- 2026-12-04 06:00 retro GREEN (24h): workers=<n> exit42=<x>% p50/p90=<a>/<b>m (<r>x)
  gate: runs=<n> pass=<n> static=<n> test=<n> flakes=<n> (<x>%)
  kernel post-review pending=0 · unwired-baseline delta=<d> · unjustified_gemini_spawns=<0|n/a>
  transcript: <top 3 event types with counts, or "n/a">
  nightly A–H: A=ok B=ok C=ok D=ok E=ok F=ok G=ok H=ok · C2 isolated=<n>/<fast> · F GC=<GB> local/w1 · G farm=<up>/3 cassettes=<pass>/<n>
  next: <Playbook B due date | deferred (P0 busy)>
```

### A4. Anomaly (A red, or any of B–H red): lenses, auto-fix, one card

1. **Dispatch the lenses in parallel** as one background batch (`node scripts/kovo-dispatch.mjs --pool auto --dag retro-lenses.json`, 3 read-only `--mode research` jobs: `retro-stragglers`, `retro-flakes`, `retro-coord`; pass metrics JSON + lens brief only, never raw logs; ≤30-line structured return):
   - `workers/stragglers`: `{branch, durMin, cause class, fix lease}`
   - `merge/flakes`: `{test file, failure class, root-cause file:line, proposed deterministic fix}`
   - `coordinator/kovo-worker-1`: `{waste class, minutes lost, rule or skill edit to propose}`
2. **Auto-fix concrete gate flakes.** Each `merge/flakes` row with a concrete root cause gets one implement worker on `agents/fix-gate-flake-<slug>` (`fix(gate):` / `test(worker-gate):`). Fix the mechanism (deterministic ordering, isolated state, injected clocks); never bump timeouts or add retries; quarantine (`tests/QUARANTINE.json`) only when intractable. Gate-repair commits are **`tests/` only** unless carrying `Kernel-change:` + `Reviewed-by:` (R3-05 §4). Merge via `scripts/merge-stream.sh` only when the P0 queue is empty. Stragglers and coordinator findings are **proposals**, not auto-fixes.
3. **Surface exactly one morning card** (unfenced in the real message; set `supersedes` to yesterday's open retro card) and append the 6-line log entry (`ANOMALY` + `<letter>=RED`):

   ```xml
   <pino-action tag="RETRO-2026-12-04" question="06:00 retro: flakes 15.6%, p90/p50 2.8x, exit42 5%. Apply?" supersedes="RETRO-2026-12-03">
     <option key="a" recommended>Merge the 2 flake fixes + adopt the 1 proposed pacing rule</option>
     <option key="b">Merge the flake fixes only</option>
     <option key="c">Hold everything until the P0 wave lands</option>
   </pino-action>
   ```

## Playbook B — 6-slice vestigial code & dead-path sweep

Run only when Step 0 is not busy and `main` is green (`main-red.lock` clear, last merge-gate PASS).

1. **Dispatch 6–12 parallel read-only Opus slices** (`--mode research`, one `kovo-dispatch.mjs --dag`; split large slices; add `foundry` slice via `"targetMirror"`):
   - `engine`: `src/server/engine*/`, planners, Lead Market / hunters
   - `verify`: `src/server/verify/`, oracles, choreography (kernel files **report-only**)
   - `core/discovery`: discovery, surface / route enrichment, protocol codecs
   - `orchestration/ui`: `src/server/orchestration/` (telemetry **excluded**), `src/components/`, RPC
   - `scripts/skills`: `scripts/`, `.agents/skills/`, `scripts/unwired-baseline.json`
   - `tests`: `tests/` orphan suites, dead fixtures, stale `QUARANTINE.json` entries
2. **Mandatory grep-caller proof** (`grep -rn` / `check-unwired` `reachability.testOnlyKeys`) classified into:
   - **Tier A — 0 live callers** (no production caller; dynamic/RPC/prompt/`keepUnwired` checked) → deletable.
   - **Tier B — dual-path** (two mechanisms doing one job) → name authoritative path, legacy path, flag, and static guard.
   - **Tier C — dead flags / docs** → always-on/off flags, unread defaults, retired doc/prompt descriptions.
     Return `{tier, symbol, file:line, proof, est LOC}` with no code bodies.
3. **Update `~/.config/kovo/vestigial-ledger.md`** (deduped rows: `id · tier · file:line · proof cmd · first-seen · status (open | batched | deleted | rejected: <why>)`). Re-verify every `open` row each sweep and close stale rows.
4. **Propose bounded Tier-A deletion batches** (green `main` only): one `<pino-action>` card offering ≤3 batches, disjoint leases, ≤~1.5k deleted LOC, one `agents/vestigial-<slice>-<n>` branch each. After approval, workers delete, prune `scripts/unwired-baseline.json` / fixtures, validate (`targeted tests`, `npx tsc --noEmit --incremental`, `bash scripts/worker-gate.sh --preflight`, `bash scripts/sim-gate.sh`), and merge via `scripts/merge-stream.sh`. Tier B → refactor ticket + reviewer sign-off; Tier C → rides in slice batch only for pure doc/flag removals with guard (agent docs via Neon per [`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)). Kernel/telemetry stays report-only.

## Playbook C — Test suite health

**Never weaken a kernel, verdict, or `0`-FP assertion to make a test faster or greener.** Any `confirmed`/verdict flip or TP/FP fixture edit needs R3-05 `Verdict-flip:` and stays out of this playbook.

1. **C1 — Top-5 slowest fast tests (`>10s`):**

   ```bash
   node -e 'const fs=require("fs"),os=require("os");const p=process.env.FAST_TEST_TIMINGS_PATH||os.homedir()+"/.cache/kovo/fast-test-timings.json";
   const f=JSON.parse(fs.readFileSync(fs.existsSync(p)?p:"scripts/fast-test-timings.json","utf8")).files;
   console.log(JSON.stringify(Object.entries(f).filter(([,ms])=>ms>1e4).sort((a,b)=>b[1]-a[1]).slice(0,5)))'
   ```

   Lens returns `{file, ms, cost class (real sleep | Chromium | cold tsc | serial fixture setup | fuzz iterations), proposed fix}`. Fix the mechanism (inject clocks, share fixtures, seeded corpus + full sweep in `sim-gate`), never the assertion.

2. **C2 — Isolated vs batched census:** `node scripts/lib/fast-test-batches.mjs --json`; log `fastFiles`, `isolated`, `batched`, top 3 `byReason`. Flag increases in `isolated`; propose `agents/test-batch-<slug>` for `slow` / `global:*` files with self-restoring fixes.
3. **C3 — New flakes within 24h (daily):**

   ```bash
   node -e 'const fs=require("fs"),p=require("path"),os=require("os");const D=p.join(process.env.KOVO_STATE_DIR||p.join(os.homedir(),".config/kovo"),"merge-logs"),T0=Date.now()-864e5,c={};
   for(const f of fs.readdirSync(D)){const st=fs.statSync(p.join(D,f));if(st.mtimeMs<T0)continue;
   for(const m of fs.readFileSync(p.join(D,f),"utf8").matchAll(/^\s+FAIL (tests\/[\w./-]+\.test\.ts)/gm))c[m[1]]=(c[m[1]]||0)+1}
   console.log(JSON.stringify(c))'
   gh run list --workflow verify.yml --status failure --limit 20 --json databaseId,headBranch,createdAt,conclusion
   ```

   Unrouted files (not on a fix branch or in `tests/QUARANTINE.json`) → `merge/flakes` lens + A4 step 2.

4. **C4 — Dead / never-run tests:** lens lists undiscovered `tests/**/*.test.ts`, expired `QUARANTINE.json` entries (`bash scripts/run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json`), and `skip`/`todo`-only suites → Playbook B Tier C. Dead tests guarding a kernel or `0`-FP property are **re-wired**, never deleted.

## Playbook D — Downward baseline ratchet

Tighten baselines removal-only on one `agents/ratchet-<date>` branch after deletions, Monday, or on slack:

- `scripts/unwired-baseline.json`: `node scripts/check-unwired.ts --write-baseline` (entry count drops; `check-unwired.ts` green).
- `scripts/size-baseline.json`: `node scripts/check-function-growth.ts --write-baseline` (`--baseline` green; no `prune-fail`).
- `scripts/check-empty-catch.ts` `BASELINE_EMPTY_CATCH_BY_FILE`: lower per-file counts to retired counts printed by `node scripts/check-empty-catch.ts`; drop zeroed keys (`BASELINE_EMPTY_CATCH_TOTAL` drops; check green).

Never raise a count or add an entry here (`Split-ticket:` / `--allow-add-with-ticket` belongs to feature streams). Record moved files in `scripts/path-moves.json`. Log before/after totals; validate with `bash scripts/worker-gate.sh --preflight`; merge via `scripts/merge-stream.sh` when P0 queue is empty.

## Playbook E — Prompt ↔ runtime ↔ skill drift audit

Run **3–4 parallel read-only Opus lenses**:

- `tool-schemas`: `src/server/engine/live-turn-driver.ts` (names, params, caps, handlers) vs `src/server/engine/prompt-views.ts` and `src/server/runtime/agent/agent-prompts.ts`.
- `prompts`: `src/server/run-safety-budgets.ts`, receipt stages, RPC selectors vs quoted numeric caps, stage names, and selectors in prompt text.
- `skills`: same runtime surfaces vs `.agents/skills/**/*.md` (cited script paths/flags are Playbook H3's job).
- `foundry` (optional): `~/foundry/scripts/*.sh` usage blocks vs flags cited in guardian skills and `AGENTS.md`.

Return `{surface, file:line, drift class (stale tool name | removed param | dead cap | wrong cap value | wrong description | missing tool), runtime proof file:line}` (no prompt bodies). Fix prompts/skills to match runtime (keeping `tests/sys-contract-canary.test.ts` green; add a canary for new drift classes; `.agents/**` edits go to Gemini Neon per [`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)). Option 7 system prompts stay byte-stable — propose drift there on the morning card, never auto-fix.

Run `sys-contract-canary` with the pinned Node (`scripts/run-fast-tests` adds the mise pin); plain `/usr/bin/node` 26.12 fails it with `host_promise_hooks_active`.

## Playbook F — Every pool node: worktree / Docker / log GC (daily)

Dry-run first, print counts only, then delete (never touch live work):

1. **Merged branches:** `git branch --merged main --list 'agents/*'` minus running workers or queued merges → `git branch -d` (never `-D`).
2. **Orphaned worktrees:** `git worktree prune`; remove `/tmp/wt-*` (`git worktree remove`, no `--force`) only if branch is merged/deleted, tree is clean, and no running worker owns it. Never touch `~/.cache/kovo/merge-slots/*`.
3. **Logs >14 days:** `find ~/.config/kovo/{worker-logs,merge-logs,merge-queue-logs} -type f -mtime +14` (count, then `-delete`; run A1 first).
4. **Docker:** `docker builder prune --filter until=168h -f` and `docker image prune -f` (dangling only). Never prune volumes, warm-farm containers, or tagged `kovo*:local-dev` images.
5. **Every remote pool node** (iterate `node scripts/pool-scheduler.mjs status --json` `.nodes[]` where `name != "local"`, never hardcode hosts): run via `ssh -o BatchMode=yes -- <node> '<cmd>'` (Docker GC via `node scripts/pool-scheduler.mjs gc [--node-name <node>] --dry-run` first; extend `foundry/scripts/remote-lab-exec.sh` when applicable). Clear bundle/result `mktemp` dirs >14 days. Never delete under `~/warm-farm` except via `warm-oss-farm.sh down --purge`.
6. **Capacity:** `df -P /` free `>= 15%` per host and every pool node `online` in `pool-scheduler.mjs status --json`.
7. Log `{branchesDeleted, worktreesRemoved, logsDeleted, dockerReclaimedGB}` per host. Card only on refused step, `< 15%` free, or offline node.

## Playbook G — Warm-farm & `$0`-cassette freshness (daily)

1. **Warm farm healthy:** `foundry/scripts/warm-oss-farm.sh status --json` on each headless node per `~/.config/kovo/warm-farm-topology.json` (`appToNode`, `<= maxStandingContainers`). Down/unhealthy target → one `warm-oss-farm.sh up --targets <app>` retry, then `reset --target <app>`; second failure → card.
2. **`kovo:local-dev` matches `origin/main`:** after `git fetch origin main`, compare `docker image inspect kovo:local-dev --format '{{.Created}}'` on `kovo-worker-1` vs `git log -1 --format=%cI origin/main -- src worker Dockerfile package.json package-lock.json`. If older, sync with `~/foundry/scripts/remote-lab-exec.sh --host kovo-worker-1 --sync-repo` and rebuild via `--local-images` (never pull GHCR for dev).
3. **Committed cassettes green in `$0` playback:** `node --test tests/sim/v9-cassette-replay.test.ts tests/sim/recall-default-on-replay.test.ts` (~3s) or `bash scripts/sim-gate.sh`. Red replay → `merge/flakes` lens as a deterministic regression; never re-record until root cause is known. Keep `<= 8` cassettes / `<= 100 KB` caps.
4. Log `{farm: up/total, imageFresh, cassettes: pass/total}`. Silent when all three green.

## Playbook H — Meta-hygiene: `AGENTS.md` & `.agents/**`

E owns prompt ↔ runtime drift; H owns doc ↔ doc duplication and stale repo citations. H1 + H3 run inline (`$0`, ~1s); H2 runs **2–3 read-only Opus lenses** (`h-dedup-agents-vs-coord-room`, `h-dedup-agents-vs-other-skills`, `h-conflicts`).

1. **H1 — Byte budget & single-read telemetry:** `node scripts/check-agents-md-size.ts` fails closed above **22528 bytes** (`warn >= 21000`); `node scripts/check-skill-read-limits.ts --json` flags any skill doc approaching `46,080 B / 800 L`.

   ```bash
   node -e 'const fs=require("fs"),b=fs.statSync("AGENTS.md").size;
   console.log(JSON.stringify({agentsMd:b,cap:22528,headroom:22528-b,warn:b>=21000,over:b>22528,
     rules:Object.fromEntries(fs.globSync(".agents/rules/*.md").map(f=>[f.slice(14),fs.statSync(f).size])),
     skills:Object.fromEntries(fs.globSync(".agents/skills/**/*.md").map(f=>[f.slice(15),fs.statSync(f).size]))}))'
   ```

   `over` = Step 0 busy, diet branch first; `warn` = next H run proposes net-negative `AGENTS.md` diet; >15% week-over-week skill growth without a new playbook/stage → H2 lens pass.

2. **H2 — Single source of truth:**
   - `AGENTS.md`: universal worker one-liners + links (plus test-pinned R3-05 summary).
   - `.agents/rules/*.md` (flat, globbed): auto-injected domain worker rules (`telemetry-privacy`, `ui-visual-qa`, `r3-05-kernel-review`, `context-and-slice-hygiene`, `test-ladder`, `default-on-flip-gate`, `script-tests-real-process`, `harness-design-laws`, `runtime-caps`, `seam-port-adts`).
   - `room-manager/SKILL.md`: room identity, thin-orchestrator role, trivial-edit escape hatch, and concise links to `room-manager/rules/*.md`.
   - `room-manager/rules/*.md`: single-topic canonical host/coordinator rule docs (routing ladder, Gemini worker ban, Neon-only agent-docs authorship, review models, host model & consults, brief writing, `<pino-action>` cards, human-only decisions, neutral questions, cross-room handoffs, room spin-offs, cross-repo delegation, room secrets, parallelism & merging, trunk-first landing & cutover, audit fan-out, proactive reflexes, quiet turns & memory, pulse & autonomous lease, plan tracking).
   - `room-manager/recipes.md`: CLI, bridge/OOM, OpenCode recovery, and operational recipes.
   - `coordinator/SKILL.md`: 1-call budget, cross-room intake pointer, benchmark hygiene, SLA watchdog.
   - Other skills: own workflow procedure only; link to canonical rule docs and never restate invariants.
     Lenses return `{class (duplicate | conflict | orphan-pointer), rule, locations file:line, owner, action}`. Duplicates collapse to owner; conflicts match runtime/gate script or go on card (stricter reading wins on safety/telemetry/kernel/`0`-FP until human decides).

3. **H3 — Stale citations:** find missing backticked paths and unknown `--flags` across `AGENTS.md`, `.agents/rules/*.md`, and `.agents/skills/**/*.md`:

   ```bash
   node -e '
   const fs=require("fs"),os=require("os"),p=require("path"),{execFileSync:x}=require("child_process");
   const F=["AGENTS.md",...fs.globSync(".agents/rules/*.md"),...fs.globSync(".agents/skills/**/*.md")];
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

   Verify flagged `--flag` with `--help` first. Point at successor or delete retired lines.

4. **H4 — Tighten only, diff-verified (Neon-only per [`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)):** propose **one** `agents/meta-hygiene-<date>` branch authored ONLY by Gemini Neon (`gemini-4-neon-high`, `workspace="share"`, commit trailer `Agent-docs-author: gemini-4-neon`; NOT counted as `unjustified_gemini_spawns`), never auto-merged:
   - never weaken safety, telemetry, kernel, or `0`-FP invariants (telemetry/kernel sections stay report-only);
   - keep `AGENTS.md` bytes net-negative or equal;
   - `grep -rln '<phrase>' tests scripts` before removing phrases (preserve `check-agents-md-size`, `release-kovo-skill`, `telemetry-privacy`, `r3-kernel-cosmetic-gate`, `suite-governance-ratchets`);
   - pass the **dropped-normative-sentence check** against `main` (`dropped === 0` or every drop justified by an owner copy `file:line`):

     ```bash
     BASE=main node -e '
     const fs=require("fs"),{execFileSync:x}=require("child_process"),B=process.env.BASE||"main";
     const F=[...new Set(["AGENTS.md",...fs.globSync(".agents/rules/*.md"),...fs.globSync(".agents/skills/**/*.md"),...x("git",["ls-tree","-r","--name-only",B,".agents/rules",".agents/skills"],{encoding:"utf8"}).split("\n").filter(f=>f.endsWith(".md"))])];
     const RX=/\b(never|must|only|fail[- ]closed|kill-switch|opt-in|default[- ]off|0`? (?:TP\/)?FP|Reviewed-by|Verdict-flip|Kernel-|Expedited-|Post-review|NEVER)\b/i;
     const sents=t=>t.replace(/^[ \t]*>[ \t]?/gm,"").replace(/\s+/g," ").split(/(?<=[.;:!?])\s+(?=[A-Z`*(\[\d])|\s(?=\d+\. |- |#+ )/).map(s=>s.replace(/^[-*>#\d. ]+/,"").trim()).filter(s=>s.length>24&&RX.test(s));
     const all=get=>new Set(F.flatMap(f=>sents(get(f))));
     const before=all(f=>{try{return x("git",["show",`${B}:${f}`],{encoding:"utf8",stdio:["ignore","pipe","ignore"]})}catch{return""}});
     const after=all(f=>fs.existsSync(f)?fs.readFileSync(f,"utf8"):"");
     const dropped=[...before].filter(s=>!after.has(s));
     console.log(JSON.stringify({base:B,normativeBefore:before.size,normativeAfter:after.size,dropped:dropped.length,sample:dropped.slice(0,20).map(s=>s.slice(0,140))}))'
     ```

   - validate with `node scripts/check-agents-md-size.ts`, `node scripts/check-skill-read-limits.ts`, `node scripts/check-agent-docs-author.mts`, `node --test tests/check-agents-md-size.test.ts tests/check-skill-read-limits.test.ts tests/release-kovo-skill.test.ts tests/sys-contract-canary.test.ts`, and `bash scripts/worker-gate.sh --preflight`; merge via `scripts/merge-stream.sh` when P0 queue is empty.
5. Log `{agentsMdBytes, headroom, dupes, conflicts, stale, dropped}` in the retro log line. Card only on `over`, unresolved conflict, or proposed diet branch.

## Playbook I — Idle-Cluster Single-Read File Diet (`scripts/single-read-diet-gate.mjs`)

Triggered on the daily 06:00 run AND the recurring idle-cluster daemon (`30 */2 * * *`):
`node scripts/single-read-diet-gate.mjs --json`.

- **`YIELD`** (red main, active P0 recall/cutover wave, low headless headroom, or high Claude weekly quota use): **100% silent** — no card, no dispatch.
- **`DISPATCH`:** dispatch disjoint Opus modularization splits (one candidate per stream, never overlapping active leases) bringing each hot `> 800L / > 46,080B` file — `src/server/kernel/**` included — under both `read_file` boundaries while ratcheting `scripts/size-baseline.json` downward in the same branch.
- **Kernel candidates (`isKernel: true`)** ALWAYS run with `--allow-kernel --kernel-review` (R3-05 lane unchanged: fresh independent Opus review + `check-kernel-review.ts --fail-on-pending`, 0 open post-reviews) or an AST-verified `Kernel-cosmetic:` trailer when purely mechanical. Non-kernel candidates auto-merge by default via `kovo-dispatch.mjs` (pass `--hold` only when staging a branch unlanded).

## Playbook J — Daily Merge-Gate & Test-Speed Audit (`scripts/test-speed-gate.mts`)

Runs daily at **06:37 local** in `@qa-bug-hunt-hygiene-ops` (script landed at `c6eeffd94`; baseline 10-lens Opus audit at `origin/main @ cf7b9e5e5`).

- **Step 0 — Yield:** stop silently if `main-red.lock` exists or `scripts/single-read-diet-gate.mjs` reports `active_p0_wave`.
- **Step 1 — `$0` gate:** run `node scripts/test-speed-gate.mts --json` (ledger: `~/.config/kovo/test-speed-audit-ledger.json`). On `GREEN`, run `node scripts/test-speed-gate.mts --mark-audited <headSha>` and stay silent.
- **Step 2 — Audit:** on `RUN_AUDIT`, run up to **4 read-only Opus lenses** (`--mode research --pool remote`), each scoped strictly to the gate's signals: `newSlowTests`, `grownTests`, `addedSleepFiles`, `addedSpawnFiles`, `gatePhaseRegressions`.
- **Step 3 — Track A (zero-tradeoff speedups):** no deleted assertions, no fidelity loss, no confirmation-kernel (`kernel-manifest.json`) or Harness Design Law edits. Auto-dispatch disjoint Opus streams of `<= 5` files on `--pool remote` after a lease check. Edits to `worker-gate.sh`, `merge-batch*`, `merge-train-*`, or `pre-enqueue*` route to `@merge-ops`; lease overlaps route to `@coordinator`.
- **Step 4 — Track B (tradeoffs, human-only):** deleting tests, lowering seed/fuzz counts, moving tests out of the merge gate, shortening drain/timeout windows, or narrowing gate scope are **never** auto-fixed — emit ONE human-only `<pino-action>` card with **no `recommended` option**, stating measured seconds saved and the exact fidelity tradeoff.
- **Step 5 — Close:** run `node scripts/test-speed-gate.mts --mark-audited <headSha>`, then post one concise report only if something was dispatched or carded.

## Exit checklist

- [ ] Step 0 ran first; heavy work deferred if P0 or release was busy.
- [ ] Nightly `$0` checks ran for ALL of A–H, busy or not: silent only when all eight green, else one card + Opus fix workers (H doc fixes → Gemini Neon per [`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)). Metrics from A1 only — no raw logs.
- [ ] Sweep (if due): 6–12 slices with grep proof, ledger updated, Tier-A batches bounded & proposed (not auto-merged); deep sweeps fanned out via `kovo-dispatch.mjs --dag` across guardian, foundry, and test/CI.
- [ ] C3 new-flake check ran; weekly C1/C2/C4; zero kernel or `0`-FP assertions weakened.
- [ ] D: baselines only moved down. E (if due): drift rows carry runtime proof; `sys-contract-canary` green.
- [ ] F: GC dry-run counted first; nothing live, unmerged, dirty, or merge-slot touched across local and remote nodes.
- [ ] G: farm, `kovo:local-dev` freshness, and cassette playback logged.
- [ ] H (if due): `AGENTS.md` ≤ 22528 B (diet at ≥ 21000 B); duplicates collapsed; stale citations fixed; diet branch shows `dropped: 0` (or justified owner copy) with no invariant weakened.
- [ ] I: diet gate ran; silent on `YIELD`; kernel splits only via `--kernel-review` or `Kernel-cosmetic:`.
- [ ] J: test-speed gate ran (`06:37`); silent on yield/`GREEN`; Track A zero-tradeoff speedups dispatched (`<= 5` files, gate infra → `@merge-ops`), Track B tradeoffs human-only carded (no `recommended`), `--mark-audited <headSha>` recorded.
- [ ] No kernel/telemetry edits outside Playbook I's R3-05-reviewed splits. No pushes; `main` only via `scripts/merge-stream.sh`.
