# Daily agent-docs audit

- **Owner & cadence:** `@meta-agent-docs-skills`, daily at **~04:47 local** (off-peak). Audits all agent docs and skills to remove out-of-date or contradictory text and cut verbose or repeated explanation. Playbook E in [`hygiene-and-retro/playbooks.md`](../../hygiene-and-retro/playbooks.md#playbook-e--prompt--runtime--skill-drift-audit) owns prompt ↔ runtime drift; this audit owns doc ↔ doc duplication, verbosity, contradictions, and stale repo citations.
- **Scope:** `AGENTS.md`, `CLAUDE.md`, `.agents/**`, plus `~/foundry/.agents/skills/bench-app-*` (run H3 with `FOUNDRY_DIR`).
- **Lenses:** one read-only `kovo-dispatch.mjs --dag` of **5 Opus `--mode research --effort high` lenses**:
  1. `room-manager` (`room-manager/SKILL.md`, `recipes.md`, `rules/*.md`);
  2. councils (`council-plan`, `next-council`, `trajectory-audit`, `bitter-lesson-factory`, `design-jam`);
  3. ops skills (`coordinator`, `merge-train-ci`, `max-throughput`, `bug-hunt-factory`, `shift-left-factory`, `hygiene-and-retro`, `release-kovo`, `perf-velocity-ops`, `foundry-warm-farm-ops`);
  4. worker docs (`.agents/skills/**`, `.agents/rules/*.md`, `AGENTS.md`, `CLAUDE.md`);
  5. foundry bench skills (`~/foundry/.agents/skills/bench-app-*`).

  Each lens returns `{class: stale | contradiction | duplicate | verbose, file:line, evidence (code file:line or flag --help), edit, bytesSaved}` (structured rows only; no doc bodies).

- **Apply:** Neon branches (`agents/docs-daily-audit-<date>-neon`, authored ONLY by Gemini Neon per [`agent-docs-authorship.md`](agent-docs-authorship.md), apply jobs use `neon-low`, trailer `Agent-docs-author: gemini-4-neon`, NOT counted as `unjustified_gemini_spawns`). For `~/foundry`, dispatch via `kovo-dispatch.mjs --repo foundry` and hand off in batches to `@foundry-warm-farm-ops`. Human-only decisions ([`human-only-decisions.md`](human-only-decisions.md)) or any safety, telemetry, confirmation-kernel, or `0`-FP meaning change are **never** auto-applied — put them on a `<pino-action>` card instead.
- **Report:** post **one** update card summarizing applied/proposed edits and bytes saved; stay **100% silent** when nothing is found ([`quiet-turns-and-memory.md`](quiet-turns-and-memory.md)).

## Checks & Guardrails (H1–H4)

H1 and H3 run inline (`$0`, ~1s).

1. **H1 — Byte budget & single-read telemetry:** `node scripts/check-agents-md-size.ts` fails closed above **22528 bytes** (the snippet below flags `warn >= 21000`); `node scripts/check-skill-read-limits.ts --json` flags any skill doc approaching `46,080 B / 800 L`.

   ```bash
   node -e 'const fs=require("fs"),b=fs.statSync("AGENTS.md").size;
   console.log(JSON.stringify({agentsMd:b,cap:22528,headroom:22528-b,warn:b>=21000,over:b>22528,
     rules:Object.fromEntries(fs.globSync(".agents/rules/*.md").map(f=>[f.slice(14),fs.statSync(f).size])),
     skills:Object.fromEntries(fs.globSync(".agents/skills/**/*.md").map(f=>[f.slice(15),fs.statSync(f).size])),
     roomSkills:Object.fromEntries(fs.globSync(".agents/room-skills/**/*.md").map(f=>[f.slice(20),fs.statSync(f).size]))}))'
   ```

   `over` = diet branch first; `warn` = propose a net-negative `AGENTS.md` diet; >15% week-over-week skill growth without a new playbook/stage → H2 lens pass.

2. **H2 — Single source of truth:**
   - `AGENTS.md`: universal worker one-liners + links (plus test-pinned R3-05 summary).
   - `.agents/rules/*.md` (flat, globbed): auto-injected domain worker rules (`telemetry-privacy`, `ui-visual-qa`, `r3-05-kernel-review`, `context-and-slice-hygiene`, `test-ladder`, `default-on-flip-gate`, `script-tests-real-process`, `harness-design-laws`, `runtime-caps`, `seam-port-adts`).
   - `room-manager/SKILL.md`: room identity, thin-orchestrator role, trivial-edit escape hatch, and concise links to `room-manager/rules/*.md`.
   - `room-manager/rules/*.md`: one canonical host/coordinator rule doc per topic (one file each).
   - `room-manager/recipes.md`: CLI, bridge/OOM, OpenCode recovery, and operational recipes.
   - `coordinator/SKILL.md`: coordinator-callable commands, delegation routing and room boundaries, benchmark hygiene, per-turn checklist.
   - Other skills: own workflow procedure only; link to canonical rule docs and never restate invariants.
     Duplicates collapse to owner; contradictions match runtime/gate script or go on a card (stricter reading wins on safety/telemetry/kernel/`0`-FP until human decides).

3. **H3 — Stale citations:** find missing backticked paths and unknown `--flags` across `AGENTS.md`, `.agents/rules/*.md`, `.agents/skills/**/*.md` and `.agents/room-skills/**/*.md` (set `FOUNDRY_DIR` to resolve `foundry/` refs and include `~/foundry/.agents/skills/bench-app-*` in the lens check):

   ```bash
   node -e '
   const fs=require("fs"),os=require("os"),p=require("path"),{execFileSync:x}=require("child_process");
   const F=["AGENTS.md",...fs.globSync(".agents/rules/*.md"),...fs.globSync(".agents/skills/**/*.md"),...fs.globSync(".agents/room-skills/**/*.md")];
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

4. **H4 — Tighten only, diff-verified:** apply verified non-semantic cleanups on the Neon branch from **Apply** above:
   - never weaken safety, telemetry, kernel, or `0`-FP invariants (telemetry/kernel sections stay report-only; semantic changes go on a card);
   - keep `AGENTS.md` bytes net-negative or equal;
   - `grep -rln '<phrase>' tests scripts` before removing phrases (preserve `r3-kernel-cosmetic-gate`);
   - pass the **dropped-normative-sentence check** against `main` (`dropped === 0` or every drop justified by an owner copy `file:line`):

     ```bash
     BASE=main node -e '
     const fs=require("fs"),{execFileSync:x}=require("child_process"),B=process.env.BASE||"main";
     const F=[...new Set(["AGENTS.md",...fs.globSync(".agents/rules/*.md"),...fs.globSync(".agents/skills/**/*.md"),...fs.globSync(".agents/room-skills/**/*.md"),...x("git",["ls-tree","-r","--name-only",B,".agents/rules",".agents/skills",".agents/room-skills"],{encoding:"utf8"}).split("\n").filter(f=>f.endsWith(".md"))])];
     const RX=/\b(never|must|only|fail[- ]closed|kill-switch|opt-in|default[- ]off|0`? (?:TP\/)?FP|Reviewed-by|Verdict-flip|Kernel-|Expedited-|Post-review|NEVER)\b/i;
     const sents=t=>t.replace(/^[ \t]*>[ \t]?/gm,"").replace(/\s+/g," ").split(/(?<=[.;:!?])\s+(?=[A-Z`*(\[\d])|\s(?=\d+\. |- |#+ )/).map(s=>s.replace(/^[-*>#\d. ]+/,"").trim()).filter(s=>s.length>24&&RX.test(s));
     const all=get=>new Set(F.flatMap(f=>sents(get(f))));
     const before=all(f=>{try{return x("git",["show",`${B}:${f}`],{encoding:"utf8",stdio:["ignore","pipe","ignore"]})}catch{return""}});
     const after=all(f=>fs.existsSync(f)?fs.readFileSync(f,"utf8"):"");
     const dropped=[...before].filter(s=>!after.has(s));
     console.log(JSON.stringify({base:B,normativeBefore:before.size,normativeAfter:after.size,dropped:dropped.length,sample:dropped.slice(0,20).map(s=>s.slice(0,140))}))'
     ```

   - validate with the pre-enqueue checks in [`agent-docs-authorship.md`](agent-docs-authorship.md), `node --test tests/check-agent-docs-tags.test.ts`, `bash scripts/run-fast-tests.sh --suites-only --file tests/sys-contract-canary.test.ts`, and `bash scripts/worker-gate.sh --preflight`; enqueue via `node scripts/lib/merge-train-queue.mjs enqueue --branch agents/docs-daily-audit-<date>-neon` (or `scripts/merge-stream.sh` when P0 queue is empty; `~/foundry` branches batched to `@foundry-warm-farm-ops`).
