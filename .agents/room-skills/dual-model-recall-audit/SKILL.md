---
name: dual-model-recall-audit
description: >-
  Use when hunting whole classes of false negatives (realistic Critical/High
  true positives the pipeline drops) in one or more recorded runs or source
  areas: blind opus-cyber and Neon High lenses per slice, then a fresh Neon
  High falsifier that ranks one roadmap. Also runs the bug-hunt milestone sweep.
---

# Dual-Model Recall Audit

Raise live Critical+High recall at strict `0.0%` clean-twin FP by fixing whole classes of missed true positives, never single misses ([AGENTS.md tenet 1](../../../AGENTS.md#golden-architecture)).

**When:** automatically after an accepted recall council or enough drift ([proactive reflex #27](../room-manager/rules/proactive-reflexes.md)). Run the steps below by hand on operator ask, after 2 flat fix waves ([reflex #2](../room-manager/rules/proactive-reflexes.md)), or to find what the misses of several cohorts have in common.

**Input:** any number of recorded runs, source areas (`src/server/<subdir>`), or both. One run or one area is the same workflow with one slice. The automatic runner uses the touched subdirs as slices and runs only the Opus lens in Step 2.

## Step 1 — Build the miss dossier and slices

- **Recorded runs:** `node ~/foundry/scripts/build-cross-cohort-miss-dossier.mjs --runs <dir,dir> --out <artifactDir>` (`$0`, about a second) writes the dossier and one brief per funnel stage that lost the case. Without `--runs` it takes finished runs from the last 24 hours (`--since-hours`). It keeps only the latest finished run of each app, replaces app names with aliases, and exits non-zero if a brief fails the lint. Run it on the machine that holds the runs: `apps=0` in its summary means it found none, and it still exits 0. Never pass `alias-map-local-only.json`, which holds the real names, to a lens.
- **Slices:** each generated brief is one slice; skip a stage with no missed cases. With no recorded runs, each source area is a slice and you write its brief.
- **Finish each brief**, with the same text for both model families. The generated ones list the cases but not the row format. Ask for classes of realistic true positives the whole pipeline (discovery, hunters, verify, kernel) silently drops, narrows, vetoes or never attempts. Each row cites `file:line`, its enclosing function, the dossier cases it explains, a TP twin and a clean twin. Set no limit on rows.
- Inline the active lease file list and exclude those files. Use neutral defensive-QA wording and zero OSS or benchmark app names ([writing-worker-briefs.md](../room-manager/rules/writing-worker-briefs.md)), and pass `node scripts/check-worker-brief.mjs <brief> --mode research`.

## Step 2 — Blind lenses from both families

- Dispatch every slice at once in one read-only `kovo-dispatch.mjs --dag`, two jobs per slice, each with `"mode": "research"` and its own `"out"` file:
  - `fn-hunt-<slug>-<slice>-opus`: `"model": "opus-cyber"`, `"allowProactiveCyber": true`;
  - `fn-hunt-<slug>-<slice>-neon`: `"model": "neon"`, `"allowGeminiResearch": true`.
- **Blind:** no lens sees another lens's report, or a hint of what the room expects.
- **Refusals:** if one family declines a slice, the other family's report covers it and the roadmap marks that slice `one family`. Never reword a declined brief to get it through. If both decline, report the slice as not audited.

## Step 3 — Fresh Neon High falsifier and roadmap

- Spawn a fresh ephemeral read-only Neon (`--model neon --mode research --allow-gemini-research`) with the input isolation of [council-plan](../council-plan/SKILL.md) Step 4b: pass only the lens reports, the dossier and the cited code, never a lens's or the room's commentary.
- It reads each full enclosing function on `main` and grades every row `TAKE`, `AMEND`, `DROP` or `NEON-ADDITION` (a class it found itself), dropping any row whose fix would confirm a clean twin. It also drops a kernel row that cites neither a recorded live-app or benchmark miss nor a regression ([New kernel rules need a real miss](../../../AGENTS.md#engineering-defaults)), and any row that fails the [Bitter-Lesson gate question](../../../AGENTS.md#engineering-defaults). A representation-bug row also names the branded type or tagged union that makes the bug a compile error ([seam-port-adts.md](../../rules/seam-port-adts.md) items 5–6); logic and budget misses need none.
- Each taken class is consolidated whole: delete duplicate normalizers and silent drops on that path instead of adding a seam, and add a `<5s` TP-twin and clean-twin guard ([test-ladder.md](../../rules/test-ladder.md) Rung 1).
- It marks each class `both families` or `one family`. Two blind lenses finding the same class raises its rank, but never replaces the check against the code.
- **Whole subsystem or seam patch:** it reads the dossier's `Macro Yield Summary`. It must also judge a design jam that replaces the whole subsystem, not only seam patches, when Critical recall is under 15%, a family with at least 10 known bugs is under 25%, or Auth/AuthZ takes over 60% of proves at under 5% Tier 1 yield (the table gives one yield for all proves).
- **Jams too small to matter:** it rejects a jam about prove friction or the SDK when the failures no active work owns are under 5% of all recorded prove attempts (`verify_result` events). Add both counts to its input; the dossier does not have them.
- It returns one roadmap with these five groups, each ranked by how many missed Critical+High cases the row explains:
  1. **Delete or subtract:** cages, duplicate paths and vetoes to remove.
  2. **Immediate bug fixes:** non-kernel and kernel rows listed apart; kernel rows go only through the R3-05 lane ([r3-05-kernel-review.md](../../rules/r3-05-kernel-review.md)).
  3. **Design jams:** the class is real, but the shape of the fix is open.
  4. **New kernel rules or councils:** each cites its recorded miss.
  5. **Cut or deferred:** dropped rows, each with its reason.

## Step 4 — Verify and close

- Hand the roadmap to `@coordinator` in one hop ([cross-repo-delegation.md](../room-manager/rules/cross-repo-delegation.md)); its coding DAG uses a 1-tap card with `recommended` ([human-only-decisions.md](../room-manager/rules/human-only-decisions.md) item 5).
- A Tier 2 or intake fix in the first wave passes the matching fast loop in [test-ladder.md](../../rules/test-ladder.md) before any live cohort sweep.
- Kill each Neon subagent as soon as its file lands, and close every registered lens audit with `node scripts/pending-signoffs.mts verify-audit --stream <s> --report <path> --verifier <ref>`; an open `fn-hunt-*` audit holds the automatic hunt.
