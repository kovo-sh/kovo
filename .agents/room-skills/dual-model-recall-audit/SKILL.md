---
name: dual-model-recall-audit
description: >-
  Use when hunting whole classes of false negatives (realistic Critical/High
  true positives the pipeline drops): one single-call opus-cyber hunt, a fresh
  Neon High falsifier on main, then verify and close. Also runs the bug-hunt
  milestone sweep.
---

# Dual-Model Recall Audit

Raise live Critical+High recall at strict `0.0%` clean-twin FP by fixing whole classes of missed true positives, never single misses ([AGENTS.md tenet 1](../../../AGENTS.md#golden-architecture)).

**When:** automatically after an accepted recall council or enough drift ([proactive reflex #27](../room-manager/rules/proactive-reflexes.md)). Run the steps below by hand on operator ask, or after 2 flat fix waves ([reflex #2](../room-manager/rules/proactive-reflexes.md)).

## Step 1 — Opus Cyber false-negative hunt (one call)

- Dispatch one read-only job: `node scripts/kovo-dispatch.mjs --stream fn-hunt-<slug> --model opus-cyber --mode research --prompt-file <brief> --out <artifactDir>/fn-hunt.md`. A lone job needs no `--allow-proactive-cyber` ([routing-ladder.md](../room-manager/rules/routing-ladder.md)); the automatic runner sends one job per touched subdir instead.
- The brief asks for classes of realistic true positives the whole pipeline (discovery, hunters, verify, kernel) silently drops, narrows, vetoes or never attempts. Each row cites `file:line`, its enclosing function, a TP twin and a clean twin.
- Inline the active lease file list and exclude those files. Use neutral defensive-QA wording and zero OSS or benchmark app names ([writing-worker-briefs.md](../room-manager/rules/writing-worker-briefs.md)).

## Step 2 — Fresh Neon High falsifier

- Spawn a fresh ephemeral read-only Neon (`--model neon --mode research --allow-gemini-research`) with the input isolation of [council-plan](../council-plan/SKILL.md) Step 4b: pass only the hunt report and the cited code, never the hunter's commentary.
- It reads each full enclosing function on `main` and grades every row `TAKE`, `AMEND`, `DROP` or `NEON-ADDITION` (a class it found itself), dropping any row whose fix would confirm a clean twin. It also drops a kernel row that cites neither a recorded live-app or benchmark miss nor a regression ([New kernel rules need a real miss](../../../AGENTS.md#engineering-defaults)). A representation-bug row also names the branded type or tagged union that makes the bug a compile error ([seam-port-adts.md](../../rules/seam-port-adts.md) items 5–6); logic and budget misses need none.
- Each taken class is consolidated whole: delete duplicate normalizers and silent drops on that path instead of adding a seam, add a `<5s` TP-twin and clean-twin guard ([test-ladder.md](../../rules/test-ladder.md) Rung 1), and split non-kernel work from kernel work, which goes only through the R3-05 lane ([r3-05-kernel-review.md](../../rules/r3-05-kernel-review.md)).

## Step 3 — Verify and close

- Hand the graded action pack to `@coordinator` in one hop ([cross-repo-delegation.md](../room-manager/rules/cross-repo-delegation.md)); its coding DAG uses a 1-tap card with `recommended` ([human-only-decisions.md](../room-manager/rules/human-only-decisions.md) item 5).
- Kill the Neon subagent as soon as its file lands, and close a registered audit with `node scripts/pending-signoffs.mts verify-audit --stream <s> --report <path> --verifier <ref>`; an open `fn-hunt-*` audit holds the automatic hunt.
