/**
 * kovo-dispatch constants (model map, modes, pool choices, brief ceiling, hook drain) and the `--help` text.
 */

import { fileURLToPath } from 'node:url'
import { WAIT_EXIT_CODE } from '../pool-scheduler.mjs'
import { HANDOFF_EXIT_CODE } from '../run-batch-report.mts'
import { POOL_UNAVAILABLE_EXIT_CODE, TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import { AGY_MOVE_SESSION_FLAG } from './agy-node-registry.mts'
import { ALLOW_DEEP_DAG_FLAG } from './dag-parallelism-lint.mts'
import { FABLE_CYBER_MODEL, OPUS_CYBER_56_MODEL, OPUS_CYBER_MODEL } from './dispatch-cyber-env.mts'
import { OPS_MODE, OPS_TOOLS } from './dispatch-ops-mode.mjs'
import { HANDOFF_FILENAME } from './dispatch-outcome.mts'
import {
  ALLOW_PROACTIVE_CYBER_FLAG,
  ALLOW_PROACTIVE_CYBER_KEY,
  PROACTIVE_CYBER_OPT_IN_REQUIRED,
} from './dispatch-proactive-cyber.mts'
import { CLAUDE_EFFORT_LEVELS } from './dispatch-velocity-preamble.mts'
import { APPEND_FLAG, APPEND_WINDOW_SEC } from './kovo-dispatch-dag-inbox.mts'
import { DEFAULT_RED_LOCK_WAIT_SEC } from './kovo-dispatch-dag-red-main.mts'
import { DEFAULT_AUTO_REPAIR } from './kovo-dispatch-dag.mjs'
import { NO_AUTO_ESCALATE_FLAG, OPENCODE_TIER, OPUS56_MODEL } from './kovo-dispatch-escalation.mts'
import { DEFAULT_REVIEW_MODEL, REVIEW_MODEL_CHOICES } from './kovo-dispatch-kernel-review-brief.mts'
import { MERGE_LOCK_TIMEOUT_MS } from './kovo-dispatch-merge-lock.mjs'
import { PREFLIGHT_REVIEW_USAGE } from './kovo-dispatch-preflight-review.mjs'
import { MERGE_REMOTE_GATE } from './kovo-dispatch-results.mjs'
import { AUDIT_BRANCH_FLAG, NO_TARGET_SYNC_FLAG } from './kovo-dispatch-target-branch.mts'
import { VALIDATE_FLAG } from './kovo-dispatch-validate.mts'
import { DISPATCH_STREAM_RE, STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'
import { QUOTA_LANES } from './pool-disk-quota.mjs'
import { JOB_PROFILES } from './pool-profiles.mjs'
import { ANTHROPIC_ENV_FILE, POST_JOB_KIND } from './post-job-placement.mts'
import type { RunMode } from './merge-train-pressure-ledger.mts'
import type { PoolChoice } from './kovo-dispatch-types.mts'

/** The CLI entry point: child processes and hooks are launched with it, never with this module. */
export const SELF = fileURLToPath(new URL('../kovo-dispatch.mjs', import.meta.url))
export const SELF_REL = 'scripts/kovo-dispatch.mjs'
export const USAGE_EXIT_CODE = 2

/** One Claude alias: its expected model and, for the cyber tiers, the dispatch-worker `--model` value. */
export interface ModelEntry {
  readonly alias: string
  readonly expectedModel: string
  readonly workerModel?: string
}
export const MODEL_MAP: Readonly<Record<string, ModelEntry>> = Object.freeze({
  opus: Object.freeze({ alias: 'opus', expectedModel: 'claude-opus-5-6' }),
  // Accepted synonym of `opus` (existing callers / DAGs): same model, lanes and escalation.
  [OPUS56_MODEL]: Object.freeze({ alias: OPUS56_MODEL, expectedModel: 'claude-opus-5-6' }),
  fable: Object.freeze({ alias: 'fable', expectedModel: 'claude-fable-5-2' }),
  // Tier 1.5: dispatch-worker `--model opus-cyber|fable-cyber` loads the cyber env file on the node
  // (KOVO_CYBER_OPUS56_MODEL / KOVO_CYBER_FABLE_MODEL pin it); plain opus / fable never read that file.
  [OPUS_CYBER_MODEL]: Object.freeze({
    alias: OPUS_CYBER_MODEL,
    expectedModel: 'claude-opus-5-6',
    workerModel: OPUS_CYBER_MODEL,
  }),
  [FABLE_CYBER_MODEL]: Object.freeze({
    alias: FABLE_CYBER_MODEL,
    expectedModel: 'claude-fable-5-2',
    workerModel: FABLE_CYBER_MODEL,
  }),
  // OPUS56-REDTEAM-SEAT: research-only seat on the same model (opusCyber56SeatRefusal); never a job's escalation hop.
  [OPUS_CYBER_56_MODEL]: Object.freeze({
    alias: OPUS_CYBER_56_MODEL,
    expectedModel: 'claude-opus-5-6',
    workerModel: OPUS_CYBER_56_MODEL,
  }),
})
/** The model of every job that names none, whatever its mode or kernel lane. */
export const DEFAULT_MODEL = 'opus'
export const DISPATCH_MODES: readonly RunMode[] = Object.freeze([
  'implement',
  'research',
  'review',
  OPS_MODE,
])
/** No-commit modes: run in the repo root (or a mirror), relay their final text to --out. */
export const READ_ONLY_MODES: readonly RunMode[] = Object.freeze(['research', 'review', OPS_MODE])
export const DEFAULT_MODE: RunMode = 'implement'
export const POOL_CHOICES: readonly PoolChoice[] = Object.freeze(['auto', 'local', 'remote'])
export const JOB_KIND = 'coding-worker'
/** Claude-backed pool job kinds a dispatch may declare (`--job-kind`); `--target-mirror` audits default to code-audit. */
const dispatchKind = (k: string) => JOB_PROFILES[k].requiresClaude && k !== POST_JOB_KIND.session // job-done places post-job sessions
export const DISPATCH_JOB_KINDS: readonly string[] = Object.freeze(
  Object.keys(JOB_PROFILES).filter(dispatchKind),
)
/** worker-exec relays a research handoff record (written outside the repo) through the job log on this line. */
export const RESEARCH_HANDOFF_MARKER = '[kovo-dispatch] RESEARCH_HANDOFF b64='
export const BRANCH_PREFIX = STREAM_BRANCH_PREFIX // merge-train-stream-key.mts owns the namespace + grammar
/**
 * The ONE brief ceiling, local and remote alike. The base64 prompt rides the job command, which run-batch passes as
 * one local argv string (buildJobPlan re-checks its final size: execArgOverflow); remote nodes get it over ssh stdin.
 */
export const MAX_PROMPT_BYTES = 48 * 1024
/** run-batch waits this long for job-done hooks (serialized merges) before printing the batch summary. */
export const HOOK_DRAIN_MS = MERGE_LOCK_TIMEOUT_MS

/** Stream-name grammar and the 40-hex commit sha every module validates against. */
export const STREAM_RE = DISPATCH_STREAM_RE
export const SHA_RE = /^[0-9a-f]{40}$/
/** ci-auto-heal -> job-done: the failed CI run's head sha (`alreadyFixedAfterSha`). */
export const ALREADY_FIXED_AFTER_FLAG = '--already-fixed-after-sha'

export const USAGE = `Usage:
  node scripts/kovo-dispatch.mjs --stream <name> --prompt-file <path> [--model opus|fable|<codex>|<agy>] [--service-tier <t>]
      [--mode implement|research|review|ops] [--out <path>] [--pool auto|local|remote] [--hold]
      [--kernel-review [--sync-kernel-review]] [--preflight-review] [--timeout-sec <n>] [--dry-run] [--target-mirror <dir>]
      [--job-kind <kind>] [--lane <lane>] [--no-seam-preamble] [--allow-raw-security-terms] [--title <str>] [--why <str>]
      [--effort <level>] [--repo <dir>] [${AUDIT_BRANCH_FLAG} <ref>] [--lease <glob>[,<glob>]]
  node scripts/kovo-dispatch.mjs --dag <dag.json> [--pool auto|local|remote] [--effort <level>]
      [--hold] [--kernel-review [--sync-kernel-review]] [--auto-repair <n>] [--timeout-sec <n>] [--red-lock-wait-sec <n>]
      [--dry-run [--json]]
      [--target-branch <ref> [--promote-main | ${NO_TARGET_SYNC_FLAG}]] [--preflight-review]
      [--wave-title <str>] [${NO_AUTO_ESCALATE_FLAG}]
      [--append-window-sec <n>]   (prints run_id=<id>; --append accepted for n s, default ${APPEND_WINDOW_SEC}, 0 = off)
  any dispatch: [${VALIDATE_FLAG}]   run only the pre-spawn validator: JSON result on stdout, exit 0 or 2 (<1s)
  queue mode (single job or --dag): [--after-branch <b>[,<b>]]... [--wait-leases] [--queue-max-wait-sec <n>]
      [--queue-poll-ms <n>]   park ($0, no LLM) until every <b> landed on main and (--wait-leases) no other live --dag
      run holds an active "exclusive" node overlapping a lease (plain overlaps: SOFT_LEASE_OVERLAP_HINT, never a park);
      DAG jobs may set "afterBranches": [...] to wait per node. Timeout exits 75. Per-node "targetBranch",
      "promoteMain" override the CLI target flags (main- and cutover-bound jobs in one DAG). DAG jobs may set
      "requires": [{"kind":"file","path":..}|{"kind":"export","file":..,"name":..}] checked on the node's baseSha
      before launch ($0; a miss fails the node with PREFLIGHT_MISSING_PREREQ).
  node scripts/kovo-dispatch.mjs ${APPEND_FLAG} <run-id|latest> (--stream <s> --prompt-file <f> [--title|--why|--model|--effort|
      --mode ...] [--lease <globs>] [--depends-on <ids>] [--lease-wait <ids>] [--sync-kernel-review --sync-kernel-review-reason
      <text>] | --dag <extra.json>) [--no-auto-chain] [--dry-run]   (every job check a launch runs: validateDispatchJobs)
      [${ALLOW_PROACTIVE_CYBER_FLAG}] [${ALLOW_DEEP_DAG_FLAG} <reason>] [--repo <dir>] [--any-room]   (latest = newest live run of
      this repo + room; the live DAG plus appended nodes passes the same DAG_PARALLELISM_VIOLATION gate)

One declarative Claude Code dispatcher for the compute pool (local + the headless workers). Every job (a
single job too) is placed by scripts/pool-scheduler.mjs on the node with the most headroom and runs
scripts/dispatch-worker.mjs (pinned-model watchdog, 12G MemoryMax, exit-42 handoff) there.

  --stream <name>        Stream name ([A-Za-z0-9._-], max 64). implement writes branch agents/<name>.
  --prompt-file <path>   UTF-8 brief (max ${MAX_PROMPT_BYTES} bytes).
  --lease <globs>        implement: the single job's file lease (comma-separated, repeatable; a DAG job sets "lease").
  ${ALREADY_FIXED_AFTER_FLAG} <sha>  implement (ci-auto-heal): the failed CI run's head. An ALREADY_ON_MAIN claim may cite a main
                         commit after it, even one the job's base already holds (scripts/lib/no-commits-outcome.mts).
  --model opus|${OPUS56_MODEL}|fable  opus -> claude-opus-5-6 (default in every mode and kernel lane); ${OPUS56_MODEL}: accepted synonym;
                         fable -> claude-fable-5-2; ${OPENCODE_TIER}: Tier-5 implement fallback;
                         ${OPUS_CYBER_MODEL} / ${FABLE_CYBER_MODEL}: Tier-1.5 cyber-verified Opus / Fable proxy (the node's
                         anthropic-cyber.env custody file). ${OPUS_CYBER_56_MODEL} -> claude-opus-5-6: research-only red-team
                         seat (needs --mode research ${ALLOW_PROACTIVE_CYBER_FLAG}; never --allow-kernel / --kernel-review).
  --model sol|sol-fast|sol-6|sol-61|astra  Codex backend (scripts/lib/dispatch-codex.mjs; codexAttested nodes: local if attested, else SSH):
                         sol -> gpt-6.2-sol (Tier 1; sol-fast = legacy alias); sol-6 -> gpt-6-sol + daybreak (Tier 3); sol-61 ->
                         gpt-6.1-sol; astra -> gpt-6.3-astra; standard (non-fast) tier by default; never --mode review (R3-05).
  --model neon[-xhigh|-medium|-low]|carbon  AgY/Gemini (scripts/lib/dispatch-agy.mts): gemini-4-neon high|xhigh|medium|low,
                         gemini-4-carbon high (or a gemini-* id); research/ops need --allow-gemini-research|ops (DAG allowGemini*);
                         implement needs failed sol-fast + sol-6 codexAttempts in an exit-42 .kovo-handoff.json, or a Neon
                         agent-docs-only DAG lease + --allow-gemini-implement (scripts/lib/dispatch-agy.mts); review runs agy --mode auto.
                         Placement (scripts/lib/agy-node-registry.mts): the stream's session pin, else the signed-in remote
                         node whose account has the most spare Gemini quota before its reset (GEMINI-SPEND), else local.
                         ${AGY_MOVE_SESSION_FLAG} re-places a
                         pinned session whose node is unavailable (otherwise AGY_PINNED_NODE_UNAVAILABLE).
  --service-tier <t>     Codex only: opt-in tier (fast|priority|flex) as -c service_tier; omitted = standard; ultrafast removed.
  --effort <level>       Claude only: ${CLAUDE_EFFORT_LEVELS.join('|')} reasoning effort forwarded as dispatch-worker --effort
                         (omitted: dispatch-worker's default, medium in every mode). With --dag it is the default for Claude jobs;
                         a per-job "effort" wins. Codex jobs keep their own effort (a codex "effort" is a usage error).
  --mode <m>             implement (default): own worktree + branch agents/<stream>;
                         research | review: read-only (Read,Grep,Glob), no commits;
                         ops: live SSH/Docker/SQLite/VM ops (${OPS_TOOLS}, never Edit/Write) in the repo root,
                         local unless compute-pool.json disables local (then remote), no worktree/commits;
                         never merges; not with --auto-merge, --kernel-review.
  --out <path>           research/review/ops: write the worker's final result text here (local path).
  --target-mirror <dir>  research/review: run the read-only worker INSIDE this external repo mirror (e.g. a
                         $HOME/.cache/kovo/oss-mirrors/<slug>/<sha> checkout); pins the job local. Default kind code-audit.
  ${AUDIT_BRANCH_FLAG} <ref>   research/review (DAG "auditBranch"): run the worker inside a detached read-only worktree of
                         <ref> holding <ref>.diff (three-dot vs the newest of origin/main / main); removed on exit. Local only.
  --job-kind <kind>      Pool job kind for placement + quota (${DISPATCH_JOB_KINDS.join(' | ')}; default ${JOB_KIND}).
  --extra-ref <ref>      Repeatable (DAG: "extraRef": <ref> | [refs]): ship this local ref's commits in the remote
                         worker's in.bundle (cherry-pick / recover local branches remotely; KOVO_EXTRA_REFS=<ref>=<sha>).
  --attach <path>        Repeatable (DAG: "attach": <path> | [paths]): ship a read-only input file (<= 5 MiB, unique
                         basename, never a credential path) to $REMOTE_TMP/attachments/<basename>; the prompt gains an
                         "## Attached Input Files" section with the exact paths on the executing node.
  --sniper-verify <app>:<id1,id2>  implement only (DAG "sniperVerify": {app, caseIds, timeoutSec?}): before R3-05 /
                         MERGE_ENQUEUED, the warm-farm must confirm every case on the branch head (scripts/warm-farm-sniper.mts
                         queue; default 600s); fail / FP / unconfirmed / SNIPER_VERIFY_TIMEOUT fail the job closed.
  --lane <lane>          Usage-quota lane: ${Object.keys(QUOTA_LANES).join(' | ')} (default: review -> r305-review,
                         else standard). ~/.config/kovo/usage-quota.json tiers: full (weekly > 25% and 5h > 20%) runs
                         every lane; priority_and_r305 (weekly 10-25%) runs r305-review + priority; r305_only (< 10%)
                         runs only r305-review. A gated job is not spawned: STATUS quota-gated:<tier>, exit ${WAIT_EXIT_CODE}.
  --title / --why <str>  Display-only label (<= 8 words) + 1-line purpose (<= 15 words) for Pino's Activity panel;
                         echoed JSON-quoted on start lines and stored in worker-registry.json. --wave-title labels a DAG.
  --dag <dag.json>       JSON array or {"title"?: "<wave title>", "jobs": [...]}; paths are relative to the manifest.
                         Worker entries take "stream", "promptFile", and optional per-job settings such as "model",
                         "mode", "out", "effort", and "lease" (repo-relative globs). DAG fields include "id"? (default stream),
                         "dependsOn"?: [ids], "leaseWait"?: [ids], "hold"?: true (per-job opt-out of the auto-merge
                         default; "autoMerge": false is the same, "autoMerge": true a no-op). Supports local {"id", "cmd"}
                         jobs. Validated up front (missing ref / cycle). Each job starts the moment its dependsOn
                         upstreams succeed (and merge, when auto-merge applies); a failure skips only its transitive
                         dependents (skipped-upstream-failed). "leaseWait" (alias "softDependsOn") is a file-lease mutex:
                         the job starts once those upstreams terminated (ok, failed or skipped) on the then-current base
                         and is never skipped for their failure. Leases are soft hints (optimistic git concurrency):
                         overlapping leases launch concurrently (SOFT_LEASE_OVERLAP_HINT) and out-of-lease files land
                         (SOFT_LEASE_WIDENED) unless they cross the kernel boundary or train-owned generated JSON.
                         "exclusive": true (needs "lease") serializes a job against overlapping leases (an implicit
                         leaseWait, --append auto-chains it; per-node claim across dispatchers until it terminates).
                         A job starts early, on main + its upstreams' checked heads, once they passed their pre-enqueue
                         check; it is still enqueued only after they landed, as its own change on main (DAG_EARLY_START).
                         "earlyStart": false waits for the landed SHA. Kernel, targetBranch, hold, exclusive, leaseWait
                         and cmd jobs always wait.
                         --dry-run prints the topological wave plan and which jobs could start early.
  --batch <jobs.json>    Deprecated alias for --dag. Dry runs retain the JSON worker plan.
  --pool <mode>          auto (default; local under KOVO_POOL_OFF=1) | local | remote. When compute-pool.json
                         disables \`local\`, pool local or any local-only job fails closed (LOCAL_POOL_DISABLED, exit 2;
                         only the human KOVO_ALLOW_DEVBOX_LOCAL_EMERGENCY=1 env opens it): use --attach for input files.
  --post-job-pool <mode> auto (default, even with --pool local) | local | remote: pre-enqueue / preflight / review placement.
  --repo <dir>           Target git repo (default: the cwd's checkout; \`~/\` expands). An external repo (not this guardian
                         checkout) always holds, runs local only, and refuses guardian-only flags (--auto-merge,
                         --kernel-review, --allow-kernel, --preflight-review, --promote-main, --merge-priority, --drum,
                         --auto-repair); helper scripts always resolve from this script's checkout.
  (default) auto-merge   implement jobs land successful branches on main through the ONE coalescing merge train
                         (scripts/lib/merge-train-queue.mjs), single jobs and DAGs alike. research / review / ops
                         and --dry-run never merge.
  --hold                 opt out of the auto-merge default: green implement branches stay on agents/<stream>
                         unlanded (start line prints hold=1). Not with --auto-merge or --promote-main.
  --auto-merge           accepted no-op (auto-merge is the default for implement jobs).
  --priority <p>         critical|high|normal|low or p0|p1|p2|p3 (any case; DAG job field "priority"): fleet lane for
                         pool admission (P0 jobs are admitted first when the pool is saturated; waiting jobs age up a
                         lane every KOVO_PRIORITY_AGE_BOOST_SEC, default 1200) and the default --merge-priority.
  --merge-priority <p>   critical|high|normal|low|p0..p3 (default normal): merge-train ticket lane for landing implement
                         jobs (DAG job field "mergePriority"). critical = fix-forwards of main (P0 / ci-auto-heal),
                         high = council cutover streams, low = background recall / bug-hunt streams.
  --critical-reason <r>  merge-infra|main-red|p0: operator exemption from merge-train backpressure (each new implement
                         job is admitted by scripts/lib/merge-train-pressure.mts before it spawns and parks at $0 with
                         PRESSURE_PARK while a queued ticket has waited > 20 min; --queue-poll-ms / --queue-max-wait-sec).
                         A critical job never parks, but lands at high unless this (or DAG "criticalReason") is named.
  --drum <id>            value-stream drum the single job's high merge-train ticket feeds (DAG job field "drum";
                         scripts/lib/merge-train-drum.mts). Needs --merge-priority/--priority high; else exit 2.
  --origin-room <slug> --milestone-id <id>  design-jam room + milestone this job serves (declared together; DAG job
                         or manifest-object fields "originRoom"/"milestoneId"): registers a pending sign-off at launch
                         and prints SIGNOFF_DUE once its implement branches land (scripts/pending-signoffs.mts).
                         Before any merge, a clean branch failing check-oxfmt-changed on formatting only gets
                         a "style: auto-oxfmt before merge gate" commit (PRE_GATE_OXFMT, zero LLM), then a
                         PRE_ENQUEUE_CHECK (tsc + graph-selected tests on the branch merged with main; a failure
                         goes straight to --auto-repair and never enters the merge train).
  --no-pre-enqueue-check Skip the PRE_ENQUEUE_CHECK (debugging / tests).
  --prove-flip <csv>     Proof-GT case ids (DAG job field "proveFlip": [...]) that MUST replay confirmed at fpP0=0 on
                         the branch merged with main (scripts/lib/prove-flip-gate.mts, remote pool node only) before
                         R3-05 / enqueue; else PRE_ENQUEUE_FAIL reason=prove-flip-not-met. Cassettes sync first.
  --allow-plan-doc       let a pgt-* / c10* / recall-* / proof_gt_ceiling branch add plans/*.md (DAG "allowPlanDoc");
                         else PRE_ENQUEUE_FAIL reason=cutover-deferral (CUTOVER_DEFERRAL_FORBIDDEN). Any tracked or
                         untracked plans/ path still fails scripts/check-no-oss-vuln-leaks.mts.
  --auto-repair <n>      Mechanical merge bounces (oxfmt, check-unwired, ratchets, tsc,
                         fast tests, conflict / moved main) rebase agents/<stream> onto main and re-dispatch a
                         focused repair worker on the same local worktree, then re-merge, up to n times
                         (default ${DEFAULT_AUTO_REPAIR} under auto-merge; 0 disables). Red main / R3-05 kernel review never repair.
                         BLOCKED_OPUS_REVIEW with structured P0 findings repairs at most once (else it stops).
  --no-seam-preamble     Do not append the 8-Rule seam-contract checklist to implement briefs.
  --allow-raw-security-terms  Do not block on scripts/check-worker-brief.mjs findings (per job:
                         "allowRawSecurityTerms": true). Default: BRIEF_LINT_FAIL exits ${USAGE_EXIT_CODE} before any spawn.
  --kernel-review        implement jobs that exit 0 and touch scripts/kernel-manifest.json files take the R3-05 lane.
                         Default (R305-POST-MERGE-POLICY a): after the clean-twin fuzz pre-check the host stamps
                         "Post-review: pending <id>" (check-kernel-review.ts --base main must pass) and enqueues at
                         once; every deterministic gate still blocks; post-land-orchestrator runs the independent
                         claude-opus-5-6 review after landing; flips/releases stay blocked until it closes.
                         Per job: "kernelReview": true|false.
  --sync-kernel-review   With --kernel-review: run the fresh claude-opus-5-6 R3-05 review on agents/<stream> BEFORE
                         enqueue (check-kernel-review.ts --base main and --fail-on-pending must pass, else the job
                         fails closed and never merges). Per job: "syncKernelReview": true|false. Needs a reason:
  --sync-kernel-review-reason <text>  Required with --sync-kernel-review (>= 8 chars, e.g. the human approval or
                         release-cut gate); per job: "syncKernelReviewReason". Missing: SYNC_KERNEL_REVIEW_REQUIRES_REASON
                         exits ${USAGE_EXIT_CODE} (AGENTS.md R3-05 defaults to the async post-merge review: --kernel-review alone).
  --systemic-redesign <report>  implement only (DAG "systemicRedesign"): an existing, non-empty audit / council report. Without
                         an exemption, leasing a src/server/** file with >= 2 bugfix commits in the last 72 hours exits
                         ${USAGE_EXIT_CODE} (REPEAT_PATCH_TRIPWIRE_TRIGGERED: file + SHAs). A present main-red.lock also exempts.
  --emergency red-main|fp-p0|post-merge-p0  tripwire exemption (DAG "emergency"): a red-main fix, a live clean-twin FP P0
                         soundness fix, or the fix-forward of an open post-merge review P0. The last two also need
                         --emergency-ref <audit-or-incident-ref> (DAG "emergencyRef").
  --allow-deep-dag <reason>  --dag / --append only: launch despite a DAG_PARALLELISM_VIOLATION (critical path > 3 hops, a > 5
                         src/scripts-file blocker with >= 2 waiters, or a CLI-wide --after-branch barrier); >= 8 chars, names every
                         flagged job id, logged as DAG_PARALLELISM_OVERRIDE. Manifest object: "allowDeepDagReason". Else exits ${USAGE_EXIT_CODE}.
  --review-effort <level> ${CLAUDE_EFFORT_LEVELS.join('|')} effort for that Opus reviewer (model stays pinned; omitted: the
                         reviewer's default). Per job: "reviewEffort" wins over the CLI default.
  --review-model ${REVIEW_MODEL_CHOICES.join('|')}  R3-05 reviewer (default ${DEFAULT_REVIEW_MODEL}: claude-opus-5-6). Kernel reviews
                         are Opus-only: auto/neon are rejected (exit 2); never routed to Gemini.
                         Per job: "reviewModel" wins over the CLI default.
  --allow-kernel         implement jobs may touch scripts/kernel-manifest.json / src/server/kernel/** files. Without it
                         (or --kernel-review), such a job fails KERNEL_MANIFEST_VIOLATION <files> before any merge (branch
                         kept). Per job: "allowKernel": true|false. A kernel diff that would auto-merge also needs
                         --kernel-review, else it fails KERNEL_REVIEW_REQUIRED and is never enqueued (or pass --hold).
${PREFLIGHT_REVIEW_USAGE.trimEnd()}
  --timeout-sec <n>      Kill a job (or --dag cmd job) still running after n seconds (exit ${TIMEOUT_EXIT_CODE}).
  --red-lock-wait-sec <n> --dag: a job whose merge is blocked by main-red.lock waits up to n seconds
                         (default ${DEFAULT_RED_LOCK_WAIT_SEC}; DAG_WAIT_RED_MAIN) for the lock to clear, then
                         re-merges before its dependents are skipped.
  --target-branch <ref>  Integration branch (e.g. agents/c25-int; created from main when absent). Before launch and
                         before --promote-main, origin/main / main are merged into <ref> (TARGET_SYNC: fast-forward or a
                         --no-edit merge in a temporary worktree). A launch-time sync conflict always runs ONE opus
                         resolver job onto <ref> (leased on the conflicted + both-sides-changed files, so it gets the
                         normal gate repair round; --allow-kernel --kernel-review when
                         <ref>'s diff has kernel files; landing gated by the preflight typecheck), then TARGET_SYNC must come back
                         clean, else TARGET_SYNC_FAILED plus a target_sync_failed row in <state>/dispatch-rejections.jsonl
                         (an external --repo always holds: its conflict is ledgered without a resolver). The job's
                         result line names the failed check, the retry command and the conflicting files. After each
                         landing on <ref> it is synced again at once if main changed a file <ref> also changed.
                         ${NO_TARGET_SYNC_FLAG}: held experiments launch on <ref> as-is (never with --promote-main).
                         Jobs branch from its current HEAD; unless --hold, each green implement job fast-merges onto <ref>
                         (no main gate; serialized by a per-target lock), so --dag dependents start from the
                         updated <ref>. A conflicting landing fails the job (no auto-repair onto <ref>).
  --promote-main         With --target-branch (not --hold): once every job succeeded, ONE
                         bash scripts/merge-stream.sh <ref> --remote-gate ${MERGE_REMOTE_GATE} lands <ref> on main.
  Path preflight: backticked src/ scripts/ tests/ packages/ paths in a brief that are not tracked at
                         HEAD but uniquely match a tracked file get a "## Path Preflight Notes" section;
                         cited src/ scripts/ files at >= 720 lines get a "## File-Size Headroom Warning".
  Transient retry: an implement/review/research exit 42 whose ${HANDOFF_FILENAME} reason is only
                         model-mismatch:assistant:<synthetic> with safetyStops 0 is re-run ONCE before surfacing 42
                         (safetyStops > 0 never retries) along a placement ladder: the failed worker's headless
                         siblings (any headless worker after a local failure), then local (--pool remote: headless
                         only); each next step runs only when the previous had no eligible node (exit ${POOL_UNAVAILABLE_EXIT_CODE}).
  ${NO_AUTO_ESCALATE_FLAG}     Opt out of the 5-tier implement auto-escalation (per job: "autoEscalate": false).
                         By default an implement job that hands off (exit ${HANDOFF_EXIT_CODE}), is quota-gated
                         (exit ${WAIT_EXIT_CODE}), or whose codex/agy turn never completed re-runs on the same stream
                         one tier up (opus -> sol-fast -> sol-6 -> neon -> ${OPENCODE_TIER}; AUTO_ESCALATE).
                         AUTH_MISSING (exit 77) alerts, cools the node for this run and retries the same
                         tier on a healthy sibling first. Code/test/gate failures and review/research never escalate.
  ${ALLOW_PROACTIVE_CYBER_FLAG}  Admit a multi-job batch that requests ${OPUS_CYBER_MODEL} / ${FABLE_CYBER_MODEL} up front (per job:
                         "${ALLOW_PROACTIVE_CYBER_KEY}": true); otherwise refused pre-spawn (${PROACTIVE_CYBER_OPT_IN_REQUIRED}).
                         The reactive exit-${HANDOFF_EXIT_CODE} cyber hop never needs it.
  --dry-run              Print the plan without spawning or probing. Single-job plans are JSON.
  --json                 With --dag --dry-run, print worker argv, placement, merge wiring and the "dag" edge table
                         ({id, kind, dependsOn, leaseWait} per job) as JSON.
  -h, --help             Show this help.

Remote nodes: HEAD's exact sha is shipped by git bundle into an isolated worktree (never moves a
checked-out remote branch), node_modules + worker/node_modules are symlinked, ${ANTHROPIC_ENV_FILE}
is sourced and mise shims are on PATH (KOVO_DISPATCH_CLAUDE_BIN). An existing local agents/<stream>
branch pins its job to local (resume; never overwritten by a remote pull-back).
Output: one summary table (STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG). Exit-42 handoffs
print HANDOFF_IMMEDIATE on stderr the moment they happen (local: [run-batch], remote: [kovo-dispatch],
with the re-created local worktree + ${HANDOFF_FILENAME}).
Exit: 0 all clean; ${HANDOFF_EXIT_CODE} if the only failures are handoffs; ${USAGE_EXIT_CODE} usage; else the first failure.
`
