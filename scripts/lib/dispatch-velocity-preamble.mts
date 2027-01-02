/**
 * Worker Velocity & Headroom preamble for implement-mode `scripts/dispatch-worker.mjs` dispatches
 * (extracted from the dispatcher to keep it under its size ratchet). Pure given `readFile`/`exists`.
 *
 * The preamble carries ONE validation command (`WORKER_VALIDATION_STEPS`), ONE read-only subagent
 * parallelism block, the validation-discipline rules (no nested tsc/test subagents), and the
 * worker-facing Worker-Speed Rules (canonical owner: the "Worker sizing & speed rules" section of
 * `.agents/room-skills/room-manager/rules/parallelism-and-merging.md`). Rule 2 (merge-lock scope) is
 * orchestrator-only and deliberately omitted from the worker preamble.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  COORDINATOR_OWNED_CHECKS_RULE,
  NO_IN_SESSION_PREFLIGHT_RULE,
  NO_POLL_LOOP_RULE,
  NODE_TEST_RUNNER_RULE,
  SIM_SUITE_RULE,
  WORKER_SELF_CHECK_COMMAND,
  WORKER_SELF_CHECK_RUNTIME_RULE,
  WORKER_SELF_CHECK_SCOPE,
  WORKER_SELF_CHECK_SCRIPT,
} from './worker-self-check-contract.mts'

export const WORKER_FAST_TEST_JOBS = '4'
export const INCREMENTAL_TSC_COMMAND =
  'npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo'
/** Fan-out thresholds referenced by the preamble (kept as constants so tests pin the copy). */
export const PARALLEL_FILE_THRESHOLD = 4
export const WIP_CHECKPOINT_FILE_THRESHOLD = 10
export const WIP_CHECKPOINT_MINUTES = 15

const SESSION_TESTS_SCRIPT = 'scripts/session-tests.mts'

type ReadFile = (path: string) => string
type Exists = (path: string) => boolean

const defaultReadFile: ReadFile = p => readFileSync(p, 'utf8')

/** Worker-Speed Rules 1, 3, 4 (mirrors room-manager/rules/parallelism-and-merging.md; rule 2 is orchestrator-only). */
export const WORKER_SPEED_RULE_LINES: readonly string[] = Object.freeze([
  '- Worker-speed rules (see "Worker sizing & speed rules" in .agents/room-skills/room-manager/rules/parallelism-and-merging.md):',
  '  1. One feature = one narrow worker: stay inside one subsystem and aim to finish in under ~8 minutes; never pack ' +
    'several independent features into one session — hand the rest back as follow-up streams.',
  '  3. New sibling module over monolith editing: to add behavior to a large file (> ~600 lines), put the new logic + ' +
    'tests in fresh sibling files and keep the monolith change to a short (~15-line) wiring call.',
  '  4. Strict targeted verification: run only the 1–2 test files you touched plus the validation above; never ' +
    'full-repo `npm test` sweeps or temporary base-diff worktrees.',
])

/**
 * Claude Code `--effort` levels accepted by `kovo-dispatch.mjs --effort` / per-job `"effort"` and
 * `dispatch-worker.mjs --effort` (omitted = the per-mode default in `CLAUDE_EFFORT_BY_MODE`).
 */
export const CLAUDE_EFFORT_LEVELS: readonly string[] = Object.freeze([
  'low',
  'medium',
  'high',
  'max',
])

/** Usage-error text for an invalid effort value, or null when `value` is a known level. */
export function effortChoiceError(flag: string, value: unknown): string | null {
  if (typeof value === 'string' && CLAUDE_EFFORT_LEVELS.includes(value)) return null
  return `${flag} must be one of ${CLAUDE_EFFORT_LEVELS.join('|')} (got ${JSON.stringify(value)})`
}

/** The single in-worktree subagent block (read-only fan-out, disjoint leases, WIP checkpoint). */
export const SUBAGENT_PARALLELISM_LINES: readonly string[] = Object.freeze([
  '- Subagents enabled — In-worktree subagent parallelism & checkpointing:',
  `  - Whenever the task touches >= ${PARALLEL_FILE_THRESHOLD} files, deletes/renames a widely imported symbol or module, ` +
    'or has >= 2 independent implementation/test/debug clusters, fan out 2–4 parallel `Agent` calls in a SINGLE turn ' +
    'for read-only mapping.',
  '  - Use fast Haiku/Sonnet `Explore` subagents for parallel read-only caller/import/test mapping BEFORE editing, and ' +
    '`general-purpose` subagents only for read-only diagnosis across strictly disjoint file subsets (e.g. core wiring ' +
    'vs. legacy test migration batch A vs. batch B); YOU apply every edit.',
  `  - Safety: for >=${PARALLEL_FILE_THRESHOLD} disjoint files with strictly non-overlapping file paths, give each subagent ` +
    'an explicit, disjoint file list; subagents MUST NOT run `git add`, `git commit`, or `git checkout`. You (the root ' +
    'session) integrate and run the validation ONCE after they all return (never inside each subagent) — no ' +
    '`index.lock` races or file clobbers.',
  `  - ${WIP_CHECKPOINT_MINUTES}-minute WIP checkpoint: on large refactors (>= ${WIP_CHECKPOINT_FILE_THRESHOLD} files), ` +
    'make a clean, compiling WIP commit once the core production files compile, BEFORE chasing cascading test migrations.',
])

/** No nested edit/typecheck subagents, batch-then-validate-once, keep the warm tsc buildinfo. */
export const VALIDATION_DISCIPLINE_LINES: readonly string[] = Object.freeze([
  '- Validation discipline (each nested typecheck/test loop multiplies wall time):',
  `  - ${NODE_TEST_RUNNER_RULE}`,
  '  - Do NOT spawn nested `Agent` subagents that edit files or run `tsc` / `node --test` in this worktree ' +
    '(30x redundant typechecks and file/index lock races); subagents stay read-only.',
  `  - Batch edits first, then run \`${WORKER_SELF_CHECK_COMMAND}\` ONCE at the end; mid-stream, run ` +
    'at most 1 targeted test file and only to verify a tricky behavior.',
  `  - ${WORKER_SELF_CHECK_RUNTIME_RULE}`,
  `  - ${COORDINATOR_OWNED_CHECKS_RULE}`,
  `  - ${NO_IN_SESSION_PREFLIGHT_RULE}`,
  `  - ${NO_POLL_LOOP_RULE}`,
  '  - Warm `tsc` tip: never delete `.kovo/tsc.tsbuildinfo` (a warm incremental typecheck is ~5s, a cold one minutes).',
  '  - `## Deliverable Check` `exit_commands` (argv-only) run inside the self-check and fail closed on the host before ' +
    'enqueue; a stale rule takes `node scripts/kovo-gate-override.mts --rule-id <id> --reason ' +
    '<stale_path|wrong_premise|non_repro|env_unavailable> --evidence "<proof>"` (never commit ' +
    '`.kovo/gate-override.json`; the job settles `state=handoff_override`, auto-merge bypassed).',
])

/**
 * Ordered worker validation steps. A checkout carrying `scripts/worker-self-check.sh` gets the ~60-90s self-check
 * (it runs tsc + the changed/impacted tests itself); an older target-branch checkout keeps tsc + targeted tests.
 */
export function workerValidationSteps(selfCheck: boolean): string[] {
  return selfCheck
    ? [`\`${WORKER_SELF_CHECK_COMMAND}\` (${WORKER_SELF_CHECK_SCOPE})`]
    : [`\`${INCREMENTAL_TSC_COMMAND}\``, 'targeted `node --test <the test files you touched>`']
}

/**
 * Line count over the TypeScript line map (CRLF, CR, LF, U+2028/9 are line breaks; a trailing newline opens one
 * more line; empty file = 0).
 */
export function countSourceLines(text: unknown): number {
  if (typeof text !== 'string' || text.length === 0) return 0
  return text.split(/\r\n|[\n\r\u2028\u2029]/).length
}

/** True when `worktree` is a Kovo checkout (the preamble only references Kovo scripts). */
export function isKovoWorktree(worktree: string, exists: Exists = existsSync): boolean {
  return exists(join(worktree, 'scripts', 'worker-gate.sh'))
}

/** Build the Worker Velocity & Headroom preamble (`text` ends with a separator line). */
export function buildVelocityPreamble({
  worktree,
  readFile = defaultReadFile,
  workerEnv = { KOVO_FAST_TEST_JOBS: WORKER_FAST_TEST_JOBS },
}: {
  worktree: string
  readFile?: ReadFile
  workerEnv?: { KOVO_FAST_TEST_JOBS: string }
}): { text: string } {
  /** An older target-branch checkout may lack a script; without the self-check it gets tsc + targeted tests instead. */
  const has = (script: string): boolean => {
    try {
      readFile(join(worktree, script))
      return true
    } catch {
      return false
    }
  }
  const lines = [
    '## Worker velocity & headroom (auto-injected by scripts/dispatch-worker.mjs)',
    '- NEVER run the full `scripts/worker-gate.sh`; the merge gate runs it once on the merged tree. ' +
      `Validate: commit, then run ${workerValidationSteps(has(WORKER_SELF_CHECK_SCRIPT)).join(' + ')}. ${SIM_SUITE_RULE} ` +
      'Typecheck ONLY incrementally (~5s warm); if `.kovo/tsc.tsbuildinfo` is missing, seed it first with ' +
      '`bash scripts/wt-new.sh --seed-only .`.',
    '- `node_modules` / `worker/node_modules` symlinks are excluded via `.git/info/exclude`; do not spend turns ' +
      'removing them unless `git status --short` lists them as untracked.',
    '- The self-check `--fix` runs oxfmt on your new / already-canonical changed files (`npm run fmt:write`) before ' +
      'checking; in legacy files only wrap the lines you add to <=140 chars — never mass-reformat untouched files.',
    ...SUBAGENT_PARALLELISM_LINES,
    ...VALIDATION_DISCIPLINE_LINES,
    ...(has(SESSION_TESTS_SCRIPT)
      ? [
          `  - More than a handful of test files: run them with \`node ${SESSION_TESTS_SCRIPT} <files>\`, not \`node --test\` ` +
            'and not `scripts/run-fast-tests.sh`, which never leaves this machine. It uses a free Mac when there is one ' +
            "(with the merge gate's own test runner), else it runs them here. In the shell of a Claude session a plain " +
            '`node --test <files>` does the same; `KOVO_SESSION_TESTS=off` in front of it keeps that run here.',
        ]
      : []),
    ...WORKER_SPEED_RULE_LINES,
    `- Test parallelism is capped (\`KOVO_FAST_TEST_JOBS=${workerEnv.KOVO_FAST_TEST_JOBS}\`) so worker runs never ` +
      'starve the main merge gate.',
  ]
  lines.push('---', '')
  return { text: lines.join('\n') }
}
