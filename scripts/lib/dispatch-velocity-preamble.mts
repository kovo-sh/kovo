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
  NO_IN_SESSION_PREFLIGHT_RULE,
  NO_POLL_LOOP_RULE,
  WORKER_SELF_CHECK_COMMAND,
  WORKER_SELF_CHECK_SCOPE,
  WORKER_SELF_CHECK_SCRIPT,
} from './worker-self-check-contract.mts'

export const WORKER_FAST_TEST_JOBS = '4'
export const SIZE_BASELINE_REL = 'scripts/size-baseline.json'
export const INCREMENTAL_TSC_COMMAND =
  'npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo'
/** Files with less than this many lines of headroom get an explicit "extract helpers" warning. */
export const TIGHT_HEADROOM_LINES = 50
/** Non-baselined files are reported once they are within this many lines of `maxFileLines`. */
export const NEAR_LIMIT_LINES = 200
/** Fan-out thresholds referenced by the preamble (kept as constants so tests pin the copy). */
export const PARALLEL_FILE_THRESHOLD = 4
export const WIP_CHECKPOINT_FILE_THRESHOLD = 10
export const WIP_CHECKPOINT_MINUTES = 15

type ReadFile = (path: string) => string
type Exists = (path: string) => boolean

export interface SizeBaseline {
  dir: string
  maxFileLines: number
  files: Record<string, number>
}

export interface HeadroomEntry {
  file: string
  currentLines: number
  allowance: number
  headroom: number
  baselined: boolean
}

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
  '  - Do NOT spawn nested `Agent` subagents that edit files or run `tsc` / `node --test` / `vitest` in this worktree ' +
    '(30x redundant typechecks and file/index lock races); subagents stay read-only.',
  `  - Batch edits first, then run \`${WORKER_SELF_CHECK_COMMAND}\` ONCE at the end; mid-stream, run ` +
    'at most 1 targeted test file and only to verify a tricky behavior.',
  `  - ${NO_IN_SESSION_PREFLIGHT_RULE}`,
  `  - ${NO_POLL_LOOP_RULE}`,
  '  - Warm `tsc` tip: never delete `.kovo/tsc.tsbuildinfo` (a warm incremental typecheck is ~5s, a cold one minutes).',
])

/**
 * Ordered worker validation steps. A checkout carrying `scripts/worker-self-check.sh` gets the ~15s self-check
 * (it runs tsc + the changed/impacted tests itself); an older target-branch checkout keeps tsc + targeted tests.
 */
export function workerValidationSteps(selfCheck: boolean): string[] {
  return [
    ...(selfCheck
      ? [`\`${WORKER_SELF_CHECK_COMMAND}\` (${WORKER_SELF_CHECK_SCOPE})`]
      : [`\`${INCREMENTAL_TSC_COMMAND}\``, 'targeted `node --test <the test files you touched>`']),
    '`bash scripts/sim-gate.sh`',
  ]
}

/**
 * Line count with the exact semantics of `analyzeSource` in
 * `scripts/check-function-growth.ts` (TypeScript line map: CRLF, CR, LF, U+2028/9
 * are line breaks; a trailing newline opens one more line; empty file = 0).
 */
export function countSourceLines(text: unknown): number {
  if (typeof text !== 'string' || text.length === 0) return 0
  return text.split(/\r\n|[\n\r\u2028\u2029]/).length
}

/** Read `<worktree>/scripts/size-baseline.json`; null when absent/unreadable (headroom is advisory). */
export function loadSizeBaselineFile(
  worktree: string,
  readFile: ReadFile = defaultReadFile,
): SizeBaseline | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(readFile(join(worktree, SIZE_BASELINE_REL)))
  } catch {
    return null // advisory: no baseline -> no headroom lines
  }
  if (!parsed || typeof parsed !== 'object') return null
  const p = parsed as Partial<SizeBaseline>
  if (typeof p.files !== 'object' || p.files === null) return null
  return {
    dir: typeof p.dir === 'string' ? p.dir : 'src/server',
    maxFileLines: Number.isFinite(p.maxFileLines) ? Number(p.maxFileLines) : 2000,
    files: p.files,
  }
}

const TS_PATH_TOKEN_RE = /[A-Za-z0-9_.\/-]*[A-Za-z0-9_-]\.ts(?![A-Za-z0-9_])/g

/**
 * Resolve every `.ts` path the prompt names to repo-relative paths under the
 * baseline dir (default `src/server`). Full `src/server/...` paths resolve as-is;
 * partial paths / bare basenames (`execution.ts`) resolve only when they suffix-match
 * exactly ONE baselined file.
 */
export function extractPromptServerFiles(prompt: unknown, baseline: SizeBaseline | null): string[] {
  const dir = (baseline?.dir ?? 'src/server').replace(/\/+$/, '')
  const baselined = Object.keys(baseline?.files ?? {})
  const found = new Set<string>()
  for (const m of String(prompt ?? '').matchAll(TS_PATH_TOKEN_RE)) {
    const token = m[0].replace(/^(?:\.{1,2}\/)+/, '')
    if (token.endsWith('.d.ts')) continue
    const at = token.indexOf(`${dir}/`)
    if (at >= 0) {
      found.add(token.slice(at))
      continue
    }
    const hits = baselined.filter(f => f === token || f.endsWith(`/${token}`))
    if (hits.length === 1) found.add(hits[0])
  }
  return [...found].sort()
}

/**
 * Exact size-ratchet headroom for the server files named in `prompt`.
 * Baselined files: allowance = baseline line count. Non-baselined existing files
 * are reported only within `NEAR_LIMIT_LINES` of `maxFileLines`.
 */
export function computePromptHeadroom(
  prompt: string,
  {
    worktree,
    baseline,
    readFile = defaultReadFile,
  }: { worktree: string; baseline?: SizeBaseline | null; readFile?: ReadFile },
): HeadroomEntry[] {
  const base = baseline === undefined ? loadSizeBaselineFile(worktree, readFile) : baseline
  if (!base) return []
  const out: HeadroomEntry[] = []
  for (const file of extractPromptServerFiles(prompt, base)) {
    let text: string
    try {
      text = readFile(join(worktree, file))
    } catch {
      continue // file to be created by the worker: no current size to report
    }
    const currentLines = countSourceLines(text)
    const baselined = Object.prototype.hasOwnProperty.call(base.files, file)
    const allowance = baselined ? Number(base.files[file]) : base.maxFileLines
    const headroom = allowance - currentLines
    if (!baselined && headroom > NEAR_LIMIT_LINES) continue
    out.push({ file, currentLines, allowance, headroom, baselined })
  }
  return out.sort((a, b) => a.headroom - b.headroom || a.file.localeCompare(b.file))
}

/** `src/server/execution.ts: 4235 / 4236L (1L headroom — extract helpers to a new file!)` */
export function formatHeadroomLine(h: HeadroomEntry): string {
  let note: string
  if (h.headroom < 0)
    note = `OVER by ${-h.headroom}L — shrink below the allowance or the size ratchet bounces this branch!`
  else if (h.headroom < TIGHT_HEADROOM_LINES)
    note = `${h.headroom}L headroom — extract helpers to a new file!`
  else note = `${h.headroom}L headroom`
  return `${h.file}: ${h.currentLines} / ${h.allowance}L (${h.baselined ? '' : 'file limit, not baselined; '}${note})`
}

/** True when `worktree` is a Kovo checkout (the preamble only references Kovo scripts). */
export function isKovoWorktree(worktree: string, exists: Exists = existsSync): boolean {
  return (
    exists(join(worktree, 'scripts', 'worker-gate.sh')) && exists(join(worktree, SIZE_BASELINE_REL))
  )
}

/**
 * Build the Worker Velocity & Headroom preamble. Returns `{ text, headroom }`
 * (`text` ends with a separator line).
 */
export function buildVelocityPreamble(
  prompt: string,
  {
    worktree,
    readFile = defaultReadFile,
    baseline,
    workerEnv = { KOVO_FAST_TEST_JOBS: WORKER_FAST_TEST_JOBS },
  }: {
    worktree: string
    readFile?: ReadFile
    baseline?: SizeBaseline | null
    workerEnv?: { KOVO_FAST_TEST_JOBS: string }
  },
): { text: string; headroom: HeadroomEntry[] } {
  let selfCheck: boolean
  try {
    readFile(join(worktree, WORKER_SELF_CHECK_SCRIPT))
    selfCheck = true
  } catch {
    selfCheck = false // older target-branch checkout: no self-check script, so tsc + targeted tests instead
  }
  const headroom = computePromptHeadroom(prompt, { worktree, baseline, readFile })
  const lines = [
    '## Worker velocity & headroom (auto-injected by scripts/dispatch-worker.mjs)',
    '- NEVER run the full `scripts/worker-gate.sh`; the merge gate runs it once on the merged tree. ' +
      `Validate: commit, then run ${workerValidationSteps(selfCheck).join(' + ')}. ` +
      'Typecheck ONLY incrementally (~5s warm); if `.kovo/tsc.tsbuildinfo` is missing, seed it first with ' +
      '`bash scripts/wt-new.sh --seed-only .`.',
    '- `node_modules` / `worker/node_modules` symlinks are excluded via `.git/info/exclude`; do not spend turns ' +
      'removing them unless `git status --short` lists them as untracked.',
    '- The self-check `--fix` runs oxfmt on your new / already-canonical changed files (`npm run fmt:write`) before ' +
      'checking; in legacy files only wrap the lines you add to <=140 chars — never mass-reformat untouched files.',
    ...SUBAGENT_PARALLELISM_LINES,
    ...VALIDATION_DISCIPLINE_LINES,
    ...WORKER_SPEED_RULE_LINES,
    `- Test parallelism is capped (\`KOVO_FAST_TEST_JOBS=${workerEnv.KOVO_FAST_TEST_JOBS}\`) so worker runs never ` +
      'starve the main merge gate.',
  ]
  if (headroom.length > 0) {
    lines.push(
      `- Size-ratchet headroom (\`${SIZE_BASELINE_REL}\`; growth past the allowance bounces at merge — plan extractions up front):`,
    )
    for (const h of headroom) lines.push(`  - ${formatHeadroomLine(h)}`)
    lines.push(
      '  Find extractable functions: `node scripts/check-function-growth.ts --suggest --json`.',
    )
  }
  lines.push('---', '')
  return { text: lines.join('\n'), headroom }
}
