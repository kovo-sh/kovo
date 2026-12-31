/**
 * Pre-enqueue recall ratchet (DJ-5 S4): a branch touching `src/` is graded by the BASE commit's `$0` recall grader
 * against the merged tree's `src` (base-pinned-grader.mts), so a recall regression or a clean-twin false positive is
 * refused before enqueue instead of in a post-merge sweep:
 *  - `scripts/eval-tier2-judged-replay.mts --json`: the Tier 2 replay corpus (TP recall + 0 decoy / clean-twin FP),
 *    which imports the candidate's `src` (lead admission, host draw, KIS codec).
 * Offline: zero LLM calls (the replay never reaches a provider), zero Docker. The live-LLM evals are fenced out of every
 * merge-gate path (scripts/static-invariants/no-live-llm-in-merge-gate.mts).
 *
 * Only a grader whose verdict is a function of the subject may blame the candidate: `flash-gauntlet.mts --mode smoke`
 * serves its own generated synthetic repos and never reads `src` on the smoke path, so its exit depends only on the
 * base and the host (its own setup faults exit 1); it is not a ratchet grader (tests/merge-gate-recall-ratchet.test.ts).
 *
 * - no `src/` change: the base grader would grade the base's own `src` (main's verdict): nothing runs, no line.
 * - exit 0 passes; any other exit the grader names fails closed with its output tail.
 * - a run that named no verdict (spawn error, signal, the `budgetMs` liveness bound, exit 75 / 76 / 126 / 127,
 *   an unmaterializable base grader) is `inconclusive` via syncGateVerdict, never a blame.
 * Every applicable run emits one `PRE_ENQUEUE_RECALL_RATCHET elapsed_ms=<ms> clock_ms=<ms> status=<status>` telemetry line;
 * `clock_ms`, the time the budget bounds, is left out when the run was inconclusive.
 */
import type { SpawnSyncReturns } from 'node:child_process'
import { runBasePinnedGrader } from './base-pinned-grader.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { conclusive, type InfraVerdict, verdictExits } from './merge-infra-verdict.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'

type Env = Readonly<Record<string, string | undefined>>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

export const RECALL_RATCHET_TAG = 'PRE_ENQUEUE_RECALL_RATCHET'
/** Liveness bound of the grader (~4s offline, base-pinned) without its waits for a core: an overrun is `inconclusive('timeout')`. */
export const RECALL_RATCHET_BUDGET_MS = 15_000
const GRADER_MAX_BUFFER_BYTES = 64 << 20
/** scripts/eval-tier2-judged-replay.mts's exit contract: 0 pass, 1 failures; 2 (usage / runtime throw) is no verdict. */
const GRADER_EXITS = verdictExits({ 0: 'pass', 1: 'fail' })
const TAIL_LINES = 20
/** The system under test the base grader reads from the candidate; any other path is graded by the base itself. */
const SUBJECT = 'src'

const TIER2_REPLAY = { entry: 'scripts/eval-tier2-judged-replay.mts', args: ['--json'] } as const

export interface PreEnqueueRecallRatchetResult {
  readonly ok: boolean
  readonly elapsedMs: number
  /** The grader's own clock, which `budgetMs` bounds: `elapsedMs` less its waits for a core; null: it said none. */
  readonly clockMs: number | null
  /** `pass`, or the failing grader's `node <entry>@<base> <args> -> exit <n>` line plus its output tail. */
  readonly detail: string
}

export interface RecallRatchetInput {
  /** The candidate checkout (a merged scratch worktree) holding `base` in its object store. */
  readonly repoRoot: string
  /** Full commit sha whose graders run. */
  readonly base: string
  readonly env: Env
  /** Bound of the grader's own clock (default RECALL_RATCHET_BUDGET_MS). */
  readonly budgetMs?: number
  readonly spawn?: SpawnText
  readonly now?: () => number
}

const outputTail = (text: string): string =>
  text
    .split('\n')
    .map(l => l.trimEnd())
    .filter(Boolean)
    .slice(-TAIL_LINES)
    .join('\n')

/** Run the base-pinned grader against `repoRoot`'s `src`; inconclusive when it names no verdict. */
export function runPreEnqueueRecallRatchet(
  input: RecallRatchetInput,
): InfraVerdict<PreEnqueueRecallRatchetResult> {
  const now = input.now ?? Date.now
  const started = now()
  const g = TIER2_REPLAY
  const grader = { base: input.base, entry: g.entry, args: [...g.args], subject: [SUBJECT] }
  const r = runBasePinnedGrader(grader, {
    cwd: input.repoRoot,
    env: input.env,
    timeoutMs: input.budgetMs ?? RECALL_RATCHET_BUDGET_MS,
    maxBufferBytes: GRADER_MAX_BUFFER_BYTES,
    ...(input.spawn ? { spawn: input.spawn } : {}),
  })
  const verdict = syncGateVerdict(r, `recall-ratchet ${g.entry}`, GRADER_EXITS)
  if (verdict.kind === 'inconclusive') return verdict
  const ok = verdict.value === 'pass'
  const line = `node ${g.entry}@${input.base.slice(0, 12)} ${g.args.join(' ')} -> exit 1`
  return conclusive({
    ok,
    elapsedMs: now() - started,
    clockMs: r.clockMs,
    detail: ok ? 'pass' : [line, outputTail(`${r.stdout ?? ''}\n${r.stderr ?? ''}`)].join('\n'),
  })
}

/**
 * The merged tree `wt`'s recall-ratchet verdict for `changedFiles`: conclusive null = passed / no `src` change,
 * conclusive failure = the typed `static` failure naming the ratchet, inconclusive = a grader named no verdict.
 */
export function recallRatchetFailure(
  wt: string,
  prep: { readonly main: string; readonly changedFiles: readonly string[] },
  deps: RatchetDeps,
): InfraVerdict<PreEnqueueFailure | null> {
  const touchesSubject = prep.changedFiles.some(f => f === SUBJECT || f.startsWith(`${SUBJECT}/`))
  return touchesSubject ? recallRatchetTreeFailure(wt, prep.main, deps) : conclusive(null)
}

type RatchetDeps = { env: Env; spawn?: SpawnText; log?: (line: string) => void; now?: () => number }

/**
 * The ratchet of tree `wt` by `base`'s graders, regardless of any diff: the `src`-lane gate of recallRatchetFailure,
 * and main ALONE in the main-alone probe (kovo-dispatch-main-alone-probe.mts), which must run every `whole-tree`
 * check it decides (a `static` failure is whole-tree in kovo-dispatch-red-main.mts LOCK_SCOPE).
 */
export function recallRatchetTreeFailure(
  wt: string,
  base: string,
  deps: RatchetDeps,
): InfraVerdict<PreEnqueueFailure | null> {
  const now = deps.now ?? Date.now
  const log = deps.log ?? ((line: string) => void process.stderr.write(`${line}\n`))
  const started = now()
  const r = runPreEnqueueRecallRatchet({
    repoRoot: wt,
    base,
    env: deps.env,
    now,
    ...(deps.spawn ? { spawn: deps.spawn } : {}),
  })
  if (r.kind === 'inconclusive') {
    log(`${RECALL_RATCHET_TAG} elapsed_ms=${now() - started} status=inconclusive fault=${r.fault}`)
    return r
  }
  const v = r.value
  log(
    `${RECALL_RATCHET_TAG} elapsed_ms=${v.elapsedMs} clock_ms=${v.clockMs === null ? null : Math.round(v.clockMs)} status=${v.ok ? 'pass' : 'fail'}`,
  )
  if (v.ok) return conclusive(null)
  const firstError = `${RECALL_RATCHET_TAG} FAIL: ${v.detail.split('\n')[0] ?? ''}`
  return conclusive({
    reason: 'static',
    detail: `${RECALL_RATCHET_TAG} FAIL\n${v.detail}`,
    failedFiles: [],
    firstError,
  })
}
