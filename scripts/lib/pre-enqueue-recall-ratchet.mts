/**
 * Pre-enqueue recall ratchet (DJ-5 S4): a branch touching `src/` is graded by the BASE commit's two `$0` recall graders
 * against the merged tree's `src` (base-pinned-grader.mts), so a recall regression or a clean-twin false positive is
 * refused before enqueue instead of in a post-merge sweep:
 *  - `scripts/eval-tier2-judged-replay.mts --json`: the Tier 2 replay corpus (TP recall + 0 decoy / clean-twin FP);
 *  - `scripts/flash-gauntlet.mts --mode smoke --json`: the loopback gauntlet (vulnerable / clean-twin pairs).
 * Both are offline: zero LLM calls (smoke mode and the replay never reach a provider), zero Docker. The live-LLM
 * evals are fenced out of every merge-gate path (scripts/static-invariants/no-live-llm-in-merge-gate.mts).
 *
 * - no `src/` change: the base graders would grade the base's own `src` (main's verdict): nothing runs, no line.
 * - exit 0 passes; any other exit a grader names fails closed with its output tail.
 * - a run that named no verdict (spawn error, signal, the shared `budgetMs` liveness bound, exit 75 / 76 / 126 / 127,
 *   an unmaterializable base grader) is `inconclusive` via syncGateVerdict, never a blame.
 * Every applicable run emits one `PRE_ENQUEUE_RECALL_RATCHET elapsed_ms=<ms> status=<status>` telemetry line.
 */
import type { SpawnSyncReturns } from 'node:child_process'
import { runBasePinnedGrader } from './base-pinned-grader.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { conclusive, inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'

type Env = Readonly<Record<string, string | undefined>>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

export const RECALL_RATCHET_TAG = 'PRE_ENQUEUE_RECALL_RATCHET'
/** Liveness bound of both graders together (~4s offline, base-pinned): an overrun is `inconclusive('timeout')`. */
export const RECALL_RATCHET_BUDGET_MS = 15_000
const GRADER_MAX_BUFFER_BYTES = 64 << 20
const TAIL_LINES = 20
/** The system under test the base graders read from the candidate; any other path is graded by the base itself. */
const SUBJECT = 'src'

const TIER2_REPLAY = { entry: 'scripts/eval-tier2-judged-replay.mts', args: ['--json'] } as const
const GAUNTLET_SMOKE = {
  entry: 'scripts/flash-gauntlet.mts',
  args: ['--mode', 'smoke', '--json'],
} as const

export interface PreEnqueueRecallRatchetResult {
  readonly ok: boolean
  readonly elapsedMs: number
  readonly tier2ReplayOk: boolean
  readonly gauntletSmokeOk: boolean
  /** `pass`, or each failing grader's `node <entry>@<base> <args> -> exit <n>` line plus its output tail. */
  readonly detail: string
}

export interface RecallRatchetInput {
  /** The candidate checkout (a merged scratch worktree) holding `base` in its object store. */
  readonly repoRoot: string
  /** Full commit sha whose graders run. */
  readonly base: string
  readonly env: Env
  /** Shared wall bound of both graders (default RECALL_RATCHET_BUDGET_MS). */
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

/** Run both base-pinned graders against `repoRoot`'s `src`; inconclusive when either names no verdict. */
export function runPreEnqueueRecallRatchet(
  input: RecallRatchetInput,
): InfraVerdict<PreEnqueueRecallRatchetResult> {
  const now = input.now ?? Date.now
  const started = now()
  const budgetMs = input.budgetMs ?? RECALL_RATCHET_BUDGET_MS
  const failures: string[] = []
  const grade = (g: typeof TIER2_REPLAY | typeof GAUNTLET_SMOKE): InfraVerdict<boolean> => {
    const remainingMs = budgetMs - (now() - started)
    if (remainingMs <= 0)
      return inconclusive('timeout', `${RECALL_RATCHET_TAG}: ${g.entry} not started, budget spent`)
    const grader = { base: input.base, entry: g.entry, args: [...g.args], subject: [SUBJECT] }
    const r = runBasePinnedGrader(grader, {
      cwd: input.repoRoot,
      env: input.env,
      timeoutMs: remainingMs,
      maxBufferBytes: GRADER_MAX_BUFFER_BYTES,
      ...(input.spawn ? { spawn: input.spawn } : {}),
    })
    const verdict = syncGateVerdict(r, `recall-ratchet ${g.entry}`, code => code)
    if (verdict.kind === 'inconclusive') return verdict
    if (verdict.value === 0) return conclusive(true)
    const line = `node ${g.entry}@${input.base.slice(0, 12)} ${g.args.join(' ')} -> exit ${verdict.value}`
    failures.push([line, outputTail(`${r.stdout ?? ''}\n${r.stderr ?? ''}`)].join('\n'))
    return conclusive(false)
  }
  const tier2 = grade(TIER2_REPLAY)
  if (tier2.kind === 'inconclusive') return tier2
  const smoke = grade(GAUNTLET_SMOKE)
  if (smoke.kind === 'inconclusive') return smoke
  const ok = tier2.value && smoke.value
  return conclusive({
    ok,
    elapsedMs: now() - started,
    tier2ReplayOk: tier2.value,
    gauntletSmokeOk: smoke.value,
    detail: ok ? 'pass' : failures.join('\n'),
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
    `${RECALL_RATCHET_TAG} elapsed_ms=${v.elapsedMs} status=${v.ok ? 'pass' : 'fail'}` +
      ` tier2_replay=${v.tier2ReplayOk ? 'pass' : 'fail'} gauntlet_smoke=${v.gauntletSmokeOk ? 'pass' : 'fail'}`,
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
