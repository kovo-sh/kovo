/**
 * One gate of one merge-batch group (scripts/merge-batch.mjs): compose the members on the base, gate the tip and start
 * its post-gate checks beside the gate (a lane of them that fails on the tip ends the gate); plus the re-gate plan of a group whose base moved or whose gate was flaky.
 *
 * `shortRun` gates one member on a few named test files instead. Its `ShortRun` is no `GroupGate`, so nothing that lands
 * or re-gates a group (`land`, `settleFail`, `regateOf`) accepts one: a short run can only fail a branch or say nothing.
 */
import { blameBranchDefect } from './merge-batch-defect-blame.mts'
import { git } from './merge-batch-git.mts'
import type { ShortRunOutcome } from './merge-batch-decision-ledger.mts'
import { gateRunMs, planRegate } from './merge-batch-regate.mts'
import {
  type BatchOpts,
  type FaultRow,
  type KernelReview,
  type LandingTiming,
  type Made,
  type Member,
  type PhaseMs,
  type RawBatchOpts,
  type RunState,
  type SetRow,
  short,
} from './merge-batch-run-state.mts'
import { DEFAULT_SHARD_REQUEST } from './merge-batch-shard-request.mts'
import { landingTurns } from './merge-batch-solo-fanout.mts'
import {
  createTipChecks,
  gateEnd,
  mayLand,
  type PassedRanges,
  startChecks,
  type StartedChecks,
  type TimeCheck,
  type TipCheckDeps,
} from './merge-batch-spec-checks.mts'
import { composeConflictMessage } from './merge-conflict-message.mts'
import { gateResultOutcome, type MergeOutcome } from './merge-infra-verdict.mts'
import type { createGateHealthRecorder } from './gate-worker-health-evidence.mts'
import { buildTipInChild } from './merge-train-compose-child.mts'
import { queuePath, readQueue } from './merge-train-queue-store.mts'
import type { GateRequest, GateResult } from './merge-train-speculative.mts'

type Regate = Made<typeof planRegate>
type RegateReason = Parameters<typeof planRegate>[0]['reason']
type GateReply = GateResult & { readonly placeMs?: number }

/** One gated group. An empty `group` (`NothingGated`) carries no other field: read `group.length` first. */
export interface GroupGate {
  readonly group: readonly Member[]
  readonly baseSha: string
  readonly tip: string
  readonly pass: boolean
  readonly passedAt: number
  readonly outcome: MergeOutcome
  readonly logPath: string
  readonly host: string
  /** LANDING_TIMING compose + gate of this group. */
  readonly timing: PhaseMs
  /** Null: none were started (a red gate that never said it runs); a landing runs them itself. */
  readonly checks: StartedChecks | null
  /**
   * The gate was ended without a verdict (`outcome` is an infra fault) because a landing lane failed on the tip, as
   * `checks` say: only the landing step settles this group, and it can never land.
   */
  readonly refused: boolean
  /** Set by the landing whose post-gate checks failed. */
  readonly landingFault?: string
  /** Set by the settle that lands a FLAKY gate: the landed rows' note. */
  readonly flakyNote?: string
  /** Set by the settle of a red gate: its one flaky re-gate is spent / triage already ran on these failing tests. */
  readonly flakyRegate?: boolean
  readonly triaged?: boolean
  readonly triagedTests?: readonly string[]
  /** Set on a static-only red re-gate whose attribution round named nobody: it splits, the checks never re-run for it. */
  readonly staticsKept?: boolean
}
/** Every member settled before the gate (conflicts / setup fault / NOOP). */
type NothingGated = { readonly group: readonly never[]; readonly pass: false }
export type TestGroup = (
  group: readonly Member[],
  hint: 'any' | 'remote' | 'local',
  host?: string,
  regate?: Regate | null,
) => Promise<GroupGate>
export type GroupGates = Made<typeof createGroupGate>

/** A lone member's gate on a few named test files. A green one carries nothing: no tip, no log, no checks. */
export type ShortRun = { readonly runMs: number } & (
  | {
      readonly kind: 'red'
      readonly baseSha: string
      readonly tip: string
      readonly logPath: string
      readonly host: string
      /** Every failure is an open-FLAKY test (`mayLandRed`): a whole gate red like this might still land. */
      readonly flakyOnly: boolean
    }
  | {
      readonly kind: 'undecided'
      readonly why: Extract<
        ShortRunOutcome,
        'green' | 'conflict' | 'branch_defect' | 'machine_fault' | 'nothing_gated'
      >
    }
)

export function createGroupGate(d: {
  readonly repo: string
  readonly opts: BatchOpts
  readonly rawOpts: RawBatchOpts
  /** Read at use: `base` moves while a group waits for its compose turn. */
  readonly state: RunState
  readonly gate: (req: GateRequest) => Promise<GateReply>
  readonly health: Made<typeof createGateHealthRecorder>
  readonly timing: LandingTiming
  readonly landingChecks: TipCheckDeps['landingChecks']
  readonly kernelReview: KernelReview
  readonly passed: PassedRanges
  /** merge-batch-flake-attribution.mts `mayLandRedGate`. */
  readonly mayLandRed: (logPath: string) => boolean
  readonly now: () => number
  readonly say: (line: string) => void
  readonly set: SetRow
  readonly fault: FaultRow
}) {
  const {
    repo,
    opts,
    rawOpts,
    state,
    gate,
    health,
    timing,
    landingChecks,
    kernelReview,
    passed,
    mayLandRed,
    now,
    say,
    set,
    fault,
  } = d
  const slug = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 60)
  const label = (group: readonly Member[]) => `merge-batch-${group.length}-${slug(group[0].name)}`
  const composeTurn = landingTurns() // one compose at a time, in call order: gates start in the order their groups were formed
  /** `regate` (lib/merge-batch-regate.mts): earlier gate runs' wall -> LANDING_TIMING `regate`, worker-gate cmd override. */
  async function test(
    group: readonly Member[],
    hint: 'any' | 'remote' | 'local',
    host?: string,
    regate: Regate | null = null,
  ): Promise<GroupGate | NothingGated> {
    const rec: PhaseMs = regate ? { regate: regate.priorMs } : {} // LANDING_TIMING compose + gate of this group
    let baseSha!: string // read on this group's turn: an earlier group may have landed while it waited
    const built = await composeTurn(() =>
      timing.timeAsync(rec, 'compose', () => buildTipInChild(repo, (baseSha = state.base), group)),
    )
    for (const c of built.conflicts)
      set(c.name, 'CONFLICT_DEFERRED', c.sha, composeConflictMessage(short(baseSha), c.reason))
    for (const c of built.faults)
      fault([c], 'compose', c.fault, `compose on ${short(baseSha)} faulted: ${c.detail}`)
    if (!built.included.length) return { group: [], pass: false }
    const resetLine = built.generatedReset.kind === 'normalized' ? '' : built.generatedReset.line
    const blame =
      built.generatedReset.kind === 'branch_defect' // a culprit's own commits broke a train-owned row
        ? blameBranchDefect(built.included, built.generatedReset.culprits)
        : null // the origin carry is never blamed
    for (const b of blame?.kind === 'blame' ? blame.blamed : [])
      set(b.name, 'GATE_FAILED', b.sha, resetLine)
    if (blame?.kind === 'blame') return test(blame.rest, hint, host, regate) // batchmates re-compose
    if (blame || built.generatedReset.kind === 'infra_fault') {
      // own regen / carry-only defect: never blame the branch
      fault(built.included, 'gate', 'setup', resetLine)
      return { group: [], pass: false }
    }
    if (built.tip === baseSha) {
      for (const b of built.included) set(b.name, 'NOOP', b.sha, `already in ${opts.base}`)
      return { group: [], pass: false }
    }
    state.gateCalls += 1
    const names = built.included.map(b => b.name)
    // The tip's post-gate checks start once the gate child runs (off the critical path; land() awaits them) — never
    // before it, so their blocking spawns cannot delay the gate.
    const started: { checks: StartedChecks | null } = { checks: null }
    const end = gateEnd(null)
    const start = (): StartedChecks => {
      const at = { baseSha, tipSha: built.tip, branches: names }
      const run = (stop: AbortSignal) => tipChecks(baseSha, built.tip, names, timed(rec), stop)
      return startChecks(at, run, say)
    }
    const beside = (checks: StartedChecks): StartedChecks => track(end.beside(checks))
    const gated = timing.timeAsync(rec, 'gate', () =>
      gate({
        baseSha,
        tipSha: built.tip,
        label: label(built.included),
        hint,
        ...(host ? { host } : {}),
        branches: names,
        // `begun`: the checks of this very tip, still good from an early gate that found no machine.
        onStarted: begun => void (started.checks ??= beside(begun ?? start())),
        priorityLane: 'landing', // GATE-CPU-PRIORITY: the head / bisect / solo gate of the batch being landed
        shardRequest: regate ? regate.request : DEFAULT_SHARD_REQUEST,
        dropped: end.signal,
      }),
    )
    const g = await gated.catch(async (err: unknown) => {
      await started.checks?.stop()
      throw err
    })
    // A reused speculative verdict brings the checks started beside ITS gate (land() re-checks base, tip and refs); a
    // passing gate that never signalled its start gets them now. A tip that cannot land has no use for any.
    if (g.checks) started.checks ??= track(g.checks)
    const outcome = gateResultOutcome({ ...g })
    if (outcome.kind === 'pass') started.checks ??= beside(start())
    if (!mayLand(outcome, g.logPath, mayLandRed)) await started.checks?.stop()
    health.gate({
      host: g.host || '',
      sha: g.gatedTip || built.tip,
      logPath: g.logPath || '',
      unavailable: outcome.kind === 'infra_fault',
    })
    rec.gate_place = (rec.gate_place ?? 0) + (g.placeMs ?? 0)
    // gatedTip: a reused speculative verdict lands its exact gated commit (same base + tree, checked by the wrapper).
    return {
      group: built.included,
      baseSha,
      tip: g.gatedTip || built.tip,
      pass: outcome.kind === 'pass',
      passedAt: now(),
      outcome,
      logPath: g.logPath || '',
      host: g.host || '',
      timing: rec,
      checks: started.checks,
      refused: g.refused === true || end.refused(outcome),
    }
  }
  const batchEnd = new AbortController()
  const shortRuns = new Set<Promise<ShortRun>>()
  /**
   * Gate `member` alone on the current base, on those of `files` its tree holds. It settles no row, starts no landing
   * check and leaves no tip behind. It composes outside `composeTurn`: a group's gate never waits for it.
   */
  function shortRun(member: Member, files: readonly string[]): Promise<ShortRun> {
    const run = gateShort(member, files)
    shortRuns.add(run)
    const done = () => void shortRuns.delete(run)
    run.then(done, done)
    return run
  }
  async function gateShort(member: Member, files: readonly string[]): Promise<ShortRun> {
    type Why = Extract<ShortRun, { kind: 'undecided' }>['why']
    const rec: PhaseMs = {}
    const undecided = (why: Why): ShortRun => ({ kind: 'undecided', why, runMs: gateRunMs(rec) })
    const baseSha = state.base
    const built = await timing.timeAsync(rec, 'compose', () =>
      buildTipInChild(repo, baseSha, [member]),
    )
    if (built.conflicts.length) return undecided('conflict')
    if (built.faults.length || built.generatedReset.kind === 'infra_fault')
      return undecided('machine_fault')
    if (built.generatedReset.kind === 'branch_defect') return undecided('branch_defect')
    if (built.tip === baseSha) return undecided('nothing_gated')
    // A failed file only another member adds is not in this tree: running it would be red for that alone.
    const tree = git(repo, ['ls-tree', '-r', '--name-only', built.tip, '--', ...files])
    const held = new Set(tree.out.split('\n'))
    const run = files.filter(f => held.has(f))
    if (!run.length) return undecided('nothing_gated')
    state.gateCalls += 1
    const g = await timing.timeAsync(rec, 'gate', () =>
      gate({
        baseSha,
        tipSha: built.tip,
        label: label([member]),
        hint: 'any',
        branches: [member.name],
        priorityLane: 'landing',
        shardRequest: { kind: 'residual', files: run },
        dropped: batchEnd.signal,
      }),
    )
    const outcome = gateResultOutcome({ ...g })
    const at = { host: g.host || '', logPath: g.logPath || '' }
    health.gate({ ...at, sha: built.tip, unavailable: outcome.kind === 'infra_fault' })
    if (outcome.kind === 'pass') return undecided('green')
    if (outcome.kind === 'infra_fault') return undecided('machine_fault')
    const flakyOnly = mayLandRed(at.logPath)
    return { kind: 'red', baseSha, tip: built.tip, ...at, flakyOnly, runMs: gateRunMs(rec) }
  }
  /** Pre-landing checks of the exact (base, tip, members) (lib/merge-batch-spec-checks.mts): the merge-stream.sh parity
   *  lanes + R3-05 bound to the tip. The only lease held is the early Layer-1 pool placement: a lapse is `fault: 'infra'`. */
  const tipChecks = createTipChecks({
    repo,
    integration: opts.integration,
    stateDir: opts.stateDir,
    landingChecks,
    kernelReview,
    passed,
  })
  const timed =
    (rec: PhaseMs): TimeCheck =>
    (phase, run) =>
      timing.timeAsync(rec, phase, run)
  const postGateChecks = (baseSha: string, tip: string, refs: readonly string[], rec: PhaseMs) =>
    tipChecks(baseSha, tip, refs, timed(rec), null)
  /** Checks started beside a gate of this run and not settled yet. */
  const running = new Set<StartedChecks>()
  const track = (checks: StartedChecks): StartedChecks => {
    running.add(checks)
    void checks.settled.then(() => running.delete(checks))
    return checks
  }
  /**
   * The end of the batch run: nothing lands any more, so no check may keep the consumer (and its lock) waiting. A short
   * run is still open here only when the run ended on an error.
   */
  const stopChecks = async (): Promise<void> => {
    batchEnd.abort()
    await Promise.allSettled([...[...running].map(c => c.stop()), ...shortRuns])
  }
  /** One REGATE line + the re-gate plan of `res` (last gated on res.baseSha) re-gating on `to`. */
  const regateOf = (
    res: GroupGate,
    reason: RegateReason,
    { to = state.base, sameGroup = true } = {},
  ) =>
    planRegate({
      reason,
      from: res.baseSha,
      to,
      sameGroup,
      priorMs: gateRunMs(res.timing || {}),
      say,
      git: args => git(repo, [...args], { allowFail: true }),
      tickets: () => readQueue(rawOpts.trainQueueFile || queuePath()).entries,
    })
  return { test: test as TestGroup, shortRun, postGateChecks, regateOf, stopChecks }
}
