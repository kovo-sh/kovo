/**
 * The live state of one merge-batch run (scripts/merge-batch.mjs `runBatch`): the base it lands on, its counters, the
 * summary rows and the row writers every step shares.
 *
 * `RunState` is ONE mutable object: gates, landings and settles of a run overlap, so every step holds the object and
 * reads the field where it uses it. Never destructure or copy a value out of it across an `await`.
 */
import type { ReviewedTree } from './kernel-check-offload.mts'
import type { BuildCache } from './merge-batch-build-cache.mts'
import type { fastForward } from './merge-batch-landing.mts'
import type { createLandingTiming } from './merge-batch-landing-timing.mts'
import { publishLiveness, unpublishableTickets } from './merge-batch-live-tickets.mts'
import type { MainRedFact } from './merge-batch-main-red.mts'
import type { HookOutcome } from './merge-batch-publish.mts'
import { type InfraFault, infraFaultLine, type MergeOutcome } from './merge-infra-verdict.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'
import { hostHoldFacts } from './merge-train-hold-sweep.mts'
import { type NotedLanding, beginLanding } from './merge-train-noted-landing.mts'
import { markLandedIn, settleFailedNow } from './merge-train-settlement.mts'

/**
 * What factory `F` returns. Not `ReturnType`: check-merge-lock-no-child-wait.mts follows calls through these members in a
 * program without lib types, where `ReturnType` is unresolved.
 */
export type Made<F> = F extends (d: never) => infer R ? R : never

/** One batch member; `carry`: the synthetic `origin/<base>` member (origin's own landings riding first). */
export interface Member {
  readonly name: string
  readonly sha: string
  readonly carry?: boolean
}

/** The caller's own options object. A top-up replaces `priorities` / `opusReviewShas` on it: read them at use. */
export interface RawBatchOpts {
  readonly branches: readonly string[] | undefined
  priorities: Readonly<Record<string, unknown>> | undefined
  opusReviewShas: Readonly<Record<string, unknown>> | undefined
  readonly drumLeads: unknown
  readonly trainQueueFile: string | null | undefined
  readonly admissionQueueFile: string | null | undefined
}

/** `runBatch`'s resolved options. `pins` is the caller's own object: a top-up assigns into it. */
export interface BatchOpts {
  readonly repo: string
  readonly base: string
  readonly clearRedLock: boolean
  readonly clearRedLockIf: string | null
  readonly push: boolean
  readonly syncWarmFarm: boolean
  readonly dryRun: boolean
  readonly pins: Record<string, string>
  readonly stateDir: string
  readonly queueDir: string
  readonly queueFile: string
  readonly opusReview: boolean
  readonly integration: boolean
  readonly buildCache: BuildCache
}

export type LandingTiming = Made<typeof createLandingTiming>
/** One group's LANDING_TIMING record. */
export type PhaseMs = LandingTiming['shared']

interface RunRow {
  readonly branch: string
  readonly status: string
  readonly sha: string
  readonly elapsedMs: number
  readonly note: string
  readonly outcome: MergeOutcome['kind']
  readonly fault?: InfraFault
  readonly logPath?: string
  readonly mainRed?: MainRedFact
  readonly baseRedTests?: readonly string[]
}
type RowFields = [
  sha?: string,
  note?: string,
  logPath?: string,
  mainRed?: MainRedFact | null,
  baseRedTests?: readonly string[] | null,
]
export type SetRow = (name: string, status: string, ...rest: RowFields) => void
export type FaultRow = (
  group: readonly Member[],
  site: Parameters<typeof infraFaultLine>[0]['site'],
  f: InfraFault,
  detail: string,
  o?: {
    readonly status?: 'GATE_UNAVAILABLE' | 'FF_FAILED'
    readonly note?: string
    readonly logPath?: string
    readonly mainRed?: MainRedFact | null
    readonly namesHead?: boolean
  },
) => void

/** The R3-05 kernel review of one range (an injected reviewer may answer synchronously: every reader awaits it). */
export type KernelReview = (
  r: ReviewedTree & {
    readonly repo: string
    readonly base: string
    readonly branch: string
    /** Files the landing makes kernel (merge-batch-member-reviews.mts `kernelOnceLanded`). */
    readonly alsoKernel: readonly string[]
    /** Ends the review without a verdict (null: a solo re-check of the preflight runs to its end). */
    readonly stop: AbortSignal | null
  },
) => Promise<TrainKernelReview>

export const short = (sha: string) => (sha ? sha.slice(0, 8) : '-')

export interface RunState {
  /** The base the next group composes and lands on. */
  base: string
  /** Origin took a landing the local base could not follow (`landedBase`). */
  behind: boolean
  gateCalls: number
  landings: number
  /** LANDING_TIMING phases of the landing publisher.land() is publishing (sync: never interleaved) */
  publishing: PhaseMs
  hooks: HookOutcome
  postMerge: object | null
  /** Preflighted members; a top-up pushes into it. */
  candidates: Member[]
  /** Summary rows follow input order, not landing order; a top-up pushes into it. */
  readonly order: string[]
  readonly results: Map<string, RunRow>
  /** Members whose ticket `settleFailed` settled already: the summary marks their rows for the end of the batch. */
  readonly settledFailed: Set<string>
}
export type RunSummary = Made<Made<typeof createRunState>['summary']>

export function createRunState(d: {
  readonly rawOpts: RawBatchOpts
  readonly opts: BatchOpts
  readonly now: () => number
  /** Run start: every row's and the summary's `elapsedMs` count from it. */
  readonly t0: number
  readonly say: (line: string) => void
  readonly revParse: (repo: string, ref: string) => string
  readonly isAncestor: (repo: string, a: string, b: string) => boolean
  /** merge-batch-landing.mts `fastForward`. */
  readonly moveBase: typeof fastForward
}) {
  const { rawOpts, opts, now, t0, say, revParse, isAncestor, moveBase } = d
  const { repo } = opts
  const branchNames = [...new Set(rawOpts.branches || [])]
  const state: RunState = {
    base: '', // set once the start base resolves
    behind: false,
    gateCalls: 0,
    landings: 0,
    publishing: {},
    hooks: {},
    postMerge: null,
    candidates: [],
    order: branchNames, // summary rows follow input order, not landing order
    results: new Map(),
    settledFailed: new Set(),
  }
  // `logPath` (gate log of a failed row) lets kovo-dispatch --auto-repair summarize + classify the bounce;
  // `mainRed` (MAIN_RED_UNKNOWN) is the structured red-main fact of a non-red status (never read from `note`).
  // `outcome` (merge-infra-verdict.mts MergeOutcome kind): `infra_fault` rows come only from fault(), which logs the distinct
  // MERGE_INFRA_FAULT line; their `fault` (FaultKind) is settled by every consumer through merge-infra-verdict settleRow
  // (re-queued without spending an attempt, a repeating head fault bounded by RETRY_BUDGET). `baseRedTests` (GATE_FAILED):
  // the failing tests settleFail classed red on main; the refail set excludes them.
  const row =
    (outcome: MergeOutcome['kind'], fault: InfraFault | '' = ''): SetRow =>
    (name, status, sha = '', note = '', logPath = '', mainRed = null, baseRedTests = null) => {
      state.results.set(name, {
        branch: name,
        status,
        sha,
        elapsedMs: now() - t0,
        note,
        outcome,
        ...(fault ? { fault } : {}),
        ...(logPath ? { logPath } : {}),
        ...(mainRed ? { mainRed } : {}),
        ...(baseRedTests ? { baseRedTests } : {}),
      })
    }
  const setVerdict = row('violation')
  const set: SetRow = (name, status, ...rest) =>
    (['MERGED', 'WOULD_MERGE', 'NOOP'].includes(status) ? row('pass') : setVerdict)(
      name,
      status,
      ...rest,
    )
  /** Infra fault of `group` at `site`: one MERGE_INFRA_FAULT line, retry status rows (GATE_UNAVAILABLE / FF_FAILED).
   *  `namesHead: false` (a fault of other heads, e.g. earlier batch siblings): the row names no head, so settleRow
   *  re-queues it without charging this head's infra budget. */
  const fault: FaultRow = (
    group,
    site,
    f,
    detail,
    {
      status = 'GATE_UNAVAILABLE',
      note = detail,
      logPath = '',
      mainRed = null,
      namesHead = true,
    } = {},
  ) => {
    say(infraFaultLine({ site, branches: group.map(b => b.name), fault: f, detail }))
    for (const b of group)
      row('infra_fault', f)(b.name, status, namesHead ? b.sha : '', note, logPath, mainRed)
  }
  const liveness = publishLiveness(rawOpts)
  /** The landing whose tickets are noted as being landed (null: none; a landing is one synchronous publish). */
  let noted: NotedLanding | null = null
  /**
   * Last step before a publish: note `tickets` as being landed, so none changes until `endPublish`. The members whose
   * ticket changed mid-gate instead (merge-batch-live-tickets.mts): name -> why, nothing noted (null: the queue faulted).
   */
  const beginPublish = (tickets: readonly Member[]): ReadonlyMap<string, string> | null => {
    if (liveness.kind === 'none') return new Map()
    const { kind, file } = liveness
    const names = tickets.map(b => b.name)
    const holdFacts = hostHoldFacts(repo, process.env, now())
    try {
      const begun = beginLanding({
        file,
        heads: tickets.map(b => ({ branch: b.name, sha: b.sha })),
        from: ['queued', 'in_flight'],
        block: q => unpublishableTickets(kind, opts.pins, names, q, holdFacts),
        markLanded: markLandedIn,
      })
      if (begun.kind === 'blocked') return begun.blocked
      noted = begun.landing
      return new Map()
    } catch (err) {
      fault(
        tickets,
        'claim_reread',
        'setup',
        `queue claim re-read before publish failed: ${(err as Error)?.message ?? err}`,
      )
      return null
    }
  }
  /**
   * The publisher's `onLanded`: settle the tickets the moment their landing is final. A settle that fails never unwinds
   * the landing: the tickets stay noted, and whoever holds their claims settles them at the end of its cycle.
   */
  const settleLanded = ({ sha }: { readonly sha: string }) => {
    for (const [branch, why] of noted?.settle(sha) ?? [])
      say(`QUEUE_SETTLE_DEFERRED branch=${branch} landed=${sha} err=${JSON.stringify(why)}`)
    noted = null
  }
  /** After every publish: tickets that did not land stand as they did before it. */
  const endPublish = () => {
    const why = noted?.release() ?? null
    noted = null
    if (why !== null)
      say(`LANDING_NOTE_KEPT err=${JSON.stringify(why)} (ends with their next settle)`)
  }
  /**
   * `name`'s GATE_FAILED row is final while the rest of the batch still gates: settle its ticket now, so its repair need
   * not wait for the end of the run. That end settles it when this does not (no claim of this run, or a failed write).
   */
  const settleFailed = (name: string): void => {
    const row = state.results.get(name)
    if (liveness.kind !== 'claims' || opts.dryRun || row?.status !== 'GATE_FAILED') return
    try {
      const mainSha = revParse(repo, opts.base)
      if (!settleFailedNow(row, { file: liveness.file, mainSha })) return
      state.settledFailed.add(name)
      say(`QUEUE_SETTLED_FAILED branch=${name} sha=${row.sha} (its batch still runs)`)
    } catch (err) {
      const why = JSON.stringify((err as Error)?.message ?? String(err))
      say(`QUEUE_SETTLE_DEFERRED branch=${name} sha=${row.sha} err=${why}`)
    }
  }
  const settledMark = (n: string) =>
    state.settledFailed.has(n) ? { settledFailed: true as const } : {}
  const unresolved = (n: string) => ({
    branch: n,
    status: 'UNRESOLVED',
    sha: '',
    elapsedMs: now() - t0,
    note: 'internal: no verdict recorded',
  })
  const summary = () => ({
    base: opts.base,
    baseSha: revParse(repo, opts.base),
    dryRun: opts.dryRun,
    gateCalls: state.gateCalls,
    landings: state.landings,
    elapsedMs: now() - t0,
    results: state.order.map(n => ({
      ...(state.results.get(n) || unresolved(n)),
      ...settledMark(n),
    })),
    merged: state.order.filter(n =>
      ['MERGED', 'WOULD_MERGE'].includes(state.results.get(n)?.status ?? ''),
    ),
    failed: state.order.filter(n => state.results.get(n)?.status === 'GATE_FAILED'),
    ...(Object.keys(state.hooks).length ? { hooks: state.hooks } : {}),
    ...(state.postMerge ? { postMergeReview: state.postMerge } : {}),
  })
  /** <base> as landed. Origin may have taken a landing the local base could not follow (`behind`): the local base is
   *  caught up here, and until it is, the landing stands as the base (its stale local commit is nobody's push). */
  const landedBase = () => {
    const local = revParse(repo, opts.base)
    if (!state.behind || !isAncestor(repo, local, state.base)) return local
    state.behind = !moveBase(
      repo,
      opts.base,
      local,
      state.base,
      'catch up with origin',
      '',
      null,
      'follow',
    ).ok
    return state.base
  }
  return {
    state,
    set,
    fault,
    beginPublish,
    settleLanded,
    settleFailed,
    endPublish,
    summary,
    landedBase,
  }
}
