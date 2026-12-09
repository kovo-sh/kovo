/**
 * C39-W2-A2 — the coding swarm's side of the host earned-completion barrier (`rt.coverage`, `HostCompletionGate`).
 *
 * A worker never decides on its own that it is done: a text-only reply yields to the host barrier, which either
 * hands it the next claimable work item (Tier 0 -> 1 -> 2 obligations, gating source modules, the unsaturated
 * black-box discovery frontier), parks it at `$0` until a sibling's progress mints new work (a confirmation's
 * `variant_sweep` / `impact_escalation` obligations wake every parked worker), or settles the run
 * (`coverage_converged` / `blocked_fixed_point`). A continuation is one appended user turn, so the session's
 * `messages[0..k]` prefix stays byte-identical (provider KV-cache reuse).
 */
import { resolveSwarmSessionBriefMaxBytes } from '../../core/budgets/run-safety-budgets-llm.ts'
import type {
  CompletionDirective,
  CoverageWorkItem,
} from '../../core/coverage/host-coverage-ledger.ts'
import {
  extractRouteFamily,
  type FamilyPriorityRanks,
  llmRankServedFirst,
} from '../../core/coverage/obligation-priority.ts'
import type {
  RuntimeCoveragePort,
  RuntimeSurfaceTemplate,
  RuntimeWireTemplate,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  buildAdvisorySurfaceMap,
  renderBackstopUntouchedSection,
  selectBackstopUntouchedFamilies,
} from './advisory-surface-map.ts'
import type { MinimalSwarmBoard } from './board.ts'

export type { CoverageWorkItem }

/** The hosted `rt.coverage` shape (ledger port + quiescence barrier), satisfied structurally without importing `app/`. */
export interface SwarmCoveragePort extends RuntimeCoveragePort {
  requestYieldOrComplete(workerId: string): CompletionDirective
  claimNextObligation(workerId: string): CoverageWorkItem | null
}

export type CoverageStopReason = 'coverage_converged' | 'blocked_fixed_point'

type CoverageAssignment =
  | { readonly kind: 'work'; readonly work: CoverageWorkItem }
  | { readonly kind: 'stop'; readonly reason: CoverageStopReason | 'aborted' }

type Counter = (name: string, delta?: number) => void

const hasBarrier = (port: RuntimeCoveragePort): port is SwarmCoveragePort =>
  'requestYieldOrComplete' in port &&
  typeof port.requestYieldOrComplete === 'function' &&
  'claimNextObligation' in port &&
  typeof port.claimNextObligation === 'function'

/**
 * `null` when the host tracks no coverage; a ledger bound WITHOUT the completion barrier is a host misconfiguration
 * (workers could never earn completion against it) and fails the run closed.
 */
export function resolveSwarmCoverage(
  port: RuntimeCoveragePort | undefined,
): SwarmCoveragePort | null {
  if (port === undefined) return null
  if (!hasBarrier(port)) {
    throw new Error('coding-swarm: rt.coverage is bound without its completion barrier')
  }
  return port
}

/** Resolve with the wake reason, or `'aborted'` once the run stops; the abort listener never outlives the park. */
function untilWokenOrAborted<T>(wake: Promise<T>, signal: AbortSignal): Promise<T | 'aborted'> {
  if (signal.aborted) return Promise.resolve('aborted')
  return new Promise(resolve => {
    const onAbort = () => resolve('aborted')
    signal.addEventListener('abort', onAbort, { once: true })
    void wake.then(reason => {
      signal.removeEventListener('abort', onAbort)
      resolve(reason)
    })
  })
}

/**
 * Two-phase barrier loop for one worker: `continue` returns the claimed work; `park_quiescent` waits (no LLM turn)
 * until new work, a terminal decision, disposal, or the run's abort; a terminal decision stops the worker.
 */
export async function awaitCoverageAssignment(
  port: SwarmCoveragePort,
  workerId: string,
  signal: AbortSignal,
  counter: Counter,
): Promise<CoverageAssignment> {
  for (;;) {
    if (signal.aborted) return { kind: 'stop', reason: 'aborted' }
    const directive = port.requestYieldOrComplete(workerId)
    counter('coverage.yield_evaluated')
    counter(`coverage.yield.${directive.decision}`)
    if (directive.decision === 'continue') return { kind: 'work', work: directive.work }
    if (directive.decision !== 'park_quiescent') return { kind: 'stop', reason: directive.decision }
    const woke = await untilWokenOrAborted(directive.wake, signal)
    counter(`coverage.wake.${woke}`)
    if (woke === 'aborted' || woke === 'disposed') return { kind: 'stop', reason: 'aborted' }
  }
}

type CoverageContinuation =
  | { readonly kind: 'stop'; readonly reason: CoverageStopReason | 'aborted' | 'finished' }
  | {
      readonly kind: 'work'
      readonly work: CoverageWorkItem
      /** The appended user turn (never a splice: `messages[0..k]` stays byte-identical). */
      readonly content: string
      readonly metadata: { readonly coverageWork: string }
    }

/**
 * A worker's text-only reply: without a host barrier the session ends (`finished`); with one, `rt.coverage` decides —
 * the next work item plus untouched high-ranked families from the Advisory Surface Map (non-idle backstop) become ONE
 * appended user turn, or the worker stops on the barrier's terminal reason.
 */
export async function yieldToCoverage(
  worker: {
    readonly coverage?: SwarmCoveragePort
    readonly workerId: string
    readonly signal: AbortSignal
    readonly board?: MinimalSwarmBoard
    readonly familyPriorityRanks?: FamilyPriorityRanks
    readonly wireTemplates?: readonly RuntimeWireTemplate[]
    readonly surfaceTemplates?: readonly RuntimeSurfaceTemplate[]
    readonly contextWindow?: number
  },
  counter: Counter,
): Promise<CoverageContinuation> {
  if (!worker.coverage) return { kind: 'stop', reason: 'finished' }
  const next = await awaitCoverageAssignment(
    worker.coverage,
    worker.workerId,
    worker.signal,
    counter,
  )
  if (next.kind === 'stop') return next
  const { work } = next
  const basePrompt = renderCoverageWork(work)
  const frontier = worker.coverage.frontier()
  if (
    work.kind === 'obligation' &&
    worker.familyPriorityRanks !== undefined &&
    llmRankServedFirst(
      work.obligation,
      [...frontier.pending, ...frontier.blocked],
      worker.familyPriorityRanks,
    )
  ) {
    counter('coverage.llm_rank_served_first')
  }
  const advisory = buildAdvisorySurfaceMap({
    frontier,
    ...(worker.wireTemplates ? { wireTemplates: worker.wireTemplates } : {}),
    ...(worker.surfaceTemplates ? { surfaceTemplates: worker.surfaceTemplates } : {}),
    ...(worker.familyPriorityRanks ? { familyPriorityRanks: worker.familyPriorityRanks } : {}),
    ...(worker.board ? { board: worker.board } : {}),
  })
  const untouched = selectBackstopUntouchedFamilies(advisory)
  let content = basePrompt
  if (untouched.length > 0) {
    const maxBytes =
      worker.contextWindow !== undefined
        ? Math.max(
            0,
            Math.floor(resolveSwarmSessionBriefMaxBytes(worker.contextWindow) * 0.5) -
              Buffer.byteLength(basePrompt, 'utf8'),
          )
        : undefined
    const steer = renderBackstopUntouchedSection(untouched, maxBytes)
    if (steer.length > 0) {
      content = `${basePrompt}\n\n${steer}`
      counter('coverage.backstop_nudge')
      counter('coverage.backstop_untouched_families', untouched.length)
    }
  }
  // Only the claimed obligation marks a family touched; a suggested-but-unprobed backstop family stays untouched for
  // sibling workers (the board records it once this worker actually probes it).
  if (work.kind === 'obligation') {
    worker.board?.touchFamily(
      worker.workerId,
      extractRouteFamily(work.obligation.pathTemplate, undefined),
    )
  }
  return {
    kind: 'work',
    work,
    content,
    metadata: { coverageWork: coverageWorkLabel(work) },
  }
}

/** Compact, whitespace-free lease label for a work item (transcript / board metadata). */
export function coverageWorkLabel(work: CoverageWorkItem): string {
  switch (work.kind) {
    case 'obligation': {
      const o = work.obligation
      return `obligation:${o.method}:${o.pathTemplate}@${o.actorRole}`.replace(/\s+/g, '_')
    }
    case 'source_module':
      return `module:${work.module.rel}`.replace(/\s+/g, '_')
    case 'discovery_frontier':
      return 'discovery:frontier'
  }
}

/** Starting focus / coverage anchor as one user turn (hint & coverage tracker, not a single-endpoint cage). */
export function renderCoverageWork(work: CoverageWorkItem): string {
  switch (work.kind) {
    case 'obligation': {
      const o = work.obligation
      const history = [
        `attempts so far: ${o.attempts}`,
        o.lastReasonCode !== null ? `last reason: ${o.lastReasonCode}` : '',
        o.handlerRef !== null ? `handler: ${o.handlerRef}` : '',
      ].filter(Boolean)
      return [
        `Coverage obligation (tier ${o.tier}, ${o.kind}): ${o.method} ${o.origin}${o.pathTemplate}`,
        `as persona '${o.actorRole}', oracle family '${o.oracleFamily}' (${history.join('; ')}).`,
        'Settle it with kovo-run --prove (the host records verdicts passively on exact signatures),',
        'or explore related auth/tenancy middleware and sibling handlers freely — this is a starting focus, not a lock-in.',
      ].join('\n')
    }
    case 'source_module':
      return [
        `Coverage obligation (tier ${work.module.tier}): inspect source module ${work.module.rel}`,
        "(read it with cat or sed -n 'A,Bp'; the host marks it inspected on read) and trace any related auth/tenancy handlers across the repo.",
      ].join('\n')
    case 'discovery_frontier': {
      const s = work.saturation
      return [
        `Coverage obligation: black-box discovery is not saturated (${s.distinctSpecies} species,`,
        `${s.singletons} singletons over ${s.observations} observations). Explore reachable pages and endpoints`,
        "with kovo-run <<'EOF' explore scripts and verify any defects with kovo-run --prove.",
      ].join('\n')
    }
  }
}
