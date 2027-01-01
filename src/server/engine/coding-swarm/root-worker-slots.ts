/**
 * The Root's sub-worker slots: one live pool both duties share. It is as wide as the wider duty alone (provers: money,
 * realized burn and live memory; auditors: their own limit and money, never host memory), within the operator's width
 * (`concurrencyTopology`). Auditors leave one slot of it for a prover, and each that exits frees its slot. Pure.
 */
import type {
  LiveMaxSubWorkers,
  ResolvedMaxSubWorkers,
} from '../../core/budgets/run-safety-budgets-workload.ts'
import type { RootWakeSlots } from './root-wake-state.ts'

/** The slots right now. */
export interface LiveWorkerSlots extends RootWakeSlots {
  readonly activeAuditors: number
  readonly maxAuditors: number
  /** The width of the shared pool: running auditors and provers together. */
  readonly totalMaxChildren: number
  /** What sized `liveMaxProvers`. */
  readonly provers: LiveMaxSubWorkers
}

export interface WorkerSlotFacts {
  readonly activeChildren: number
  readonly activeAuditors: number
  readonly activeForkParents: ReadonlySet<string>
  /** `resolveMaxConcurrentAuditors`. */
  readonly auditorLimit: number
  readonly provers: LiveMaxSubWorkers
  /** The topology of a host with memory for any number of agents: what money and the operator's own width allow. */
  readonly anyHost: Pick<ResolvedMaxSubWorkers, 'maxChildren' | 'ceilingChildren'>
}

export function liveWorkerSlotsOf(f: WorkerSlotFacts): LiveWorkerSlots {
  const { activeAuditors, provers, anyHost } = f
  const activeProvers = f.activeChildren - activeAuditors
  const total = Math.min(
    anyHost.ceilingChildren,
    Math.max(provers.maxChildren, Math.min(f.auditorLimit, anyHost.maxChildren)),
  )
  return {
    activeProvers,
    liveMaxProvers: Math.min(provers.maxChildren, Math.max(0, total - activeAuditors)),
    activeForkParents: f.activeForkParents,
    activeAuditors,
    maxAuditors: Math.min(
      f.auditorLimit,
      Math.max(1, total - 1),
      Math.max(0, total - activeProvers),
    ),
    totalMaxChildren: total,
    provers,
  }
}

/** What a run with auditors reports beside `active_children` / `max_children` (`''`: none runs). */
export const auditorSlotFacts = (s: LiveWorkerSlots): string =>
  s.activeAuditors === 0
    ? ''
    : ` active_auditors=${s.activeAuditors} max_auditors=${s.maxAuditors}` +
      ` active_provers=${s.activeProvers} max_provers=${s.liveMaxProvers}`

/**
 * `max_children` as the Root reads it: what may run right now, never past the shared pool. While memory or burn holds
 * provers below the pool, it is narrower than `totalMaxChildren`: `idle_worker_slots` counts only slots a prover can take.
 */
export const maxChildrenOf = (s: LiveWorkerSlots): number =>
  Math.min(s.totalMaxChildren, s.liveMaxProvers + s.activeAuditors)
