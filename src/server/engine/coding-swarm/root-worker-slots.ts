/**
 * The Root's sub-worker slots by duty. Auditors are bounded by their own limit and the money left, never by host memory;
 * provers by money, realized burn and live memory. An operator-pinned total (`concurrencyTopology`) holds for both
 * together, and auditors leave a slot of it for a prover. Pure.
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
  const total = anyHost.ceilingChildren
  return {
    activeProvers,
    liveMaxProvers: Math.min(provers.maxChildren, Math.max(0, total - activeAuditors)),
    activeForkParents: f.activeForkParents,
    activeAuditors,
    maxAuditors: Math.min(
      f.auditorLimit,
      anyHost.maxChildren,
      Math.max(1, total - 1),
      Math.max(0, total - activeProvers),
    ),
    provers,
  }
}

/** What a run with auditors reports beside `active_children` / `max_children` (`''`: none runs). */
export const auditorSlotFacts = (s: LiveWorkerSlots): string =>
  s.activeAuditors === 0
    ? ''
    : ` active_auditors=${s.activeAuditors} max_auditors=${s.maxAuditors}` +
      ` active_provers=${s.activeProvers} max_provers=${s.liveMaxProvers}`

/** `max_children` as the Root reads it: running auditors take no prover slot, so its free slots are the free provers. */
export const maxChildrenOf = (s: LiveWorkerSlots): number => s.liveMaxProvers + s.activeAuditors
