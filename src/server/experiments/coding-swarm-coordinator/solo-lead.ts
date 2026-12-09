/**
 * 1-slot micro-budget collapse of the Bitter-Lesson Coordinator engine (C43 W1, H1).
 *
 * When the run's `AdaptiveWorkerConcurrency` starts with exactly one slot, a Coordinator would be pure tax: there is no
 * second slot to dispatch onto. The engine then runs ONE warm Solo-Lead — a shared production coding worker briefed to
 * inspect, probe and prove the whole target itself (0% coordinator spend). Its turn boundaries are live ramp checks:
 * the moment `tryRamp()` unlocks slot 2+, `runSoloLead` returns `ramped` and the engine boots a Coordinator ONLINE with
 * the still-running Solo-Lead as its first active worker handle (it is never restarted or interrupted).
 */
import type { AdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import { renderSoloLeadBrief } from './coordinator-prompts.ts'
import { assertNever } from '../../engine/coding-swarm/seam-contracts.ts'
import type { SwarmWorkerPool } from './swarm-worker-loop.ts'

/** Area label of the Solo-Lead worker (the whole authorized target). */
export const SOLO_LEAD_AREA = 'whole-target'

/** How the engine starts: one warm Solo-Lead (1 initial slot) or a Coordinator over `initialSlots` workers. */
export type SwarmStartMode =
  | { readonly kind: 'solo_lead' }
  | { readonly kind: 'coordinator'; readonly initialSlots: number }

export function resolveSwarmStartMode(concurrency: AdaptiveWorkerConcurrency): SwarmStartMode {
  const initialSlots = concurrency.initialConcurrency
  return initialSlots === 1 ? { kind: 'solo_lead' } : { kind: 'coordinator', initialSlots }
}

/** How the Solo-Lead phase ended. */
export type SoloLeadOutcome =
  /** The lead settled before any ramp: the run was a pure solo review. */
  | { readonly kind: 'completed' }
  /** Slot 2+ unlocked while the lead runs: boot the Coordinator with the lead still running as its first handle. */
  | { readonly kind: 'ramped' }
  /** The run stopped (budget, deadline, cancellation) or refused the spawn. */
  | { readonly kind: 'aborted' }

export interface SoloLeadOptions {
  readonly pool: SwarmWorkerPool
  readonly target: string
  readonly signal: AbortSignal
  readonly counter: (name: string, delta?: number) => void
}

/** Spawn the Solo-Lead and wait on pool events until it settles or a second slot unlocks. */
export async function runSoloLead(o: SoloLeadOptions): Promise<SoloLeadOutcome> {
  const { pool, signal, counter } = o
  const spawned = pool.spawn(SOLO_LEAD_AREA, () => renderSoloLeadBrief(o.target))
  switch (spawned.kind) {
    case 'started':
    case 'queued':
      break
    case 'refused':
      return { kind: 'aborted' }
    default:
      return assertNever(spawned, 'SwarmSpawnOutcome')
  }
  counter('solo_lead.started')
  for (;;) {
    const woke = await pool.wait(signal)
    if (signal.aborted) {
      await pool.drain()
      return { kind: 'aborted' }
    }
    if (pool.busy + pool.queued === 0) {
      counter('solo_lead.completed')
      return { kind: 'completed' }
    }
    if (woke.wokeOn.includes('slot_unlocked')) {
      counter('solo_lead.ramped_to_coordinator')
      return { kind: 'ramped' }
    }
  }
}
