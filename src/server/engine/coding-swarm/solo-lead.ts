/**
 * 1-slot micro-budget collapse of the Bitter-Lesson Coordinator engine (C43 W1, H1).
 *
 * When the run's `AdaptiveWorkerConcurrency` starts with exactly one slot, a Coordinator would be pure tax: there is no
 * second slot to dispatch onto. The engine then runs ONE warm Solo-Lead — a shared production coding worker briefed to
 * inspect, probe and prove the whole target itself (0% coordinator spend). Its turn boundaries are live ramp checks:
 * the moment `tryRamp()` unlocks slot 2+, `runSoloLead` returns `ramped` and the engine boots a Coordinator ONLINE with
 * the still-running Solo-Lead as its first active worker handle (it is never restarted or interrupted).
 *
 * F1: a wider start (`initialSlots >= 2`) boots the same warm whole-target lead on slot 1 at t=0 (`spawnWarmLead`)
 * alongside the Coordinator, so a worker probes while the Coordinator triages; the pool records its `spawned`
 * lifecycle on the `SwarmBoard` and the Coordinator's opening lists it as an active worker handle.
 *
 * C44: in both start modes the warm lead's brief opens with the live-wire-scout pass (`LIVE_WIRE_SCOUT_LINE`: one
 * universal `kovo.browser` + `kovo.fetchPageBundles` round whose frames / bundles land on the run-shared
 * `/kovo-shared/wire-index.jsonl` + `/kovo-shared/bundles/` plane), counted as `live_wire_scout.started`.
 */
import type { AdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import { renderSoloLeadBrief } from './coordinator-prompts.ts'
import { assertNever } from './seam-contracts.ts'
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

/** Spawn the warm whole-target lead on the pool's first slot; `false` when the pool refused it (run stopping). */
export function spawnWarmLead(o: Omit<SoloLeadOptions, 'signal'>): boolean {
  const spawned = o.pool.spawn(SOLO_LEAD_AREA, () => renderSoloLeadBrief(o.target))
  switch (spawned.kind) {
    case 'started':
    case 'queued':
      o.counter('solo_lead.started')
      o.counter('live_wire_scout.started')
      return true
    case 'refused':
      o.counter('solo_lead.refused')
      return false
    default:
      return assertNever(spawned, 'SwarmSpawnOutcome')
  }
}

/** Spawn the Solo-Lead and wait on pool events until it settles or a second slot unlocks. */
export async function runSoloLead(o: SoloLeadOptions): Promise<SoloLeadOutcome> {
  const { pool, signal, counter } = o
  if (!spawnWarmLead(o)) return { kind: 'aborted' }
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
