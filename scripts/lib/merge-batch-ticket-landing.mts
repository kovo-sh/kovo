/**
 * Per-ticket landing options for the merge train: every queue entry carries a typed `landing`
 * (`{ push, remoteGate, syncWarmFarm }`) written by its producer at enqueue (merge-train-land.mts from
 * merge-stream.sh's flags / KOVO_MERGE_NO_PUSH, the CLI `enqueue` with defaults). The consumer (merge-batch's
 * runQueuedBatch, whichever process runs it: a kicked one-shot sweep or a standing `--daemon`) applies the
 * claimed tickets' landing, never the waiter's environment.
 *
 * One consume cycle lands with ONE landing: the first claimed ticket fixes it, and claimed tickets with an
 * incompatible landing are released back to the queue for the next rolling cycle (logged LANDING_SPLIT).
 *
 * Resolution against the consumer's own defaults (`resolveLanding`):
 *   push          'push' -> true, 'no-push' -> false, 'default' -> the consumer default (origin exists, no
 *                 consumer-wide KOVO_MERGE_NO_PUSH; merge-batch keeps KOVO_MERGE_NO_PUSH=1 as a kill switch).
 *   remoteGate    'local' -> merge-batch `off`; 'auto' -> the consumer's placement (a consumer-wide `off` stays off).
 *   syncWarmFarm  ticket OR consumer opt-in.
 */

type LandingPush = 'default' | 'push' | 'no-push'
type LandingRemoteGate = 'auto' | 'local'
export interface TicketLanding {
  readonly push: LandingPush
  readonly remoteGate: LandingRemoteGate
  readonly syncWarmFarm: boolean
}

export const DEFAULT_LANDING: TicketLanding = Object.freeze({
  push: 'default',
  remoteGate: 'auto',
  syncWarmFarm: false,
})

const PUSH_MODES: ReadonlySet<unknown> = new Set(['default', 'push', 'no-push'])

/**
 * The ONE place an absent landing is interpreted: a legacy on-disk ticket (enqueued before tickets carried
 * `landing`) or a producer with no landing opt-ins lands with DEFAULT_LANDING. A malformed landing throws.
 */
export function ticketLanding(raw: unknown): TicketLanding {
  if (raw === undefined || raw === null) return DEFAULT_LANDING
  if (typeof raw !== 'object')
    throw new Error(`ticket landing must be an object (got ${typeof raw})`)
  const { push, remoteGate, syncWarmFarm } = raw as Record<string, unknown>
  if (!PUSH_MODES.has(push))
    throw new Error(
      `ticket landing.push must be default|push|no-push (got ${JSON.stringify(push)})`,
    )
  if (remoteGate !== 'auto' && remoteGate !== 'local')
    throw new Error(
      `ticket landing.remoteGate must be auto|local (got ${JSON.stringify(remoteGate)})`,
    )
  if (typeof syncWarmFarm !== 'boolean')
    throw new Error(
      `ticket landing.syncWarmFarm must be a boolean (got ${JSON.stringify(syncWarmFarm)})`,
    )
  return { push: push as LandingPush, remoteGate, syncWarmFarm }
}

const landingKey = (l: TicketLanding): string =>
  `push=${l.push},remote-gate=${l.remoteGate},sync-warm-farm=${l.syncWarmFarm}`

/** The consumer's own landing defaults (its CLI flags + env opt-ins, resolved once per consume cycle). */
interface ConsumerLanding {
  readonly push: boolean
  /** merge-batch placement: auto | force | off. */
  readonly remoteGate: string
  readonly syncWarmFarm: boolean
}

function resolveLanding(l: TicketLanding, consumer: ConsumerLanding): ConsumerLanding {
  return {
    push: l.push === 'default' ? consumer.push : l.push === 'push',
    remoteGate: l.remoteGate === 'local' ? 'off' : consumer.remoteGate,
    syncWarmFarm: l.syncWarmFarm || consumer.syncWarmFarm,
  }
}

interface LandingClaim {
  readonly branch: string
  readonly sha: string
  readonly landing: unknown
}
interface CycleIo<C extends LandingClaim> {
  readonly runMergeBatch: (
    opts: Record<string, unknown>,
    deps: Record<string, unknown>,
  ) => Promise<unknown>
  readonly queue: {
    readonly dequeueReadyBatch: (o: Record<string, unknown>) => C[]
    readonly releaseClaims: (claims: readonly C[], o: Record<string, unknown>) => unknown
  }
}

/** Cycle-scoped landing: `claim` keeps the claims compatible with the cycle landing, `resolved` is its options. */
export function createCycleLanding(consumer: ConsumerLanding, log: (line: string) => void) {
  let cycle: TicketLanding | null = null
  const logged = new Set<string>() // run-scoped: one LANDING_SPLIT line per deferred branch@sha per cycle
  return {
    claim<C extends LandingClaim>(claims: readonly C[], release: (deferred: C[]) => unknown): C[] {
      let keys: string[]
      try {
        keys = claims.map(c => landingKey(ticketLanding(c.landing)))
      } catch (err) {
        release([...claims]) // never leave a malformed ticket's batch claimed
        throw err
      }
      if (!claims.length) return []
      cycle ??= ticketLanding(claims[0].landing)
      const key = landingKey(cycle)
      const keep = claims.filter((_c, i) => keys[i] === key)
      const deferred = claims.filter((_c, i) => keys[i] !== key)
      if (!deferred.length) return keep
      release(deferred)
      const fresh = deferred.filter(c => !logged.has(`${c.branch}@${c.sha}`))
      for (const c of fresh) logged.add(`${c.branch}@${c.sha}`)
      if (fresh.length)
        log(
          `LANDING_SPLIT cycle=${key} deferred=${fresh
            .map(c => `${c.branch}(${keys[claims.indexOf(c)]})`)
            .join(' ')} (incompatible landing: next rolling cycle)`,
        )
      return keep
    },
    /** The cycle's resolved landing options; only valid once the head batch is claimed. */
    resolved(): ConsumerLanding {
      if (!cycle) throw new Error('cycle landing read before any ticket was claimed')
      return resolveLanding(cycle, consumer)
    },
  }
}

/** Wrap the speculative-train io: claims split by landing, and every head pass lands with the cycle landing. */
export function withCycleLanding<C extends LandingClaim, I extends CycleIo<C>>(
  io: I,
  landing: ReturnType<typeof createCycleLanding>,
): I {
  const { queue, runMergeBatch } = io
  return {
    ...io,
    queue: {
      ...queue,
      dequeueReadyBatch: (qo: Record<string, unknown>) =>
        landing.claim(queue.dequeueReadyBatch(qo), deferred => queue.releaseClaims(deferred, qo)),
    },
    runMergeBatch: (po: Record<string, unknown>, pd: Record<string, unknown>) =>
      runMergeBatch({ ...po, ...landing.resolved() }, pd),
  }
}
