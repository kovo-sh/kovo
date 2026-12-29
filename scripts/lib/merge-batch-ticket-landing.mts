/**
 * Per-ticket landing options for the merge train: every queue entry carries a typed `landing`
 * (`{ push, remoteGate, syncWarmFarm }`) written by its producer at enqueue (merge-train-land.mts from
 * merge-stream.sh's flags / KOVO_MERGE_NO_PUSH, the CLI `enqueue` with defaults). The consumer (merge-batch's
 * runQueuedBatch, whichever process runs it: a kicked one-shot sweep or a standing `--daemon`) applies the
 * claimed tickets' landing, never the waiter's environment.
 *
 * One consume cycle lands with ONE landing: the first claimed ticket fixes it, and claimed tickets with an
 * incompatible landing are released back to the queue for the next rolling cycle (logged LANDING_SPLIT). Once the
 * landing is fixed, every later claim of the cycle (speculative polls) is admitted at claim time (`admission`): an
 * incompatible ticket stays queued and a local cycle claims at most its ceiling, so a poll never claims a ticket only
 * to release it again (two queue writes and a consumer wake per poll for the whole gate).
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

/** Consumer-wide env opt-ins merge-batch folds into the cycle's `default` landing (consumed once, then deleted). */
export const MERGE_HOOK_ENV_KEYS: readonly string[] = Object.freeze([
  'KOVO_MERGE_AUTO_PUSH',
  'KOVO_MERGE_AUTO_SYNC_FARM',
])
/** Every consumer-wide landing switch (merge-batch reads KOVO_MERGE_NO_PUSH as the cycle kill switch). */
const CONSUMER_LANDING_ENV_KEYS: readonly string[] = ['KOVO_MERGE_NO_PUSH', ...MERGE_HOOK_ENV_KEYS]

/**
 * Whether one merge-batch run pushes: KOVO_MERGE_NO_PUSH=1 never does, an explicit `--push` / `--no-push` decides
 * next, and only a run told neither takes the KOVO_MERGE_AUTO_PUSH=1 opt-in.
 */
export function resolveBatchPush(
  flag: boolean | null | undefined,
  env: Record<string, string | undefined>,
): boolean {
  if (env.KOVO_MERGE_NO_PUSH === '1') return false
  return flag ?? env.KOVO_MERGE_AUTO_PUSH === '1'
}

/** Where the train gates: a pool node of the scheduler's choice, or this host. */
export type TrainRemoteGate = 'auto' | 'local'

/**
 * The placement and push flags of every merge-batch child the train spawns. A decided push is always spelled out: the
 * child inherits the environment, so an omitted `--push` would leave the decision to KOVO_MERGE_AUTO_PUSH there.
 */
export const batchLandingArgs = (o: {
  readonly remoteGate: TrainRemoteGate
  readonly push: boolean | null
}): readonly string[] => [
  '--remote-gate',
  o.remoteGate === 'local' ? 'off' : 'auto',
  ...(o.push === null ? [] : [o.push ? '--push' : '--no-push']),
]

/**
 * A waiter's env with every consumer-wide landing switch removed: the waiter's own landing rides its ticket, so the
 * consumer sweep it kicks must never inherit it (a waiter's KOVO_MERGE_NO_PUSH would unpush every ticket).
 */
export function withoutConsumerLandingEnv<E extends Record<string, string | undefined>>(env: E): E {
  const out = { ...env }
  for (const k of CONSUMER_LANDING_ENV_KEYS) delete out[k]
  return out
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
    /** Would one head claim take every waiting ticket (merge-train-queue.mjs)? Asked of this cycle's own tickets. */
    readonly fitsNextBatch: (o: Record<string, unknown>) => boolean
    readonly releaseClaims: (claims: readonly C[], o: Record<string, unknown>) => unknown
  }
}

/** Cycle-scoped landing: `claim` keeps the claims compatible with the cycle landing, `resolved` is its options. */
export function createCycleLanding(
  consumer: ConsumerLanding,
  log: (line: string) => void,
  /**
   * `localCeiling`: claim ceiling of a cycle that resolves to a local landing (remoteGate `off`). The consumer sizes
   * its claim from its own default placement before any ticket fixes the cycle landing; a local cycle keeps at
   * most this many claims and returns the rest to the queue (the next cycle claims them).
   */
  caps: { readonly localCeiling: number },
) {
  let cycle: TicketLanding | null = null
  const logged = new Set<string>() // run-scoped: one LANDING_SPLIT line per deferred branch@sha per cycle
  /** A fixed cycle landing that resolves local (remoteGate `off`) under a remote-capable consumer. */
  const localCycle = (l: TicketLanding) =>
    consumer.remoteGate !== 'off' && resolveLanding(l, consumer).remoteGate === 'off'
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
      let keep = claims.filter((_c, i) => keys[i] === key)
      const deferred = claims.filter((_c, i) => keys[i] !== key)
      if (localCycle(cycle) && keep.length > caps.localCeiling) {
        const over = keep.slice(caps.localCeiling)
        release(over)
        log(
          `LANDING_LOCAL_CAP cycle=${key} kept=${caps.localCeiling} returned=${over.map(c => c.branch).join(' ')}`,
        )
        keep = keep.slice(0, caps.localCeiling)
      }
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
    /**
     * dequeueReadyBatch options admitting only cycle-compatible tickets (none before the head claim fixes it). A
     * caller's own `admit` (a timing re-gate's exact-head filter) is ANDed in, never replaced.
     */
    admission(qo: Record<string, unknown>): Record<string, unknown> {
      if (!cycle) return {}
      const key = landingKey(cycle)
      const own = qo.admit
      if (own !== undefined && typeof own !== 'function')
        throw new Error(`dequeueReadyBatch admit must be a function (got ${typeof own})`)
      const admit = (e: { readonly landing?: unknown }) =>
        (own === undefined || own(e) === true) && landingKey(ticketLanding(e.landing)) === key
      if (!localCycle(cycle)) return { admit }
      const max =
        typeof qo.max === 'number' ? Math.min(qo.max, caps.localCeiling) : caps.localCeiling
      return { admit, max }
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
        landing.claim(queue.dequeueReadyBatch({ ...qo, ...landing.admission(qo) }), deferred =>
          queue.releaseClaims(deferred, qo),
        ),
      fitsNextBatch: (qo: Record<string, unknown>) =>
        queue.fitsNextBatch({ ...qo, ...landing.admission(qo) }),
    },
    runMergeBatch: (po: Record<string, unknown>, pd: Record<string, unknown>) =>
      runMergeBatch({ ...po, ...landing.resolved() }, pd),
  }
}
