/**
 * C47-MWPI W1-S1: the request broker's run-scoped origin quiesce seam. Every brokered H1/H2 hop enters the run's
 * {@link OriginQuiesceBarrier} lane for its origin before slot admission and leaves it when the wire lease is released:
 * with the caller's explicit `leaseToken` (re-entering an `EXCLUSIVE_PROVE` hold) on the lease's own origin, else on a
 * short per-hop lease (`PASSIVE_READ` for safe reads, `EXPLORE_MUTATION` for mutations). The hop's `originMutationEpoch`,
 * barrier wait and lease mode are stamped on the exchange.
 *
 * Lanes are keyed by (universe, origin): a lab fork hop, leased or not, enters the fork's own lane
 * ({@link quiesceLaneOf}), so a fork never waits on, nor blocks, the live target or a sibling fork.
 *
 * Also tallies the run's persona auth custody v2 outcomes (`broker.persona_auth.*` counters) from custody events.
 */
import { randomUUID } from 'node:crypto'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { isErr, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import {
  type LeaseGone,
  type NoOriginTurn,
  type OriginQuiesceBarrier,
  OriginQuiesceBarrierRegistry,
  OriginQuiesceError,
  releaseHopLease,
  type OriginQuiesceHoldDeadline,
  type OriginQuiesceLeaseSnapshot,
  type QuiesceHoldKind,
} from './origin-quiesce-barrier.ts'
import type { OriginQuiesceStamp } from './broker-types.ts'

/**
 * Worker identity of a hop on the barrier: the request's assignment (one worker = one assignment). A hop with no
 * assignment gets a unique per-hop owner, so two unassigned callers never coalesce onto one shared worker id (an
 * unassigned hop can therefore never re-enter another caller's lease: `lease_worker_mismatch`, fail closed).
 */
export const quiesceWorkerId = (scope: { readonly assignmentId?: string | undefined }): string =>
  scope.assignmentId?.trim() || `unassigned:${randomUUID()}`

/** What places one hop on a barrier lane. */
interface QuiesceLaneHop {
  readonly origin: string
  /** The lab fork the hop dials (`null`: the live target). */
  readonly forkDial: RuntimeForkDial | null
}

/**
 * The barrier lane of one hop. A fork hop's lane is its fork's own loopback forwarder origin (the socket its bytes
 * reach), the live target's is the origin itself; a fork serves only its canonical origin, so a hop elsewhere stays on
 * that origin's lane. A round holds its fork's lane too (`roundPlaneLanesOf`), so its leased hop re-enters its own hold;
 * a lease granted on any other lane is refused (`lease_origin_mismatch`).
 */
export const quiesceLaneOf = ({ origin, forkDial }: QuiesceLaneHop): string =>
  forkDial !== null && origin === forkDial.canonicalOrigin ? forkDial.loopbackOrigin : origin

export interface QuiesceHopInput extends QuiesceLaneHop {
  readonly runKey: string
  readonly workerId: string
  /** The caller's explicit lease (its own origin only); `null` = a short per-hop lease. */
  readonly leaseToken: string | null
  readonly mutating: boolean
  readonly signal: AbortSignal
}

/** One admitted hop: its stamp, and the idempotent release (called when the hop's wire lease is released). */
export interface QuiesceHopGrant {
  readonly stamp: OriginQuiesceStamp
  readonly release: () => void
  /** The hop runs on when its caller ends (`BrokerHttpRequest.askedBy`): {@link OriginQuiesceHop.outliveLease}. */
  readonly outliveLease: () => void
}

export class BrokerOriginQuiesce {
  readonly #runtime: HostRuntime
  readonly #registry: OriginQuiesceBarrierRegistry

  constructor(runtime: HostRuntime) {
    this.#runtime = runtime
    this.#registry = new OriginQuiesceBarrierRegistry(runtime)
  }

  /** The run's ONE barrier, for multi-origin burst entry (race / batch / WS) sharing these lanes. */
  forRun(runKey: string): OriginQuiesceBarrier {
    return this.#registry.forRun(runKey)
  }

  /** {@link acquireHoldLease} of a standard `exclusive_prove` hold (foreign reads still pass). */
  async acquireLease(input: {
    readonly runKey: string
    readonly origin: string
    readonly workerId: string
    readonly signal: AbortSignal | null
  }): Promise<string> {
    const answer = await this.acquireHoldLease({ ...input, hold: 'exclusive_prove' })
    return unwrapOrThrow(answer, why => new OriginQuiesceError(why))
  }

  /**
   * Open an exclusive `hold` lease on `origin`, waiting until foreign in-flight mutations drain; returns its token.
   * The owner is the caller's explicit, non-empty assignment id: a blank one is refused (no shared fallback owner).
   */
  async acquireHoldLease(input: {
    readonly runKey: string
    readonly origin: string
    readonly workerId: string
    readonly signal: AbortSignal | null
    readonly hold: QuiesceHoldKind
  }): Promise<Result<string, NoOriginTurn>> {
    const workerId = input.workerId.trim()
    if (workerId.length === 0)
      throw new Error('origin quiesce lease requires a non-empty assignmentId owner')
    const { origin, signal, hold } = input
    return this.#registry.forRun(input.runKey).acquireHoldLease({ origin, workerId, signal, hold })
  }

  snapshotLease(runKey: string, leaseToken: string): Result<OriginQuiesceLeaseSnapshot, LeaseGone> {
    return this.#registry.forRun(runKey).snapshotLease(leaseToken)
  }

  /** Whether a hop may still enter with `leaseToken` (`OriginQuiesceBarrier.hasLiveLease`). */
  hasLiveLease(runKey: string, leaseToken: string): boolean {
    return this.#registry.forRun(runKey).hasLiveLease(leaseToken)
  }

  /** Read-only revocation deadline of the lease's live exclusive hold (`OriginQuiesceBarrier.holdDeadlineMs`). */
  holdDeadlineMs(runKey: string, leaseToken: string): Result<OriginQuiesceHoldDeadline, LeaseGone> {
    return this.#registry.forRun(runKey).holdDeadlineMs(leaseToken)
  }

  /** Restart the revocation clock of the lease's live exclusive hold (`OriginQuiesceBarrier.renewHold`). */
  renewHold(runKey: string, leaseToken: string): Result<OriginQuiesceHoldDeadline, LeaseGone> {
    return this.#registry.forRun(runKey).renewHold(leaseToken)
  }

  /** Close the lease window (dropping exclusivity) and return its final snapshot. */
  releaseLease(runKey: string, leaseToken: string): Result<OriginQuiesceLeaseSnapshot, LeaseGone> {
    return this.#registry.forRun(runKey).releaseLease(leaseToken)
  }

  /** Enter one hop (honoring `signal` and the barrier's registered wait ceiling); `Err`: it must not leave. */
  async enterHop(input: QuiesceHopInput): Promise<Result<QuiesceHopGrant, NoOriginTurn>> {
    const barrier = this.#registry.forRun(input.runKey)
    const ownLease = input.leaseToken === null
    const lane = quiesceLaneOf(input)
    const leaseToken =
      input.leaseToken ?? barrier.openLease({ origin: lane, workerId: input.workerId })
    const startedAt = this.#runtime.monotonicNow()
    const entered = await barrier.enterHop({
      ...{ origin: lane, leaseToken, workerId: input.workerId, signal: input.signal },
      mode: input.mutating ? 'EXPLORE_MUTATION' : 'PASSIVE_READ',
    })
    if (isErr(entered)) {
      if (ownLease) releaseHopLease(barrier, leaseToken)
      return entered
    }
    const hop = entered.value
    const lease = barrier.snapshotLease(leaseToken)
    if (isErr(lease)) {
      hop.release()
      return lease
    }
    const stamp: OriginQuiesceStamp = {
      leaseMode: lease.value.holdsExclusive ? 'exclusive' : 'shared',
      originMutationEpoch: hop.epoch,
      lockWaitMs: Math.max(0, Math.round(this.#runtime.monotonicNow() - startedAt)),
    }
    let released = false
    const release = (): void => {
      if (released) return
      released = true
      hop.release()
      if (ownLease) releaseHopLease(barrier, leaseToken)
    }
    return ok({ stamp, release, outliveLease: () => hop.outliveLease() })
  }

  disposeRun(runKey: string): void {
    this.#registry.disposeRun(runKey)
  }
}

/** Per-run persona auth custody v2 counters (`broker.persona_auth.<name>`). */
export interface PersonaAuthCounters {
  stale_gen_retried: number
  single_session_detected: number
  cookie_escrow_adopted: number
  fork_epoch_login_latched: number
}

const noPersonaAuthEvents = (): PersonaAuthCounters => ({
  stale_gen_retried: 0,
  single_session_detected: 0,
  cookie_escrow_adopted: 0,
  fork_epoch_login_latched: 0,
})

/** The counter a custody event advances (`null` = none). */
function counterOfCustodyEvent(
  kind: string,
  detail: Record<string, unknown>,
): keyof PersonaAuthCounters | null {
  switch (kind) {
    case 'broker.persona_auth.stale_generation_retry':
      return 'stale_gen_retried'
    case 'broker.persona_session_concurrency_classified':
      return detail.mode === 'single_session' ? 'single_session_detected' : null
    case 'broker.persona_auth.cookie_escrow_adopted':
      return 'cookie_escrow_adopted'
    case 'broker.persona_auth.fork_epoch_login_latched':
      return 'fork_epoch_login_latched'
    default:
      return null
  }
}

/** Run-keyed tally of custody outcomes, fed by the broker's custody host events and released on `disposeRun`. */
export class PersonaAuthTally {
  readonly #byRun = new Map<string, PersonaAuthCounters>()

  noteCustodyEvent(runKey: string, kind: string, detail: Record<string, unknown>): void {
    const counter = counterOfCustodyEvent(kind, detail)
    if (counter === null) return
    let counters = this.#byRun.get(runKey)
    if (!counters) {
      counters = noPersonaAuthEvents()
      this.#byRun.set(runKey, counters)
    }
    counters[counter] += 1
  }

  counters(runKey: string): Readonly<PersonaAuthCounters> {
    return { ...(this.#byRun.get(runKey) ?? noPersonaAuthEvents()) }
  }

  disposeRun(runKey: string): void {
    this.#byRun.delete(runKey)
  }
}
