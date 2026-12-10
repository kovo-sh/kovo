/**
 * C47-MWPI W2-S1: verify-window custody on the run's ONE `OriginQuiesceBarrier` (replaces the per-tenant custody
 * lease). A host-choreographed verify window (Plane-1 anomaly adjudication, `verify_finding`) holds an
 * `EXCLUSIVE_PROVE` lease on every origin it acts on — acquired in sorted origin order, so overlapping windows never
 * wait on each other in a cycle — and every hop it sends carries its origin's held `leaseToken` explicitly (re-entering
 * the hold; never ambient state). Every lease is released on success, throw, or abort, and each released window is
 * reported: a revoked lease, an uncertain epoch (a stalled drain retired foreign mutations), or a lease the torn-down
 * run already disposed makes the window uncertain, and an uncertain window fails settlement closed.
 */
import type { RequestBroker } from '../../boundary/transport/broker.ts'
import type { OriginQuiesceLeaseSnapshot } from '../../boundary/transport/origin-quiesce-barrier.ts'

/** The run barrier's exclusive verify lease port (bound over the run broker by `brokerVerifyQuiesceCustody`). */
export interface VerifyQuiesceCustody {
  /** Open an `EXCLUSIVE_PROVE` lease on `origin`, waiting until foreign in-flight mutations drain; its token. */
  acquire(origin: string, signal: AbortSignal | null): Promise<string>
  /** Close the lease window (dropping exclusivity); its final snapshot. */
  release(leaseToken: string): OriginQuiesceLeaseSnapshot
}

/** The held window a verify's hops read their explicit lease token from. */
export interface HeldVerifyWindow {
  /** The held lease of `origin`'s lane; `null` = not held by this window (the hop rides a broker per-hop lease). */
  leaseTokenFor(origin: string): string | null
}

/** One released origin lease of a verify window. */
export type VerifyWindowRelease =
  | {
      readonly kind: 'released'
      readonly origin: string
      readonly snapshot: OriginQuiesceLeaseSnapshot
    }
  | { readonly kind: 'release_failed'; readonly origin: string; readonly error: string }

export interface VerifyWindowOutcome<T> {
  readonly value: T
  readonly windows: readonly VerifyWindowRelease[]
}

/** Bind the custody port over the run broker; the lease worker is the hop's assignment, as the broker sees it. */
export function brokerVerifyQuiesceCustody(
  broker: Pick<RequestBroker, 'acquireQuiesceLease' | 'releaseQuiesceLease'>,
  runId: string,
  assignmentId: string,
): VerifyQuiesceCustody {
  return {
    acquire: (origin, signal) =>
      broker.acquireQuiesceLease({ runId, assignmentId, origin }, signal),
    release: leaseToken => broker.releaseQuiesceLease(runId, leaseToken),
  }
}

/** The lane key of an origin (`URL.origin`); a non-URL origin is returned trimmed (the barrier refuses it closed). */
function laneOf(origin: string): string {
  const raw = origin.trim()
  return URL.canParse(raw) ? new URL(raw).origin : raw
}

function releaseAll(
  custody: VerifyQuiesceCustody,
  held: ReadonlyArray<readonly [string, string]>,
): VerifyWindowRelease[] {
  return [...held].reverse().map(([origin, token]): VerifyWindowRelease => {
    try {
      return { kind: 'released', origin, snapshot: custody.release(token) }
    } catch (err) {
      return {
        kind: 'release_failed',
        origin,
        error: err instanceof Error ? err.message : String(err),
      }
    }
  })
}

/**
 * Run `fn` holding every origin of the window exclusively. An acquisition refusal (`wait_timeout` / `aborted` /
 * `barrier_disposed`) releases the leases already held and propagates (fail closed, nothing sent under a partial hold);
 * a throwing `fn` releases every lease and rethrows.
 */
export async function withVerifyQuiesceCustody<T>(
  custody: VerifyQuiesceCustody,
  origins: readonly string[],
  fn: (window: HeldVerifyWindow) => Promise<T>,
  signal: AbortSignal | null,
): Promise<VerifyWindowOutcome<T>> {
  const lanes = [...new Set(origins.map(laneOf).filter(o => o.length > 0))].sort()
  const held = new Map<string, string>()
  try {
    for (const origin of lanes) held.set(origin, await custody.acquire(origin, signal))
  } catch (err) {
    releaseAll(custody, [...held])
    throw err
  }
  const window: HeldVerifyWindow = { leaseTokenFor: origin => held.get(laneOf(origin)) ?? null }
  let value: T
  try {
    value = await fn(window)
  } catch (err) {
    releaseAll(custody, [...held])
    throw err
  }
  return { value, windows: releaseAll(custody, [...held]) }
}

/** A window whose proof cannot be attested quiesced: a revoked lease, an uncertain epoch, or a failed release. */
export function verifyWindowUncertain(windows: readonly VerifyWindowRelease[]): boolean {
  return windows.some(
    w => w.kind === 'release_failed' || w.snapshot.state === 'revoked' || w.snapshot.uncertainEpoch,
  )
}

/** Window telemetry of one released verify window (counts only; never secrets or tokens). */
export function verifyWindowTelemetry(windows: readonly VerifyWindowRelease[]): {
  readonly origins: number
  readonly foreignMutationsInWindow: number
  readonly lockWaitMs: number
  readonly uncertain: boolean
  readonly releaseFailures: number
} {
  let foreign = 0
  let wait = 0
  for (const w of windows) {
    if (w.kind !== 'released') continue
    foreign += w.snapshot.foreignMutationsInWindow
    wait += w.snapshot.lockWaitMs
  }
  return {
    origins: windows.length,
    foreignMutationsInWindow: foreign,
    lockWaitMs: Math.round(wait),
    uncertain: verifyWindowUncertain(windows),
    releaseFailures: windows.filter(w => w.kind === 'release_failed').length,
  }
}
