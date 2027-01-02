/**
 * The round-close drain of one OOB round (`layer: verify`): the round's ONE callback-await / control-watch window
 * (`openOobDrainWindow`) and the drain itself (`drainOobRound`), which awaits a callback on the carriers a settlement
 * added, captures every round token in one atomic snapshot and settles from that snapshot alone.
 */
import { abortableDelay } from '../../../core/async/poll-until.ts'
import { isLoopbackLiteral } from '../../../core/ports/floor-and-load.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../../../run-safety-budgets.ts'
import type { ProveOobCallback, ProveOobCustodyPort, ProveOobMint } from '../prove-host-ports.ts'
import type { OobCustodyAbsence, OobTargetScope } from './custody-snapshot.ts'

/**
 * Wall-clock a settling OOB round waits for an async broker callback: the registered host OOB custody grace
 * ({@link OOB_CUSTODY_GRACE_DEFAULT_MS}, the kernel `oob_custody` fallback grace), so the host never drops a slow
 * callback the kernel would accept; the drain returns as soon as every carried live token has called back.
 */
export const PROVE_OOB_DRAIN_MS = OOB_CUSTODY_GRACE_DEFAULT_MS
/** This process's drain window: always `PROVE_OOB_DRAIN_MS` in production (only a test suite narrows it). */
let proveOobDrainWindowMs = PROVE_OOB_DRAIN_MS

/**
 * The callback-await window an OOB round settles under (`ms`, read on every round). `narrowForTests(drainMs)` is
 * test-only: it narrows THIS process's callback await so a loopback matrix suite's silent clean twin rejects after
 * `drainMs` instead of the full 15s, returning a `Disposable` that restores the previous window. It never narrows the
 * control watch (`OobDrainWindow.controlWatch`): that wait is the host-computed time the kernel still needs over
 * callbacks already observed, so a narrowed suite settles a slow callback leg exactly as production does. It can only narrow
 * (`0 < drainMs <= PROVE_OOB_DRAIN_MS`), never widen or disable the drain, and production never calls it; `node --test`
 * runs each test file in its own process, so a narrowed window cannot leak into another suite. The canonical full-15s
 * control stays `tests/seam-oob-custody-and-arena-listener.test.ts`.
 */
export const PROVE_OOB_DRAIN_WINDOW = Object.freeze({
  get ms(): number {
    return proveOobDrainWindowMs
  },
  narrowForTests(drainMs: number): Disposable {
    if (!Number.isSafeInteger(drainMs) || drainMs <= 0 || drainMs > PROVE_OOB_DRAIN_MS) {
      throw new RangeError(
        `OOB drain window can only narrow to (0, ${PROVE_OOB_DRAIN_MS}] ms, got ${drainMs}`,
      )
    }
    const previous = proveOobDrainWindowMs
    proveOobDrainWindowMs = drainMs
    return {
      [Symbol.dispose]: () => {
        proveOobDrainWindowMs = previous
      },
    }
  },
})
/** One settling round's OOB drain window (see `openOobDrainWindow`). */
export interface OobDrainWindow {
  /** The callback await: poll until every arm token called back, this deadline passes, or the signal aborts. */
  readonly bound: { readonly deadlineMs: number; readonly signal: AbortSignal }
  /**
   * The registered window (`PROVE_OOB_DRAIN_MS`, never narrowed) over every host-computed control-watch wait: the
   * kernel's latency coverage, a stored trigger's control silence, a drop-watch due instant.
   */
  readonly controlWatch: { readonly signal: AbortSignal; readonly remainingMs: () => number }
}
/**
 * One settling round's OOB drain window: one clock anchor (read once; every deadline and `remainingMs` read the same
 * clock) and one round signal shared by the callback await and every in-window control-watch wait: no settlement
 * re-derives its own deadline. Production awaits callbacks for the whole registered window; only a test's
 * `PROVE_OOB_DRAIN_WINDOW.narrowForTests` shortens the await, never the control watch.
 */
export function openOobDrainWindow(roundSignal: AbortSignal): OobDrainWindow {
  const anchorMs = Date.now()
  const controlSignal = AbortSignal.any([AbortSignal.timeout(PROVE_OOB_DRAIN_MS), roundSignal])
  const awaitMs = PROVE_OOB_DRAIN_WINDOW.ms
  const signal = AbortSignal.any([AbortSignal.timeout(awaitMs), controlSignal])
  const controlDeadlineMs = anchorMs + PROVE_OOB_DRAIN_MS
  return {
    bound: { deadlineMs: anchorMs + awaitMs, signal },
    controlWatch: { signal: controlSignal, remainingMs: () => controlDeadlineMs - Date.now() },
  }
}

/** What one atomic capture of the round must carry: the callbacks routability and the reject code read. */
export interface OobRoundCapture {
  /** Every callback the broker held on the round's tokens at the capture instant. */
  readonly callbacks: readonly ProveOobCallback[]
}

/**
 * A round-close drain outcome, as host facts: `lab_unrelayed` (a lab target with no egress relay), `unroutable` (every
 * arm's callback base is host-loopback, the probe's target origin is not, and the broker recorded no round callback
 * over the whole registered drain window),
 * `custody_missing` (no broker custody over the probe token), or `drained` (the closed watch, every round callback in
 * host receipt order, and the round's final settlement).
 */
export type OobRoundDrain<W extends OobRoundCapture, S> =
  | {
      readonly kind: 'lab_unrelayed'
      readonly bases: readonly string[]
      readonly probeOrigin: string
    }
  | {
      readonly kind: 'unroutable'
      readonly loopbackBases: readonly string[]
      readonly probeOrigin: string
    }
  | { readonly kind: 'custody_missing'; readonly reason: OobCustodyAbsence }
  | {
      readonly kind: 'drained'
      /** The one snapshot `callbacks` and `settled` were both read from. */
      readonly watch: W
      readonly callbacks: readonly ProveOobCallback[]
      readonly settled: S
      /** Control-watch ms the settlement still needed when the registered drain window closed (null: none). */
      readonly controlWatchShortfallMs: number | null
    }

/** One round snapshot, or why the broker holds no custody over the probe token. */
export type OobRoundCaptureRead<W extends OobRoundCapture> =
  | { readonly kind: 'captured'; readonly watch: W }
  | { readonly kind: 'custody_absent'; readonly reason: OobCustodyAbsence }

/** `protocol//host` of a minted URL (not `origin`: a non-special scheme such as `tcp://` has an opaque origin). */
const baseOf = (value: string): string | null => {
  if (!URL.canParse(value)) return null
  const u = new URL(value)
  return `${u.protocol}//${u.host}`
}
const hostnameOf = (origin: string): string | null =>
  URL.canParse(origin) ? new URL(origin).hostname : null

/** The arms' callback bases when EVERY one is host-loopback and the probe target origin is not, else null. */
function loopbackOnlyBases(
  armMints: readonly ProveOobMint[],
  probeOrigin: string,
): readonly string[] | null {
  const probeHost = hostnameOf(probeOrigin)
  if (probeHost === null || isLoopbackLiteral(probeHost) || armMints.length === 0) return null
  const bases = armMints.map(m => baseOf(m.value))
  const loopback = bases.filter(
    (b): b is string => b !== null && isLoopbackLiteral(new URL(b).hostname),
  )
  return loopback.length === bases.length ? [...new Set(loopback)] : null
}

/** Whether the probe hit a lab forwarder of a lab whose containers have no egress relay to the broker. */
const labUnrelayed = (scope: OobTargetScope, probeOrigin: string): boolean =>
  scope.kind === 'lab' && scope.relay === 'absent' && scope.origins.has(probeOrigin.toLowerCase())

const byReceiptOrder = (a: ProveOobCallback, b: ProveOobCallback): number =>
  a.receivedAtMs - b.receivedAtMs || (a.token < b.token ? -1 : a.token > b.token ? 1 : 0)

/**
 * Drain one OOB round at round close, in one fixed order:
 *   1. a lab target with no egress relay can never reach the broker: fail fast (`lab_unrelayed`), no wait;
 *   2. await a callback on each of `armMints`, inside the round's window;
 *   3. capture the round atomically. When every awaited callback base is host-loopback, the probe's target origin is
 *      not, AND the capture holds zero callbacks, the round is `unroutable`: the recorded callbacks are the
 *      reachability fact, so a host-local target addressed by LAN IP or `*.localhost` is always waited for first;
 *   4. settle from the capture; while the settlement needs control-watch time the window covers, wait exactly that
 *      long, then capture and settle again.
 * Callbacks are returned in host receipt order (receivedAtMs, then token), independent of broker poll order.
 */
export async function drainOobRound<W extends OobRoundCapture, S>(args: {
  readonly port: Extract<ProveOobCustodyPort, { kind: 'bound' }>
  /** The carriers this settlement awaits: drained until each token called back. */
  readonly armMints: readonly ProveOobMint[]
  /** The probe's host-recorded target origin. */
  readonly probeOrigin: string
  /** The round's registered drain window (`openOobDrainWindow`), opened at round close. */
  readonly drain: OobDrainWindow
  /** Snapshot the round. */
  readonly capture: () => OobRoundCaptureRead<W>
  /** Settle one snapshot; `pendingMs`: control-watch time a settlement still needs (null: its verdict stands). */
  readonly settle: {
    readonly run: (watch: W) => S
    readonly pendingMs: (settled: S) => number | null
  }
}): Promise<OobRoundDrain<W, S>> {
  const { port, drain } = args
  if (labUnrelayed(port.targetScope, args.probeOrigin)) {
    const bases = args.armMints.map(m => baseOf(m.value)).filter((b): b is string => b !== null)
    return { kind: 'lab_unrelayed', bases: [...new Set(bases)], probeOrigin: args.probeOrigin }
  }
  await port.drainOobEvents(
    args.armMints.map(m => m.token),
    drain.bound,
  )
  const loopback = loopbackOnlyBases(args.armMints, args.probeOrigin)
  const { controlWatch } = drain
  for (;;) {
    const read = args.capture()
    if (read.kind === 'custody_absent') return { kind: 'custody_missing', reason: read.reason }
    const { watch } = read
    if (loopback !== null && watch.callbacks.length === 0)
      return { kind: 'unroutable', loopbackBases: loopback, probeOrigin: args.probeOrigin }
    const settled = args.settle.run(watch)
    const waitMs = args.settle.pendingMs(settled)
    if (waitMs === null || waitMs > controlWatch.remainingMs() || controlWatch.signal.aborted) {
      // A settlement still needing control-watch time here was cut off by the registered window or the round's
      // signal, never by the target (a narrowed callback await never cuts it: the wait is over callbacks already seen).
      const callbacks = [...watch.callbacks].sort(byReceiptOrder)
      return { kind: 'drained', watch, callbacks, settled, controlWatchShortfallMs: waitMs }
    }
    await abortableDelay(waitMs, controlWatch.signal)
  }
}
