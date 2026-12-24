/**
 * Round-close OOB callback drain (`layer: verify`) for a two-arm OOB round, plus the one callback-admission rule over
 * the broker's lab egress preamble verdict and the run's host-attested OOB target scope.
 *
 * Drain at round close, in one fixed order: (1) routability: a lab target (the probe hit a host-loopback forwarder of
 * a lab this host booted) with no lab egress relay can never reach the broker, so the round fails fast
 * (`lab_unrelayed`, settled as `oob_callback_base_unroutable` without waiting out the drain window); (2) drain the
 * arm tokens until each calls back, inside the registered drain window; (3) close the collector watch; (4) re-read
 * EVERY round token AFTER the watch closed, so every callback up to it is drained. Only then, when every arm's live
 * callback base is a host-loopback literal, the probe's target origin is not, AND the broker recorded zero round
 * callbacks over the whole window, the round settles `unroutable` (`oob_callback_base_unroutable`). A hostname literal
 * never decides routability on its own: a host-local target addressed by LAN IP or `*.localhost` shares the broker's
 * loopback, so its async callback is always waited for (the broker's recorded callbacks are the reachability fact);
 * (5) settle the round and, while the settlement still needs
 * control-watch time the registered drain window covers (`controlWatch`, never narrowed with the callback await), wait
 * exactly that long and re-settle (the ONE in-window wait path).
 * Callbacks are returned in host receipt order (receivedAtMs, then token), independent of broker poll order.
 */
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveOobCallback, ProveOobCustodyPort, ProveOobMint } from './prove-host-ports.ts'
import type { OobDrainWindow } from './prove-oob-custody.ts'
import type { HostOobPeerAttestation } from './support/oob-custody-assembly.ts'

/**
 * Host topology of a run's OOB callback peers. `lab`: the run's target is a lab this host booted (`LabRunner`): its
 * host-loopback forwarder origins, the live ids of its app + worker sidecar containers (never the runner, browser or
 * lab proxy containers), and whether the lab egress sink relays container callbacks to the broker. `direct`: a remote
 * or host-local target with no host container attribution.
 */
export type OobTargetScope =
  | {
      readonly kind: 'lab'
      readonly origins: ReadonlySet<string>
      readonly targetContainers: () => ReadonlySet<string>
      readonly relay: 'bound' | 'absent'
    }
  | { readonly kind: 'direct' }

/** The scope of a run whose target is not a lab this host booted. */
export const OOB_DIRECT_TARGET: OobTargetScope = { kind: 'direct' }

/**
 * A round-close drain outcome, as host facts: `lab_unrelayed` (a lab target with no egress relay), `unroutable` (every
 * arm's callback base is host-loopback, the probe's target origin is not, and the broker recorded no round callback
 * over the whole registered drain window),
 * `custody_missing` (no broker custody over the probe token), or `drained` (the closed watch, every round callback in
 * host receipt order, and the round's final settlement).
 */
export type OobRoundDrain<W, S> =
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
  | { readonly kind: 'custody_missing' }
  | {
      readonly kind: 'drained'
      readonly watch: W
      readonly callbacks: readonly ProveOobCallback[]
      readonly settled: S
      /** Control-watch ms the settlement still needed when the registered drain window closed (null: none). */
      readonly controlWatchShortfallMs: number | null
    }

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

/** Wait only within the already-running OOB drain window (abortable); the broker keeps recording callbacks. */
export async function waitWithinDrain(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0 || signal.aborted) return
  await new Promise<void>(resolve => {
    const timer = setTimeout(done, ms)
    function done(): void {
      clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
    signal.addEventListener('abort', done, { once: true })
  })
}

/** Drain one two-arm OOB round at round close (see the module doc for the fixed order). */
export async function drainOobRound<W, S>(args: {
  readonly port: Extract<ProveOobCustodyPort, { kind: 'bound' }>
  /** The arms' own minted carriers: drained until each token called back. */
  readonly armMints: readonly ProveOobMint[]
  /** Every token the round minted: re-read after the watch closes. */
  readonly roundTokens: readonly string[]
  /** The probe's host-recorded target origin. */
  readonly probeOrigin: string
  /** The round's registered drain window (`openOobDrainWindow`), opened at round close. */
  readonly drain: OobDrainWindow
  /** Close the collector watch over the round (null: the broker holds no custody over the probe token). */
  readonly closeWatch: () => W | null
  /** Settle the drained round; `pendingMs`: control-watch time a settlement still needs (null: its verdict stands). */
  readonly settle: { readonly run: () => S; readonly pendingMs: (settled: S) => number | null }
}): Promise<OobRoundDrain<W, S>> {
  const { port, drain } = args
  const armTokens = args.armMints.map(m => m.token)
  if (labUnrelayed(port.targetScope, args.probeOrigin)) {
    const bases = args.armMints.map(m => baseOf(m.value)).filter((b): b is string => b !== null)
    return { kind: 'lab_unrelayed', bases: [...new Set(bases)], probeOrigin: args.probeOrigin }
  }
  await port.drainOobEvents(armTokens, drain.bound)
  const watch = args.closeWatch()
  if (watch === null) return { kind: 'custody_missing' }
  const callbacks = await port.drainOobEvents(args.roundTokens, drain.reread)
  // Routability is the broker's recorded-callback fact over the whole window, never the hostname literal alone.
  const loopback = loopbackOnlyBases(args.armMints, args.probeOrigin)
  if (loopback !== null && callbacks.length === 0)
    return { kind: 'unroutable', loopbackBases: loopback, probeOrigin: args.probeOrigin }
  let settled = args.settle.run()
  let waitMs = args.settle.pendingMs(settled)
  const { controlWatch } = drain
  while (waitMs !== null && waitMs <= controlWatch.remainingMs() && !controlWatch.signal.aborted) {
    await waitWithinDrain(waitMs, controlWatch.signal)
    settled = args.settle.run()
    waitMs = args.settle.pendingMs(settled)
  }
  // A settlement still needing control-watch time here was cut off by the registered drain window or the round's
  // signal, never by the target (a narrowed callback await never cuts it: the wait is over callbacks already seen).
  const sorted = [...callbacks].sort(byReceiptOrder)
  return { kind: 'drained', watch, callbacks: sorted, settled, controlWatchShortfallMs: waitMs }
}

/** Host code: the registered drain window closed before the control watch the kernel needs (`inconclusive`). */
const OOB_DRAIN_WINDOW_SHORTFALL = 'oob_drain_window_shortfall'
/** The kernel's control-watch coverage reason. */
const OOB_CONTROL_WINDOW_TOO_SHORT = 'oob_control_window_too_short'

/**
 * Host reject code when the broker observed >= 1 callback the round could not bind to the kernel's probe carrier: a
 * causal `oob_no_connection_hit` with host-observed callbacks, or a kernel-confirmed callback the carrier re-drain no
 * longer sees. Outbound reachability was observed, so this must never read as a target refutation (`integrity`).
 */
export const OOB_CALLBACK_UNATTRIBUTED = 'oob_callback_unattributed'
/** The causal `oob_callback` leaf's reason for a probe canary no connecting listener receipt carried. */
export const OOB_NO_CONNECTION_HIT = 'oob_no_connection_hit'

/**
 * The round's reject code after the drain: a no-hit refutes only with zero drained callbacks, and a kernel
 * `oob_control_window_too_short` refutes only when the drain left no control-watch shortfall (a host drain-window
 * cutoff settles as `oob_drain_window_shortfall`, retryable, never a refutation).
 */
export function oobRejectCodeOf(
  code: string,
  callbacks: number,
  shortfallMs: number | null,
): string {
  if (code === OOB_NO_CONNECTION_HIT && callbacks >= 1) return OOB_CALLBACK_UNATTRIBUTED
  return code === OOB_CONTROL_WINDOW_TOO_SHORT && shortfallMs !== null
    ? OOB_DRAIN_WINDOW_SHORTFALL
    : code
}

/** A round-close drain that did not complete: its host facts are the rejection's structured witness. */
export type OobRoundDrainIncomplete = Exclude<
  OobRoundDrain<unknown, unknown>,
  { readonly kind: 'drained' }
>

/** The typed `[reasonCode, hint]` of a round whose drain did not complete, rendered from the drain's host facts. */
export function oobRoundDrainReject(
  d: OobRoundDrainIncomplete,
): readonly ['oob_callback_base_unroutable' | 'oob_probe_custody_missing', string] {
  switch (d.kind) {
    case 'lab_unrelayed':
      return [
        'oob_callback_base_unroutable',
        `The probe's target origin ${d.probeOrigin} is a lab container behind a host-loopback forwarder, and this ` +
          `run binds no lab egress relay: the container cannot reach the callback base(s) ${d.bases.join(', ')}, ` +
          'so no callback can arrive. Configure the canary relay socket (KOVO_CANARY_RELAY_SOCKET), then re-run.',
      ]
    case 'unroutable':
      return [
        'oob_callback_base_unroutable',
        `The round's live callback base(s) ${d.loopbackBases.join(', ')} are host-loopback, but the probe's target ` +
          `origin ${d.probeOrigin} is not, and the broker recorded no round callback over the whole drain window: ` +
          'the target likely cannot reach the broker. ' +
          'Configure KOVO_CANARY_PUBLIC_URL to a base the target can reach, then re-run.',
      ]
    case 'custody_missing':
      return [
        'oob_probe_custody_missing',
        'The broker holds no custody over the probe token (never minted or never sent in this run).',
      ]
    default:
      return assertNever(d, 'OobRoundDrain')
  }
}

/**
 * Whether a live arm's callback stays HMAC-admitted under its lab egress preamble verdict and the run's target scope.
 * A `lab` target admits ONLY a preamble MAC-bound to THIS run from one of the lab's live target containers: a forged,
 * foreign-run, other-run, non-target-container (runner, browser, lab proxy) or missing preamble, or no verdict at all,
 * never admits (fail closed). A `direct` target (no host container attribution) keeps a preamble-less callback
 * admitted on the kernel token's own HMAC binding; a forged / foreign verdict never admits.
 */
export function peerAttestationAdmits(
  peer: HostOobPeerAttestation | undefined,
  runId: string,
  scope: OobTargetScope,
): boolean {
  switch (scope.kind) {
    case 'lab':
      return (
        peer?.kind === 'attested' &&
        peer.runId === runId &&
        scope.targetContainers().has(peer.containerId)
      )
    case 'direct':
      if (peer === undefined) return true
      return peer.kind === 'attested' ? peer.runId === runId : peer.reason === 'missing'
    default:
      return assertNever(scope, 'OobTargetScope')
  }
}
