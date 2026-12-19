/**
 * Round-close OOB callback drain (`layer: verify`) for a two-arm OOB round, plus the one callback-admission rule over
 * the broker's lab egress preamble verdict.
 *
 * Drain at round close, in one fixed order: (1) routability: when every arm's live callback base is a host-loopback
 * literal and the probe's target origin is not, the target (a container or remote host) cannot reach the broker, so
 * the round fails fast (`unroutable`, settled as `oob_callback_base_unroutable`) instead of waiting out the drain
 * window. One zero-wait broker read runs first: a callback already recorded proves the base is routable, and that
 * evidence is never discarded; (2) drain the arm tokens until each calls back, inside the registered drain window; (3) close the
 * collector watch; (4) re-read EVERY round token AFTER the watch closed, so every callback up to it is drained.
 * Callbacks are returned in host receipt order (receivedAtMs, then token), independent of broker poll order.
 */
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveOobCallback, ProveOobCustodyPort, ProveOobMint } from './prove-host-ports.ts'
import type { OobDrainWindow } from './prove-oob-custody.ts'
import type { HostOobPeerAttestation } from './support/oob-custody-assembly.ts'

/**
 * A round-close drain outcome, as host facts: `unroutable` (every arm's callback base is host-loopback and the probe's
 * target origin is not, with no callback recorded), `custody_missing` (no broker custody over the probe token), or
 * `drained` (the closed watch + every round callback in host receipt order).
 */
type OobRoundDrain<W> =
  | {
      readonly kind: 'unroutable'
      readonly loopbackBases: readonly string[]
      readonly probeOrigin: string
    }
  | { readonly kind: 'custody_missing' }
  | { readonly kind: 'drained'; readonly watch: W; readonly callbacks: readonly ProveOobCallback[] }

/** `protocol//host` of a minted URL (not `origin`: a non-special scheme such as `tcp://` has an opaque origin). */
const baseOf = (value: string): string | null => {
  if (!URL.canParse(value)) return null
  const u = new URL(value)
  return `${u.protocol}//${u.host}`
}
const hostnameOf = (origin: string): string | null =>
  URL.canParse(origin) ? new URL(origin).hostname : null

/** The arms' host-loopback callback bases when NONE of them can route from a non-loopback probe target, else null. */
function unroutableBases(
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

const byReceiptOrder = (a: ProveOobCallback, b: ProveOobCallback): number =>
  a.receivedAtMs - b.receivedAtMs || (a.token < b.token ? -1 : a.token > b.token ? 1 : 0)

/** Drain one two-arm OOB round at round close (see the module doc for the fixed order). */
export async function drainOobRound<W>(args: {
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
}): Promise<OobRoundDrain<W>> {
  const { port, drain } = args
  const armTokens = args.armMints.map(m => m.token)
  const loopback = unroutableBases(args.armMints, args.probeOrigin)
  if (loopback !== null) {
    const recorded = await port.drainOobEvents(armTokens, drain.reread)
    if (recorded.length === 0)
      return { kind: 'unroutable', loopbackBases: loopback, probeOrigin: args.probeOrigin }
  }
  await port.drainOobEvents(armTokens, drain.bound)
  const watch = args.closeWatch()
  if (watch === null) return { kind: 'custody_missing' }
  const callbacks = await port.drainOobEvents(args.roundTokens, drain.reread)
  return { kind: 'drained', watch, callbacks: [...callbacks].sort(byReceiptOrder) }
}

/** A round-close drain that did not complete: its host facts are the rejection's structured witness. */
export type OobRoundDrainIncomplete = Exclude<OobRoundDrain<unknown>, { readonly kind: 'drained' }>

/** The typed `[reasonCode, hint]` of a round whose drain did not complete, rendered from the drain's host facts. */
export function oobRoundDrainReject(
  d: OobRoundDrainIncomplete,
): readonly ['oob_callback_base_unroutable' | 'oob_probe_custody_missing', string] {
  switch (d.kind) {
    case 'unroutable':
      return [
        'oob_callback_base_unroutable',
        `The round's live callback base(s) ${d.loopbackBases.join(', ')} are host-loopback, but the probe's target ` +
          `origin ${d.probeOrigin} is not: the target cannot reach the broker, so no callback can arrive. ` +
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
 * Whether a live arm's callback stays HMAC-admitted under its lab egress preamble verdict. A preamble MAC-bound to
 * THIS run admits. A `forged` preamble, a `foreign_run` one, or one attested to another run comes from a peer outside
 * this run's target containers and never admits (fail closed). No verdict / `missing` (a callback that never crossed
 * the lab egress sink: a host-local or remote target) stays admitted on the kernel token's own HMAC binding.
 */
export function peerAttestationAdmits(
  peer: HostOobPeerAttestation | undefined,
  runId: string,
): boolean {
  if (peer === undefined) return true
  return peer.kind === 'attested' ? peer.runId === runId : peer.reason === 'missing'
}
