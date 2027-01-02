/**
 * What one OOB round's attestation can say (`layer: verify`): the attestation ADT, the carriers an attest awaits, and
 * the host reject codes and hints of a round whose drain did not complete or whose callbacks bound to no carrier.
 * `custody-session.ts` produces an attestation; `host-arms.ts` re-settles a rejected one.
 */
import { foldHostMarkers } from '../../../core/url/host-marker-path.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import { assertNever } from '../../../run-status.ts'
import type {
  OobCausalConfirmation,
  OobRoundCausalSettlement,
} from '../prove-causal-oob-producer.ts'
import type { ProveOobMint } from '../prove-host-ports.ts'
import type { CarrierUnplaced } from './causal-assembly.ts'
import { pathOnly } from './custody-snapshot.ts'
import type { OobRoundCapture, OobRoundDrain } from './round-drain.ts'

/** Host code: the registered drain window closed before the control watch the kernel needs (`inconclusive`). */
const OOB_DRAIN_WINDOW_SHORTFALL = 'oob_drain_window_shortfall'
/** The kernel's reason for a callback whose boundary only an external listener witnessed (escalatable). */
export const OOB_EXTERNAL_BLIND_WEBHOOK_ONLY = 'oob_external_blind_webhook_only'
/** The kernel's control-watch coverage reason. */
const OOB_CONTROL_WINDOW_TOO_SHORT = 'oob_control_window_too_short'

/**
 * Host reject code when the broker observed >= 1 callback the round could not bind to the kernel's probe carrier: a
 * causal `oob_no_connection_hit` with host-observed callbacks, or a kernel-confirmed callback the round snapshot does
 * not hold on the carrier. Outbound reachability was observed, so this must never read as a target refutation (`integrity`).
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
  OobRoundDrain<OobRoundCapture, unknown>,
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
        `The broker holds no custody over the probe token (${d.reason}).`,
      ]
    default:
      return assertNever(d, 'OobRoundDrain')
  }
}

/** The typed `[reasonCode, hint]` of a round with an address of ours somewhere in a body too deep to read by field. */
export const carrierUnplacedReject = ({
  fact,
  maxDepth,
}: CarrierUnplaced): readonly ['payload_leaf_depth_exceeded', string] => [
  'payload_leaf_depth_exceeded',
  `The JSON body of ${fact.method} ${normalizePathTemplate(foldHostMarkers(pathOnly(fact.pathAndQuery)))} (${fact.exchangeId}) holds a ` +
    `callback address of this round and nests deeper than the ${maxDepth} levels the host reads by field, so the host ` +
    'cannot say which field carried the address. Send the address in a less deeply nested body, or in the query. A ' +
    'deep document that holds no address may stay in the script.',
]

/** Host attestation of one OOB-rule round (an ADT: `none` = the receipt carries no OOB citation). */
export type ProveOobRoundAttestation =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'attested'
      readonly oobEventIds: readonly string[]
      /** The causal kernel's confirmation: the round's one verdict, relayed as is (no receipt rule re-judges it). */
      readonly confirmation: OobCausalConfirmation
    }
  | {
      readonly kind: 'rejected'
      readonly reasonCode: string
      readonly hint: string
      /** The host gate that refused the round, or the causal settlement the kernel rejected. */
      readonly witness: { readonly kind: 'host_gate' } | OobRoundCausalSettlement
    }
  /** The round-close drain did not complete (`oob_callback_base_unroutable`): the kernel never ran. */
  | { readonly kind: 'drain_rejected'; readonly witness: OobRoundDrainIncomplete }

/** An attestation that owns the round's verdict (`projector/oob-custody-settlement.ts` settles every arm of it). */
export type OobCustodyAttestation = Exclude<ProveOobRoundAttestation, { readonly kind: 'none' }>

export const NO_OOB_ATTESTATION: ProveOobRoundAttestation = Object.freeze({ kind: 'none' })

/**
 * What one attest awaits. `script`: every live carrier the script's own round sent. `minted`: only the carrier the
 * host just minted and replayed; the snapshot still reads every round token, so nothing already observed is lost.
 */
export type OobCarrierRung =
  | { readonly kind: 'script' }
  | { readonly kind: 'minted'; readonly mint: ProveOobMint }
