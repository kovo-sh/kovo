/**
 * A counterparty's host mint in a served body no codec reads: a proprietary export, an image, an archive with a binary
 * member. The host planted the value, so its exact bytes in a whole body the prober was served attest whose data it is.
 *
 * Credited only where every one of these holds, else `null` (no claim either way):
 *   - the claim is an access-control one on state, and the probe a read: a defect, a sink or a cross-site claim never
 *     rests on whose data was served;
 *   - the broker kept the whole body ({@link CompleteBinaryBody}): a cut prefix is never argued as the body;
 *   - the mint belongs to another recorded principal, is long enough that random bytes do not spell it, and is held
 *     byte for byte (UTF-8, case-sensitive);
 *   - the request never sent it, raw or decoded: an echo is nobody's data.
 *
 * Pure over recorded host facts. The bytes and the mint stay here: a caller learns only that the body carries one.
 */
import type { MintCarrier } from '../../core/ports/sealed-effect-witness.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import { mintsOf } from './wire-prior-run.ts'
import { decodedRequestOf, requestTextOf } from './wire-request.ts'

/** A binary body the broker kept whole: a truncated one is not assignable. */
export interface CompleteBinaryBody {
  readonly bodyBase64: string
  readonly truncated: false
}

export type OpaqueMintCarrier = Extract<MintCarrier, { readonly kind: 'opaque_bytes' }>

/** The shortest mint credited from raw bytes: 128 bits, which no compressed or random body spells by chance. */
const OPAQUE_MINT_MIN_BYTES = 16

function completeBinaryOf({ responseBinary, responseHeaders }: KisFact): CompleteBinaryBody | null {
  if (responseBinary === undefined || carriesBrokerCutMark(responseHeaders)) return null
  const { bodyBase64, truncated } = responseBinary
  return truncated === false && bodyBase64 !== '' ? { bodyBase64, truncated } : null
}

/** The body as a carrier when it holds one of `mints` byte for byte. */
export function opaqueCarrierOf(
  body: CompleteBinaryBody,
  mints: readonly string[],
): OpaqueMintCarrier | null {
  const bytes = Buffer.from(body.bodyBase64, 'base64')
  const isHeld = mints.some(
    mint => mint.length >= OPAQUE_MINT_MIN_BYTES && bytes.includes(Buffer.from(mint, 'utf8')),
  )
  return isHeld ? { kind: 'opaque_bytes', byteLength: bytes.length } : null
}

/** The raw bytes `probe` was served, when they hold a counterparty's host mint its request never sent. */
export function opaqueMintCarrierOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): OpaqueMintCarrier | null {
  const oracle = kisOracleIdentityOf(snapshot)
  if (factScopeOf(oracle) !== 'access_control' || routeEffectPlaneOf(oracle) !== 'state')
    return null
  if (!outcomeIsOk(foldStatus(probe.status)) || !decodedRequestOf(probe).isReadOperation)
    return null
  const body = completeBinaryOf(probe)
  if (body === null) return null
  const request = requestTextOf(probe)
  const mints = [...mintsOf(snapshot, probe)].flatMap(([mint, custody]) =>
    custody === 'counterparty' && !request.includes(mint.toLowerCase()) ? [mint] : [],
  )
  return opaqueCarrierOf(body, mints)
}
