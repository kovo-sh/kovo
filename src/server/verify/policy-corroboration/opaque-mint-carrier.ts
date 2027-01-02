/**
 * A counterparty's host mint in a served body no codec reads: a proprietary export, an image, an archive with a binary
 * member. The host planted the value, so its exact bytes in a whole body the prober was served, or in a text member of the
 * archive that body is (ZIP / `.xlsx`, gzip, tar), attest whose data it is.
 *
 * Credited only where every one of these holds, else `null` (no claim either way):
 *   - the claim is an access-control one on state, and the probe a read: a defect, a sink or a cross-site claim never
 *     rests on whose data was served;
 *   - the broker kept the whole body ({@link CompleteBinaryBody}): a cut prefix is never argued as the body, nor is a part
 *     of an archive (a `206`, a `Content-Range`, a `Content-Length` other than the held byte count);
 *   - the mint belongs to another recorded principal, is long enough that random bytes do not spell it, and is held
 *     byte for byte (UTF-8, case-sensitive);
 *   - the request never sent it, raw or decoded: an echo is nobody's data.
 *
 * Pure over recorded host facts. The bytes and the mint stay here: a caller learns only that the body carries one.
 */
import type { MintCarrier } from '../../core/ports/sealed-effect-witness.ts'
import { singleHeader } from '../../core/http/rfc-transport-headers.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { archiveFormat, archiveMembers } from '../../kernel/wire-archive-leaves.ts'
import { foldStatus, isPlainOkStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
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

/** The shortest mint credited from a binary body: 128 bits, which no compressed or random body spells by chance. */
const OPAQUE_MINT_MIN_BYTES = 16

/** The answer states no part of a larger body: a plain `200` (never `206`), no `Content-Range`, at most one exact `Content-Length`. */
function isWholeAnswer({ status, responseHeaders }: KisFact, heldBytes: number): boolean {
  const range = singleHeader(responseHeaders, 'content-range')
  const length = singleHeader(responseHeaders, 'content-length')
  return (
    isPlainOkStatus(status) &&
    range.ok &&
    range.value === null &&
    length.ok &&
    (length.value === null || length.value === String(heldBytes))
  )
}

/** The binary body `probe` was served, when the broker kept it whole and non-empty. */
export function completeBinaryOf(probe: KisFact): CompleteBinaryBody | null {
  const { responseBinary, responseHeaders } = probe
  if (responseBinary === undefined || carriesBrokerCutMark(responseHeaders)) return null
  const { bodyBase64, truncated } = responseBinary
  if (truncated !== false || bodyBase64 === '') return null
  const bytes = Buffer.from(bodyBase64, 'base64')
  if (archiveFormat(bytes) !== null && !isWholeAnswer(probe, bytes.length)) return null
  return { bodyBase64, truncated }
}

/** The text members of an archive body; none for any other body, or an archive the codec does not read whole. */
function archiveTextsOf(bytes: Uint8Array): readonly string[] {
  const format = archiveFormat(bytes)
  if (format === null) return []
  const members = archiveMembers(bytes, format)
  return members.kind === 'members' ? members.texts.map(m => m.text) : []
}

/** The body as a carrier when its bytes, or a text member of the archive it is, hold one of `mints` exactly. */
export function opaqueCarrierOf(
  body: CompleteBinaryBody,
  mints: readonly string[],
): OpaqueMintCarrier | null {
  const bytes = Buffer.from(body.bodyBase64, 'base64')
  const credited = mints.filter(mint => mint.length >= OPAQUE_MINT_MIN_BYTES)
  if (credited.length === 0) return null
  const isHeld =
    credited.some(mint => bytes.includes(Buffer.from(mint, 'utf8'))) ||
    archiveTextsOf(bytes).some(text => credited.some(mint => text.includes(mint)))
  return isHeld ? { kind: 'opaque_bytes', byteLength: bytes.length } : null
}

/** The binary body `probe` was served, when it holds a counterparty's host mint its request never sent. */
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
