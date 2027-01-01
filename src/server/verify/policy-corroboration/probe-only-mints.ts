/**
 * The host mints that only the probe sent. Such a value names its writer, so a later read that shows it shows the
 * probe's own write, whatever another write did before the probe was sent. Pure over the sealed facts: any doubt drops
 * the mint.
 */
import { REDACTED } from '../../../secret-redaction.ts'
import { observedCustodyText } from '../../core/http/body-observation.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { hostPartFields } from '../../kernel/support/host-part-fields.ts'
import type { DecodedRequest } from '../../protocol/operation-types.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import type { ReadWindow } from './readback-delta.ts'
import { isGrantOnWire } from './state-pollution.ts'
import {
  decodedRequestOf,
  EFFECT_MINT,
  namesNoObject,
  objectArgsOf,
  probeReachOf,
  requestTextOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

/** The request headers say it carried a body (no headers recorded: it may have). */
const declaresBody = ({ requestHeaders }: KisFact): boolean =>
  requestHeaders === undefined ||
  headerCI(requestHeaders, 'content-type') !== '' ||
  headerCI(requestHeaders, 'transfer-encoding') !== '' ||
  Number(headerCI(requestHeaders, 'content-length')) !== 0

/**
 * The multipart body the prover sent, recorded part by part as plain text. No protocol reads that record as arguments, yet
 * it holds every byte sent; a part that was only hashed, or is not declared text, leaves the whole body unread.
 */
const isTextPartRecord = ({ requestBody: body }: KisFact, decoded: DecodedRequest): boolean =>
  decoded.transport === 'rest' &&
  decoded.fidelity.kind === 'exact' &&
  typeof body === 'string' &&
  observedCustodyText(body) !== null &&
  hostPartFields(body) !== null

/** Everything a request sent, as folded text; `null`: some of it cannot be read. */
export function sentTextOf(f: KisFact): string | null {
  const decoded = decodedRequestOf(f)
  const args = objectArgsOf(f, decoded) ?? (isTextPartRecord(f, decoded) ? {} : null)
  if (args === null) return null
  const { requestBody: body } = f
  if (body === undefined || body === null || body === '') {
    if (!decoded.isReadOperation && declaresBody(f)) return null
  } else {
    const text = typeof body === 'string' ? body : JSON.stringify(body)
    // A masked value, or bytes that are no text (a compressed body), may hide the mint.
    if (text.includes(REDACTED) || text.includes('�')) return null
  }
  return `${requestTextOf(f)}\n${JSON.stringify(args).toLowerCase()}`
}

/**
 * The prober's own `attacker_mutation` mints (folded) that its probe sent and no other recorded request carries, but for one
 * that cannot have put it in the read `after`: refused, and sent once that read had ended (the host's own anonymous control
 * re-sends an upload whole, mint included).
 */
export function probeOnlyMintsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { after, precedes }: Pick<ReadWindow, 'after' | 'precedes'>,
): readonly string[] {
  const own = snapshot.canaries
    .filter(c => c.purpose === EFFECT_MINT && c.ownerPersona === probe.actorPersona)
    .map(c => c.value.trim().toLowerCase())
    .filter(mint => mint !== '' && requestTextOf(probe).includes(mint))
  if (own.length === 0) return []
  const isTooLate = (f: KisFact): boolean => !statusMayHaveLanded(f.status) && precedes(after, f)
  const others = snapshot.facts.filter(f => f !== probe && !isTooLate(f)).map(sentTextOf)
  return own.filter(mint => others.every(text => text !== null && !text.includes(mint)))
}

/** The served answer of `f` shows `mint` anywhere. */
export const showsMint = (f: KisFact, mint: string): boolean =>
  `${f.responseBody ?? ''}\n${JSON.stringify(f.responseJson) ?? ''}`.toLowerCase().includes(mint)

/**
 * A write that cannot have put the probe's own mint in a later read: served, and no share or grant (it may have opened
 * the probed object to the prober). An answer that is no clean `2xx` does not say what it granted.
 */
export const isPlainServedWrite = (w: KisFact): boolean =>
  outcomeIsOk(foldStatus(w.status)) && !isGrantOnWire(w)

const isUnderOrOver = (a: string, b: string): boolean =>
  a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)

/**
 * A write sent after the probe that cannot have released its mint into the later read `after`. The probe may only have
 * filed a pending edit which such a write then approves, so it must be plain and name nothing the probe or that read names
 * or was answered. One that names no object at all (`POST /publish`) may release anything.
 */
export function cannotReleaseMint(
  snapshot: KernelInputSnapshotV1,
  w: KisFact,
  probe: KisFact,
  after: KisFact,
): boolean {
  if (!isPlainServedWrite(w) || namesNoObject(w)) return false
  const named = probeReachOf(snapshot, w)
  return (
    [probe, after].every(f => !isUnderOrOver(f.path, w.path) && !named.object(f)) &&
    !probeReachOf(snapshot, probe).object(w)
  )
}
