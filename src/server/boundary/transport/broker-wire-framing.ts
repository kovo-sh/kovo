/**
 * L9-05 K1 (§8.5): the framing plane of one brokered hop, minted before redaction. Each body-framing, initiator-context
 * or anti-forgery header the transport sent is recorded as its lower-cased name and the run-scoped HMAC of its value,
 * never the value. `recorded` with no lines means "none sent"; a repeated name is ambiguous and reads `unattested`.
 */
import { ANTI_FORGERY_HEADER_NAMES } from '../../core/http/credential-headers.ts'
import {
  freezeWireFraming,
  type WireFraming,
  type WireFramingLine,
} from '../../core/ports/session-custody-port.ts'
import type { LowerCaseHeaders } from '../egress/wire-header-value.ts'
import type { HopWireAuthInput } from './broker-arm-identity.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import {
  canonicalizeUniqueHeaders,
  fillHeaderProfileGaps,
  TransportConfigError,
} from './transport-config.ts'
import type { BrokerWireAuthCustody } from './wire-auth-atoms.ts'

const isFramingName = (lower: string): boolean =>
  lower === 'content-type' ||
  lower === 'origin' ||
  lower === 'referer' ||
  lower.startsWith('sec-fetch-') ||
  ANTI_FORGERY_HEADER_NAMES.includes(lower)

/** The caller's own bag is read before any fold: two spellings of one framing name are a repeated carrier. */
function callerRepeatsFramingName(req: Pick<BrokerHttpRequest, 'headers'>): boolean {
  const names = Object.keys(req.headers ?? {})
    .map(k => k.trim().toLowerCase())
    .filter(isFramingName)
  return new Set(names).size !== names.length
}

/** The framing lines of the hop's final header section (outbound headers after the header profile's gap fill). */
export function projectWireFraming(
  custody: BrokerWireAuthCustody,
  runKey: string,
  hop: HopWireAuthInput,
  req: Pick<BrokerHttpRequest, 'headers'>,
): Readonly<WireFraming> {
  const repeated = (): Readonly<WireFraming> =>
    freezeWireFraming({ kind: 'unattested', reason: 'duplicate_carrier' })
  if (callerRepeatsFramingName(req)) return repeated()
  let section: LowerCaseHeaders
  try {
    section = canonicalizeUniqueHeaders(hop.s.outboundHeaders, 'wire framing plane')
  } catch (err) {
    if (err instanceof TransportConfigError) return repeated()
    throw err
  }
  fillHeaderProfileGaps(section, hop.headerProfile)
  const lines = Object.entries(section).flatMap(([name, value]): WireFramingLine[] =>
    isFramingName(name) ? [{ name, valueHmac: custody.bind(runKey, value.trim()) }] : [],
  )
  return freezeWireFraming({ kind: 'recorded', lines })
}
