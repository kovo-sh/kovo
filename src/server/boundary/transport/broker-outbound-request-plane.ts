import {
  asScrubbedOutboundHeaders,
  type ScrubbedOutboundHeaders,
  singleHeaderValue,
  toLosslessHeaderList,
} from '../../core/http/header-planes.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { type NamedSecret, redactHeaders } from '../../redact.ts'
import {
  computeWireCredentialFingerprint,
  normalizeHeaders,
  type WireCredentialProvenance,
} from './broker-types.ts'
import { fingerprintLabelOf } from './broker-wire-credential-provenance.ts'

/**
 * The scrubbed outbound request plane of one exchange. The principal fingerprint is hashed from the PRE-redaction wire
 * headers (redaction would collapse every rotated token to one `[redacted]`); only its SHA-256 digest leaves. Beside a
 * wire credential the persona label is not hashed ({@link fingerprintLabelOf}). A header name the caller bag carries
 * twice (case variants) is folded by every map reader, so no fingerprint is attested.
 * The broker attests no routing (`never`): the engine adds the actor's vault routing attestation at fact time.
 */
export function scrubOutboundRequestPlane(input: {
  readonly outboundHeaders: HeaderBag
  readonly effectiveSecrets: readonly NamedSecret[]
  readonly injectedCsrfHeaderName: string | undefined
  readonly personaHandle: string | null
  readonly provenance: WireCredentialProvenance
}): ScrubbedOutboundHeaders<never> {
  const lines = toLosslessHeaderList(input.outboundHeaders ?? {})
  const folded = lines.some(([name]) => singleHeaderValue(lines, name).kind === 'duplicate')
  const { outboundHeaders: wire, injectedCsrfHeaderName: csrf, provenance } = input
  const credentialFingerprint = folded
    ? null
    : computeWireCredentialFingerprint(
        wire,
        fingerprintLabelOf(wire, input.personaHandle, provenance),
        provenance,
      )
  const headers = redactHeaders(normalizeHeaders(wire), input.effectiveSecrets)
  if (csrf && csrf in headers) headers[csrf] = '[redacted]'
  return asScrubbedOutboundHeaders({ headers, routingHeaders: {}, credentialFingerprint })
}
