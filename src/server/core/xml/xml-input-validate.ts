/**
 * Pure admission check for a caller-supplied XML canary payload (differential `xxe_canary` probes).
 * Returns the denial reason, or `null` when the payload is admissible; the caller raises its own
 * transport-layer denial so error identity stays with the boundary layer.
 */
import { containsDestructivePayload } from '../../../replay-spec.ts'

const FORBIDDEN_XML_ENTITY_TARGET =
  /(?:file:\/\/|\/etc\/passwd|\/etc\/shadow|php:\/\/|expect:\/\/|gopher:\/\/|169\.254\.169\.254|metadata\.google\.internal)/i

export function xmlCanaryPayloadViolation(customPayload: string): string | null {
  if (
    containsDestructivePayload(customPayload) ||
    FORBIDDEN_XML_ENTITY_TARGET.test(customPayload)
  ) {
    return 'xxe_canary customPayload contains forbidden local-file, metadata, or destructive URI schemes.'
  }
  if (!customPayload.includes('{{canary_url}}') && !customPayload.includes('{{canary_dns_host}}')) {
    return 'xxe_canary customPayload must use {{canary_url}} or {{canary_dns_host}} CanaryBroker placeholders.'
  }
  return null
}
