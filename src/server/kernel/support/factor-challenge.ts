/** How a refusal says that a second factor is required (`layer: kernel` k2; pure, sync, zero-I/O). */
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { isMaskedWireValue } from './request-credentials.ts'

/**
 * The value with which a refusal asks for the factor `carrier`: a response header of the carrier's own name
 * (`X-OTP: required` for the header X-OTP, `otp: required` for the field otp). `null`: it asks for none. A masked value
 * and a header that the `accepted` answer carries too ask for nothing.
 */
export function namedChallengeOf(
  refusal: HeaderBag,
  accepted: HeaderBag,
  carrier: string,
): string | null {
  const challenge = headerCI(refusal, carrier)
  if (challenge === '' || isMaskedWireValue(challenge)) return null
  const lower = carrier.toLowerCase()
  const isStamped = Object.keys(accepted ?? {}).some(k => k.trim().toLowerCase() === lower)
  return isStamped ? null : challenge
}
