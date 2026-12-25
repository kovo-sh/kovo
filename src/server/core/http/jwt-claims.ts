/** Unverified JWT claim reading: the one payload-segment decoder of auth and custody. */

/** The JSON object claims of a JWT's payload segment (base64url), or `null` when it is not a decodable object. */
export function decodeJwtClaims(jwt: string): Record<string, unknown> | null {
  const payloadSegment = jwt.split('.')[1]
  if (payloadSegment === undefined) return null
  try {
    const parsed: unknown = JSON.parse(Buffer.from(payloadSegment, 'base64url').toString('utf8'))
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}
