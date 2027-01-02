import { createHmac, timingSafeEqual } from 'node:crypto'

const TOLERANCE_SECONDS = 300

/** Whether the `svix-signature` header (`v1,<base64> …`) belongs to this body: HMAC-SHA256 over `<id>.<seconds>.<body>`. */
export function svixSignatureHolds(
  secret: string,
  headers: Headers,
  body: Uint8Array,
  now: number,
): boolean {
  const id = headers.get('svix-id') ?? ''
  const time = headers.get('svix-timestamp') ?? ''
  if (id === '' || !/^\d+$/.test(time) || Math.abs(now / 1000 - Number(time)) > TOLERANCE_SECONDS)
    return false
  const key = Buffer.from(secret.replace(/^whsec_/, ''), 'base64')
  const expected = createHmac('sha256', key).update(`${id}.${time}.`).update(body).digest()
  return (headers.get('svix-signature') ?? '').split(' ').some(signature => {
    const [version, value] = signature.split(',')
    const given = version === 'v1' ? Buffer.from(value ?? '', 'base64') : Buffer.alloc(0)
    return given.length === expected.length && timingSafeEqual(given, expected)
  })
}
