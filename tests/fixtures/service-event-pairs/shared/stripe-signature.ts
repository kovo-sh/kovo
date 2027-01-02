import { createHmac, timingSafeEqual } from 'node:crypto'

const TOLERANCE_SECONDS = 300

/** Whether the `Stripe-Signature` header (`t=<seconds>,v1=<hex>,…`) belongs to this body: HMAC-SHA256 over `<t>.<body>`. */
export function stripeSignatureHolds(
  secret: string,
  headers: Headers,
  body: Uint8Array,
  now: number,
): boolean {
  const parts = (headers.get('stripe-signature') ?? '').split(',').map(part => part.split('='))
  const time = parts.find(([name]) => name === 't')?.[1] ?? ''
  if (!/^\d+$/.test(time) || Math.abs(now / 1000 - Number(time)) > TOLERANCE_SECONDS) return false
  const expected = createHmac('sha256', secret).update(`${time}.`).update(body).digest()
  return parts.some(([name, value]) => {
    const given = name === 'v1' ? Buffer.from(value ?? '', 'hex') : Buffer.alloc(0)
    return given.length === expected.length && timingSafeEqual(given, expected)
  })
}
