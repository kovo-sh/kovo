/**
 * Self-churn mask numeral reading (@kernel): a burst leaf whose every alphanumeric run is decimal digits reads as a
 * quantity (an attempt counter, a lockout timer), so it is never masked as opaque per-response churn, even when no
 * byte decoder (base64 / base64url / hex) reads it as printable text. An opaque hex request id still masks.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { maskSelfChurn, type ChurnArm } from '../src/server/kernel/support/anti-abuse-envelope.ts'

const arm = (value: string, i: number): ChurnArm => ({
  doc: { ok: false, error: 'UNAUTHORIZED', remaining: value },
  responseText: null,
  requestPlanes: [
    `{"email":"alice@example.test","password":"wrong-pass-${String.fromCharCode(97 + i)}"}`,
  ],
})
const maskedPaths = (values: readonly string[]): readonly string[] => {
  const arms = values.map(arm)
  return maskSelfChurn(arms.slice(0, -1), arms[arms.length - 1]!, 8).paths
}
const countdown = (from: number, n: number, fmt: (v: number) => string): string[] =>
  Array.from({ length: n }, (_, i) => fmt(from - i))
const pad = (w: number) => (v: number) => String(v).padStart(w, '0')
const clock = (s: number) => `${pad(2)(Math.floor(s / 60))}:${pad(2)(s % 60)}`

describe('maskSelfChurn never masks a decimal numeral leaf (@kernel)', () => {
  it('keeps an equal-width 3-digit counter crossing a hundred boundary shifted', () => {
    assert.deepEqual(maskedPaths(countdown(107, 16, pad(3))), [])
  })
  it('keeps a 2-digit counter above the hex-printable band shifted', () => {
    assert.deepEqual(maskedPaths(countdown(95, 16, pad(2))), [])
  })
  it('keeps an mm:ss lockout timer crossing a ten-minute boundary shifted', () => {
    assert.deepEqual(maskedPaths(countdown(607, 16, clock)), [])
  })
  it('still masks an opaque hex request id that churns on every response', () => {
    const ids = countdown(16, 16, v =>
      createHash('sha256').update(`rid-${v}`).digest('hex').slice(0, 32),
    )
    assert.deepEqual(maskedPaths(ids), ['["remaining"]'])
  })
})
