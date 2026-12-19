/**
 * Self-churn mask document rebuild (@kernel): masking drops only the qualified churn leaves. A JSON member named
 * `__proto__` (an own property after `JSON.parse`) must survive the rebuild as an own property, so burst state under
 * it stays visible to the homogeneity check instead of vanishing (scalar / null) or re-parenting the object.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { maskSelfChurn, type ChurnArm } from '../src/server/kernel/support/anti-abuse-envelope.ts'

const rid = (i: number) => createHash('sha256').update(`rid-${i}`).digest('hex').slice(0, 32)
const arm = (extra: string, i: number): ChurnArm => ({
  doc: JSON.parse(`{"ok":false,"requestId":"${rid(i)}"${extra}}`),
  responseText: null,
  requestPlanes: [`{"email":"alice@example.test","password":"wrong-pass-${i}"}`],
})
const masked = (extras: readonly string[]) => {
  const arms = extras.map(arm)
  return maskSelfChurn(arms.slice(0, -1), arms[arms.length - 1]!, 8)
}
const n = 6

describe('maskSelfChurn keeps prototype-named members as own properties (@kernel)', () => {
  it('keeps a shifting scalar __proto__ member beside a masked request id', () => {
    const extras = Array.from(
      { length: n },
      (_, i) => `,"__proto__":"${i < 3 ? 'open' : 'locked'}"`,
    )
    const m = masked(extras)
    assert.deepEqual(m.paths, ['["requestId"]'])
    const values = m.burst.map(d => {
      assert.ok(Object.hasOwn(d as object, '__proto__'))
      assert.equal(Object.getPrototypeOf(d), Object.prototype)
      return Object.getOwnPropertyDescriptor(d, '__proto__')?.value
    })
    assert.deepEqual(values, ['open', 'open', 'open', 'locked', 'locked'])
  })
  it('keeps a null __proto__ member and a nested one, never re-parenting the rebuilt object', () => {
    const extras = Array.from(
      { length: n },
      () => `,"__proto__":null,"meta":{"__proto__":{"k":"v"}}`,
    )
    for (const d of masked(extras).burst) {
      assert.equal(Object.getPrototypeOf(d), Object.prototype)
      assert.equal(Object.getOwnPropertyDescriptor(d, '__proto__')?.value, null)
      const meta = (d as { meta: object }).meta
      assert.equal(Object.getPrototypeOf(meta), Object.prototype)
      assert.deepEqual(Object.getOwnPropertyDescriptor(meta, '__proto__')?.value, { k: 'v' })
    }
  })
})
