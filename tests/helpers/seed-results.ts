/** The two ways a test reads the result of a seed function. */
import assert from 'node:assert/strict'

type SeedRead<T, E> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E }

export function seedOk<T>(read: SeedRead<T, { readonly detail: string }>): T {
  assert.ok(read.ok, read.ok ? '' : read.error.detail)
  return read.value
}

export function seedDriftOf<E>(read: SeedRead<unknown, E>): E {
  assert.ok(!read.ok, 'expected a drift of the seed')
  return read.error
}
