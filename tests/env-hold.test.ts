import assert from 'node:assert/strict'
import { test } from 'node:test'
import { holdEnv } from './helpers/env-hold.ts'

const KEY = 'KOVO_ENV_HOLD_TEST_KEY'
const ABSENT = 'KOVO_ENV_HOLD_TEST_ABSENT'

test('overlapping holds release out of order and restore the exact prior env', () => {
  process.env[KEY] = 'prior'
  delete process.env[ABSENT]
  const a = holdEnv({ [KEY]: '1', [ABSENT]: 'x' })
  const b = holdEnv({ [KEY]: '1' })
  assert.equal(process.env[KEY], '1')
  a[Symbol.dispose]()
  assert.equal(process.env[KEY], '1', 'a live hold keeps the key held')
  assert.equal(
    Object.hasOwn(process.env, ABSENT),
    false,
    'a key held once is restored on its release',
  )
  a[Symbol.dispose]()
  assert.equal(process.env[KEY], '1', 'a second dispose of one handle is a no-op')
  b[Symbol.dispose]()
  assert.equal(process.env[KEY], 'prior')
  delete process.env[KEY]
})

test('a hold may delete a key; a conflicting live hold throws and leaves the env untouched', () => {
  process.env[KEY] = 'prior'
  const del = holdEnv({ [KEY]: undefined })
  assert.equal(Object.hasOwn(process.env, KEY), false)
  assert.throws(() => holdEnv({ [ABSENT]: 'x', [KEY]: '1' }), /is held as undefined/)
  assert.equal(Object.hasOwn(process.env, ABSENT), false)
  del[Symbol.dispose]()
  assert.equal(process.env[KEY], 'prior')
  delete process.env[KEY]
})

test('a hold reset underneath it (the warm driver swapping in the next file env) never pins a later restore', () => {
  delete process.env[KEY]
  const forgotten = holdEnv({ [KEY]: '1' })
  delete process.env[KEY] // the next file's env, installed in place
  process.env[KEY] = 'next-file'
  const fresh = holdEnv({ [KEY]: '1' })
  fresh[Symbol.dispose]()
  assert.equal(process.env[KEY], 'next-file', 'the fresh hold restores its own prior')
  forgotten[Symbol.dispose]()
  assert.equal(process.env[KEY], 'next-file', 'a stale handle releases nothing')
  delete process.env[KEY]
})
