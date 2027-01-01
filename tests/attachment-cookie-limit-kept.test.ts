/**
 * A rule that limits which cookies an origin receives keeps its limit when none of its names is a valid cookie name:
 * it then allows no cookie. It never turns into a rule without a limit.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  frameForSessionOrigin,
  normalizePersonaBundle,
} from '../src/server/boundary/custody/vault-bundle.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'

const ORIGIN = requireCanonicalOrigin('https://app.example.com')

function sentCookies(limit?: unknown): string[] {
  const bundle = normalizePersonaBundle({
    v: 2,
    cookies: ['sid', 'admin_sid'].map(name => ({
      name,
      value: 'v',
      domain: 'app.example.com',
      path: '/',
    })),
    attachments: [{ origin: ORIGIN, ...(limit === undefined ? {} : { cookies: limit }) }],
  })
  const session = { bundle } as unknown as MintedPersonaSession
  return (frameForSessionOrigin(session, [ORIGIN], ORIGIN)?.cookies ?? []).map(c => c.name).sort()
}

test('genuine: no limit sends every cookie, a valid limit sends only its names', () => {
  assert.deepEqual(sentCookies(), ['admin_sid', 'sid'])
  assert.deepEqual(sentCookies(['sid']), ['sid'])
})

test('a limit with only invalid names sends no cookie', () => {
  assert.deepEqual(sentCookies(['sid;']), [])
})

test('an empty limit sends no cookie', () => {
  assert.deepEqual(sentCookies([]), [])
})

test('a limit that is no list sends no cookie', () => {
  assert.deepEqual(sentCookies('sid'), [])
})
