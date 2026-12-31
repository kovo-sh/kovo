/**
 * Wire names that collide with `Object.prototype` members (`__proto__`, `constructor`) are legal header tokens, cookie
 * names and storage keys. Custody and the isolated-session projection keep them as ordinary own entries, in order.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  normalizePersonaExtraHeaders,
  staticPersonaFrame,
} from '../src/server/boundary/custody/persona-extra-headers.ts'
import {
  custodyHeaderMap,
  frameForSessionOrigin,
  normalizePersonaBundle,
  sanitizeHeaders,
  sanitizeHeadersByOrigin,
} from '../src/server/boundary/custody/vault-bundle.ts'
import {
  isolatedSessionToPersonaHeaders,
  mintedSessionToIsolatedResult,
} from '../src/server/broker-session-isolation.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'

const APP = requireCanonicalOrigin('https://app.custody.example')
const PAIRS = [
  ['__proto__', 'p'],
  ['constructor', 'c'],
  ['X-Ok', 'v'],
] as const
const wire = (): Record<string, string> => Object.fromEntries(PAIRS)
const cookie = (name: string, value: string, path = '/') => ({
  name,
  value,
  domain: 'app.custody.example',
  path,
})

test('header codecs keep prototype-named fields as own entries', () => {
  assert.deepEqual(Object.entries(sanitizeHeaders(wire())), PAIRS)
  assert.deepEqual(
    Object.entries(normalizePersonaExtraHeaders(wire(), { authKind: 'bearer' })),
    PAIRS,
  )
  assert.deepEqual(Object.entries(sanitizeHeadersByOrigin({ [APP]: wire() })[APP] ?? {}), PAIRS)
  const { headers } = staticPersonaFrame(
    {
      id: 'p1',
      handle: 'alice',
      roleLabel: 'Alice',
      originAllowlist: [APP],
      authKind: 'bearer',
      headerName: null,
      secret: 'tok',
      canaryMarkers: [],
      extraHeaders: custodyHeaderMap({ ...wire(), authorization: 'shadow' }),
    },
    'tok',
  )
  assert.deepEqual(Object.entries(headers), [...PAIRS, ['Authorization', 'Bearer tok']])
})

test('a bundle frame keeps prototype-named headers and storage keys, and scoped cookies stay primary', () => {
  const bundle = normalizePersonaBundle({
    headers: { ...wire(), cookie: 'stale=1' },
    cookies: [cookie('sid', 'abc')],
    attachments: [{ origin: APP, headers: { 'x-ok': 'override' } }],
    storageByOrigin: { [APP]: { localStorage: wire() } },
  })
  assert.ok(bundle)
  const frame = frameForSessionOrigin(
    { headerType: 'cookie', value: '', adapterUsed: 'test', bundle },
    [APP],
    APP,
  )
  assert.deepEqual(Object.entries(frame?.headers ?? {}), [
    ['__proto__', 'p'],
    ['constructor', 'c'],
    ['x-ok', 'override'],
    ['Cookie', 'sid=abc'],
  ])
  assert.deepEqual(Object.entries(frame?.storage?.localStorage ?? {}), PAIRS)
})

test('an isolated session keeps prototype-named cookies, first record of a name wins', () => {
  const bundle = normalizePersonaBundle({
    cookies: [cookie('__proto__', 'root'), cookie('__proto__', 'deep', '/a'), cookie('sid', 's')],
  })
  assert.ok(bundle)
  const minted = mintedSessionToIsolatedResult(
    { headerType: 'cookie', value: '', adapterUsed: 'test', bundle },
    [APP],
    APP,
    { kind: 'none' },
  )
  assert.deepEqual(Object.entries(minted?.cookies ?? {}), [
    ['__proto__', 'deep'],
    ['sid', 's'],
  ])
  const headers = isolatedSessionToPersonaHeaders({
    headers: { ...wire(), cookie: 'a=1' },
    cookies: Object.fromEntries([
      ['a', 'ignored'],
      ['__proto__', 'deep'],
    ]),
  })
  assert.deepEqual(Object.entries(headers ?? {}), [...PAIRS, ['Cookie', 'a=1; __proto__=deep']])
})
