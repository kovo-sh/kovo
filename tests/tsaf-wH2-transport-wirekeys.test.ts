/**
 * Transport header folds keyed by wire names: a name shared with an `Object.prototype` member (`__proto__`,
 * `constructor`, `toString`) stays plain data through caller-header admission, the WebSocket upgrade fold, the peer
 * certificate projection and the operator header profile, and an ordinary section folds exactly as before.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { validateCallerHeaders } from '../src/server/boundary/transport/request-admission-headers.ts'
import {
  applyHeaderProfile,
  normalizeHeaderProfile,
  TransportConfigError,
} from '../src/server/boundary/transport/transport-config.ts'
import { foldHeaderLines } from '../src/server/boundary/transport/transport-websocket.ts'
import {
  certObjectToRecord,
  resolveTransportConfig,
} from '../src/server/boundary/transport/transport.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'

const PAIRS: [string, string][] = [
  ['__proto__', 'p1'],
  ['constructor', 'c1'],
  ['tostring', 't1'],
]
const bag = (): Record<string, string> => Object.fromEntries(PAIRS)

test('caller-header admission keeps prototype-named headers and still refuses repeats', () => {
  const checked = validateCallerHeaders(bag())
  assert.ok(checked.ok)
  assert.deepEqual(Object.entries(checked.headers), PAIRS)
  const repeated = validateCallerHeaders(
    Object.fromEntries([
      ['__proto__', 'a'],
      ['__PROTO__', 'b'],
    ]),
  )
  assert.ok(!repeated.ok)
  assert.equal(repeated.reasonCode, 'invalid_header')
  assert.ok(!validateCallerHeaders({ Cookie: 'sid=forged' }).ok)
})

test('the upgrade fold joins repeats in wire order and never reads an inherited member', () => {
  assert.deepEqual(Object.entries(foldHeaderLines(PAIRS.map(([k, v]) => `${k}: ${v}`))), PAIRS)
  assert.deepEqual(
    Object.entries(
      foldHeaderLines([
        'X-A: 1',
        'x-a: 2',
        'X-Empty:',
        'x-empty: z',
        'malformed',
        '__proto__: a',
        '__proto__: b',
      ]),
    ),
    [
      ['x-a', '1, 2'],
      ['x-empty', 'z'],
      ['__proto__', 'a, b'],
    ],
  )
})

test('the certificate projection keeps every own attribute, joined and clipped', () => {
  const subject = Object.fromEntries<unknown>([
    ...PAIRS,
    ['OU', ['a', 'b']],
    ['CN', 'x'.repeat(300)],
    ['n', 1],
  ])
  assert.deepEqual(Object.entries(certObjectToRecord(subject)), [
    ...PAIRS,
    ['OU', 'a, b'],
    ['CN', 'x'.repeat(256)],
  ])
})

test('a header profile carries prototype-named headers to the request section and merges by name', () => {
  const config = resolveTransportConfig({
    KOVO_USER_AGENT: 'ua/1',
    KOVO_AUTHORIZED_HEADERS: '{"headers":{"__proto__":"p1","constructor":"c1","Accept":"x"}}',
  })
  assert.deepEqual(Object.entries(applyHeaderProfile(config, { ACCEPT: 'mine' })), [
    ['accept', 'mine'],
    ['user-agent', 'ua/1'],
    ['__proto__', 'p1'],
    ['constructor', 'c1'],
  ])
  assert.throws(
    () => normalizeHeaderProfile({ headers: { Accept: 'a' }, accept: 'b' }, 'profile'),
    TransportConfigError,
  )
  // A flat entry repeating a nested name exactly overrides it, as before.
  assert.deepEqual(
    [...normalizeHeaderProfile({ headers: { Accept: 'a' }, Accept: 'b' }, 'profile').headers],
    [['Accept', 'b']],
  )
})

test('a recorded WebSocket header section is lower-cased and redacted', () => {
  assert.deepEqual(
    { ...recordedWsHeaders({ Cookie: 'sid=secret-value', 'X-A': '1' }) },
    { cookie: '[redacted]', 'x-a': '1' },
  )
})
