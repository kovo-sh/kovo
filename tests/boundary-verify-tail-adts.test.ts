/**
 * Header-plane ADTs for the custody extra-header sidecar, session-liveness wire-truth bearers and the verify tenancy
 * baseline helpers: extra-header codecs mint `CustodyHeaderMap`; read-only header inputs take the shared `HeaderBag`
 * (case-insensitive `headerCI` reads, `null` = absent). The scanner pin keeps the burned primitive-debt shapes gone.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import {
  classifyAuthState,
  observeWireBearer,
  wireTruthStorageBearer,
} from '../src/server/boundary/auth/session-liveness.ts'
import {
  normalizePersonaExtraHeaders,
  readPersonaExtraHeadersFile,
  writePersonaExtraHeadersFile,
} from '../src/server/boundary/custody/persona-extra-headers.ts'
import type { CustodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import type { PlaywrightStorageState } from '../src/server/boundary/custody/vault-types.ts'
import {
  isBindableCreateResponse,
  isCleanEmptyQueryGet,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const APP = 'https://app.tail.example'
const b64url = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const fakeJwt = (claims: Record<string, unknown>): string =>
  `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ sub: 'canary-user', ...claims })}.c2lnbmF0dXJlLWNhbmFyeQ`
const storageOf = (name: string, value: string): PlaywrightStorageState => ({
  cookies: [],
  origins: [{ origin: APP, localStorage: [{ name, value }] }],
})

test('persona extra-header codecs mint CustodyHeaderMap and the sidecar round-trips only validated maps', t => {
  const empty: CustodyHeaderMap = normalizePersonaExtraHeaders(null, { authKind: 'bearer' })
  assert.deepEqual({ ...empty }, {})
  const minted: CustodyHeaderMap = normalizePersonaExtraHeaders(
    { ' X-Workspace ': ' ws-1 ' },
    { authKind: 'bearer' },
  )
  assert.deepEqual({ ...minted }, { 'X-Workspace': 'ws-1' })
  assert.throws(
    () => normalizePersonaExtraHeaders({ 'X-Split': 'a\r\nInjected: 1' }, { authKind: 'none' }),
    /invalid value/,
  )

  const dir = mkdtempSync(join(tmpdir(), 'kovo-extra-headers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const cred = join(dir, 'persona.cred')
  writePersonaExtraHeadersFile(cred, null)
  assert.equal(readPersonaExtraHeadersFile(cred), undefined, 'a null bag writes no sidecar')
  writePersonaExtraHeadersFile(cred, minted)
  assert.deepEqual(JSON.parse(readFileSync(`${cred}.headers`, 'utf8')), {
    v: 1,
    headers: { 'X-Workspace': 'ws-1' },
  })
  const read: CustodyHeaderMap | undefined = readPersonaExtraHeadersFile(cred)
  assert.deepEqual({ ...read }, { 'X-Workspace': 'ws-1' })
})

test('wire-bearer observation reads Authorization case-insensitively; a null bag observes nothing', () => {
  const token = 'opaque_tail_bearer_0123456789abcdef'
  const sink = new Map<string, Record<string, string>>()
  const inScope = (origin: string): boolean => origin === APP
  assert.equal(
    observeWireBearer(sink, `${APP}/api/me`, { AUTHORIZATION: `Bearer ${token}` }, inScope),
    token,
  )
  assert.deepEqual(sink.get(APP), { Authorization: `Bearer ${token}` })
  assert.equal(observeWireBearer(sink, `${APP}/api/me`, null, inScope), null)
})

test('storage refresh rotates a storage-derived prior bearer under any header case and keeps wire truth otherwise', () => {
  const priorAccess = fakeJwt({ token_use: 'access', scope: 'read' })
  const freshAccess = fakeJwt({ token_use: 'access', scope: 'read', v: 2 })
  const base = {
    targetOrigin: APP,
    priorStorage: storageOf('access_token', priorAccess),
    freshStorage: storageOf('access_token', freshAccess),
    origins: new Set([APP]),
  }
  assert.equal(
    wireTruthStorageBearer({
      ...base,
      priorHeaders: { AUTHORIZATION: `Bearer ${priorAccess}` },
      freshHeaders: null,
    }),
    freshAccess,
    'a prior bearer copied from storage refreshes from fresh storage',
  )
  assert.equal(
    wireTruthStorageBearer({
      ...base,
      priorHeaders: { authorization: 'Bearer opaque_wire_0123456789abcd' },
      freshHeaders: {},
    }),
    null,
    'a wire-observed prior bearer is never overwritten by storage',
  )
  assert.equal(
    wireTruthStorageBearer({ ...base, priorHeaders: null, freshHeaders: null }),
    freshAccess,
  )
})

test('auth-state classification accepts a null request header bag', () => {
  const verdict = classifyAuthState({
    status: 200,
    requestOrigin: APP,
    request: { method: 'GET', pathAndQuery: '/api/me', headers: null },
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ id: 'u-1' }),
  })
  assert.equal(verdict.status, 'alive')
})

test('tenancy baseline helpers read headers through HeaderBag: case-insensitive Location / Range, null = absent', () => {
  assert.equal(isBindableCreateResponse(201, null), true)
  assert.equal(isBindableCreateResponse(303, null), false, 'a redirect create needs a Location')
  assert.equal(isBindableCreateResponse(303, { LOCATION: ' /items/42 ' }), true)
  assert.equal(
    isCleanEmptyQueryGet({ method: 'GET', path: '/api/items', requestHeaders: null }),
    true,
  )
  assert.equal(
    isCleanEmptyQueryGet({
      method: 'GET',
      path: '/api/items',
      requestHeaders: { RANGE: 'items=0-9' },
    }),
    false,
    'a ranged read is never a clean collection read',
  )
})

test('burned primitive-debt shapes stay gone from the migrated header seams', () => {
  const burned: Record<string, readonly string[]> = {
    'src/server/boundary/custody/persona-extra-headers.ts': [
      'normalizePersonaExtraHeaders()',
      'writePersonaExtraHeadersFile(headers)',
      'readPersonaExtraHeadersFile()',
    ],
    'src/server/boundary/auth/session-liveness.ts': [
      'SessionExpiryRequestContext.headers',
      'wireTruthStorageBearer(priorHeaders)',
      'wireTruthStorageBearer(freshHeaders)',
      'observeWireBearer(headers)',
    ],
    'src/server/verify/inline/live-tenancy-baseline-helpers.ts': [
      'isCleanEmptyQueryGet(requestHeaders)',
      'isBindableCreateResponse(headers)',
      'registerBaselineIdsFromExchange(requestHeaders)',
      'registerBaselineIdsFromExchange(responseHeaders)',
    ],
  }
  for (const [rel, symbols] of Object.entries(burned)) {
    const hits = new Set(scanSource(rel, readFileSync(rel, 'utf8')).map(h => h.symbol))
    for (const symbol of symbols)
      assert.ok(!hits.has(symbol), `${rel}: ${symbol} regressed to a raw header record`)
  }
})
