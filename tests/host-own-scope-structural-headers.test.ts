/**
 * Rung-1 (<5s, $0) attested caller-own scope (`ownScopeOfRecorded`, host persona directory): tenant-discriminating
 * request headers are admitted structurally, never by a framework / tracing header-name list. Credentials (the shared
 * `CREDENTIAL_HEADERS` vocabulary, incl. `x-session-token`) never enter own scope; a header whose value varies across
 * one persona's exchanges (per-request trace ids) never does; a stable value repeated on >= 2 exchanges per tenant does.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { ownScopeOfRecorded } from '../src/server/verify/coding-prove/support/host-persona-directory.ts'

const persona = (handle: string, tenantRef: string): ResolvedPersona => ({
  id: handle,
  handle,
  roleLabel: 'member',
  tenantRef,
  originAllowlist: ['http://127.0.0.1:1'],
  authKind: 'bearer',
  headerName: null,
  secret: `secret-${handle}`,
  canaryMarkers: [],
})

const PERSONAS = new Map([
  ['alice', persona('alice', 'org-a')],
  ['bob', persona('bob', 'org-b')],
])

const ex = (who: 'alice' | 'bob', i: number, extra: Record<string, string> = {}) => ({
  persona: who,
  requestHeaders: {
    'x-session-token': `sess-${who}`,
    'x-amzn-trace-id': `Root=1-${who}-${i}`,
    'x-tenant-id': who === 'alice' ? 'tenant-a-77' : 'tenant-b-88',
    ...extra,
  },
})

describe('own scope admits tenant headers structurally', () => {
  it('distinct session tokens and per-request trace ids never enter own scope; a stable repeated tenant id does', () => {
    const rec = [ex('alice', 1), ex('bob', 1), ex('alice', 2), ex('bob', 2)]
    const scopeOf = ownScopeOfRecorded(PERSONAS, rec)
    assert.deepEqual([...(scopeOf('alice') ?? [])].sort(), ['org-a', 'tenant-a-77'])
    assert.deepEqual([...(scopeOf('bob') ?? [])].sort(), ['org-b', 'tenant-b-88'])
    for (const p of ['alice', 'bob']) {
      const s = scopeOf(p) ?? new Set()
      assert.ok(![...s].some(v => v.startsWith('sess-') || v.startsWith('Root=')), [...s].join(','))
    }
  })

  it('a value seen on only one exchange per tenant is not yet admitted', () => {
    const scopeOf = ownScopeOfRecorded(PERSONAS, [ex('alice', 1), ex('bob', 1)])
    assert.deepEqual([...(scopeOf('alice') ?? [])], ['org-a'])
    assert.deepEqual([...(scopeOf('bob') ?? [])], ['org-b'])
  })

  it('a header that varies within one persona is dropped for every tenant', () => {
    const rec = [
      ex('alice', 1, { 'x-route-state': 'a1' }),
      ex('alice', 2, { 'x-route-state': 'a2' }),
      ex('alice', 3, { 'x-route-state': 'a2' }),
      ex('bob', 1, { 'x-route-state': 'b1' }),
      ex('bob', 2, { 'x-route-state': 'b1' }),
    ]
    const scopeOf = ownScopeOfRecorded(PERSONAS, rec)
    assert.ok(!scopeOf('bob')?.has('b1'))
    assert.ok(!scopeOf('alice')?.has('a2'))
    assert.ok(scopeOf('bob')?.has('tenant-b-88'))
  })
})
