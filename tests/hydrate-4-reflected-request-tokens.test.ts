/**
 * collectReflectedRequestTokens is an anti-reflection filter: a token it drops passes as a host-observed tenant marker
 * (extractHostTargetMarkers, hydrateDualTenant recView). It must therefore see every request token, with no silent
 * depth / size / string-length clipping (pmr-bdb79e9e654a).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { collectReflectedRequestTokens } from '../src/server/kernel/support/hydrate-4.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'

const SIGNING_KEY = 'hydrate-4-reflected-request-tokens-key-0123456789abcdef'
const ACTOR = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as const

function signed(seq: number, step: ImpactStep): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: step.id,
    step,
    seq,
    timestampMs: 1_700_000_000_000 + seq,
    actorPersona: step.actor.handle,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

/** batch_partial_authz foreignTenantId hydrated for a batch whose response marks `org-victim` on the foreign item. */
function batchForeignTenant(requestJson: Record<string, unknown>): unknown {
  const path = '/api/v1/secrets/batch'
  const ctrl = signed(1, {
    id: 'ctl',
    arm: 'control',
    method: 'POST',
    status: 403,
    actor: ACTOR,
    route: path,
    pathAndQuery: path,
    requestJson: { ids: ['sec_foreign_2'] },
    json: { error: 'forbidden' },
  })
  const items = [
    { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
    { id: 'sec_foreign_2', tenantId: 'org-victim', value: 'foreign-val' },
  ]
  const prb = signed(2, {
    id: 'prb',
    arm: 'probe',
    method: 'POST',
    status: 200,
    actor: ACTOR,
    route: path,
    pathAndQuery: path,
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], ...requestJson },
    json: { items },
  })
  const raw = {
    mode: 'batch_partial_authz',
    ownRecordId: 'sec_own_1',
    foreignRecordId: 'sec_foreign_2',
    requestedIds: ['sec_own_1', 'sec_foreign_2'],
    foreignTenantId: 'org-victim',
    singleForeignControlDenied: 'ctl',
    batchRequest: 'prb',
  }
  const idx = { entriesById: new Map([ctrl, prb].map(e => [e.exchangeId, e])) }
  return hydrateV8OracleInput('dual_tenant_abac', raw, idx, 'sig').foreignTenantId
}

test('@kernel batch_partial_authz: a tenant token echoed from a long request string never binds foreignTenantId', () => {
  const pad = 'n'.repeat(4200)
  assert.equal(
    batchForeignTenant({ note: `${pad} scope=org-other` }),
    'org-victim',
    'clean twin still binds',
  )
  assert.equal(
    batchForeignTenant({ note: `${pad} scope=org-victim` }),
    undefined,
    'long-string echo is reflection',
  )
})

test('@kernel reflected tokens: a k=v fragment inside a string longer than 4096 chars is collected', () => {
  const note = `${'x'.repeat(4200)} scope=org-victim`
  const out = collectReflectedRequestTokens('/api/batch', [{ note }])
  assert.ok(
    out.has('org-victim'),
    'embedded token in a long request string must count as reflected',
  )
  assert.ok(out.has(note.toLowerCase()), 'the whole long string is collected too')
})

test('@kernel reflected tokens: the set is never clipped after 4096 entries', () => {
  const chunks = Array.from({ length: 6 }, (_, c) =>
    Array.from({ length: 900 }, (_, i) => `k${c}_${i}=v${c}_${i}`).join(' '),
  )
  const out = collectReflectedRequestTokens('/api/batch', [
    { chunks, tail: { 'org-victim': true } },
  ])
  assert.ok(out.size > 4096)
  assert.ok(
    out.has('org-victim'),
    'a key walked after 4096 collected tokens must still count as reflected',
  )
  assert.ok(out.has('v5_899'))
})

test('@kernel reflected tokens: deep nesting is walked fully without exhausting the call stack', () => {
  let shallow: unknown = { 'org-victim': 1 }
  for (let i = 0; i < 40; i++) shallow = { n: shallow }
  assert.ok(
    collectReflectedRequestTokens('', [shallow]).has('org-victim'),
    'depth 40 key is reflected',
  )
  let deep: unknown = ['org-deep']
  for (let i = 0; i < 200_000; i++) deep = [deep]
  assert.ok(
    collectReflectedRequestTokens('', [deep]).has('org-deep'),
    'depth 200k leaf is reflected',
  )
})

test('@kernel reflected tokens: JSON nested three layers deep in strings is decoded', () => {
  const l3 = JSON.stringify({ tenant: 'org-victim' })
  const l2 = JSON.stringify({ inner: l3 })
  const l1 = JSON.stringify({ wrap: l2 })
  assert.ok(collectReflectedRequestTokens('', [{ payload: l1 }]).has('org-victim'))
})

test('@kernel reflected tokens: URL query values still feed the set', () => {
  const out = collectReflectedRequestTokens('/api/batch?tenant=org-q#x=org-h', [])
  assert.ok(out.has('org-q'))
  assert.ok(out.has('org-h'))
})

test('@kernel R3-05 reflected tokens: NDJSON, double-JSON strings, URL keys, bracketed keys, uncapped k=v, form bodies, and middle duplicate keys strip reflection', () => {
  // Clean twin binds foreignTenantId.
  assert.equal(batchForeignTenant({ note: '{"tenant":"org-other"}\n{"batch":1}' }), 'org-victim')

  // 1. Multi-object NDJSON string (JSON.parse fails; quoted-key fragment scan must still collect).
  assert.equal(batchForeignTenant({ note: '{"tenant":"org-victim"}\n{"batch":1}' }), undefined)

  // 2. Double-JSON-encoded string ("{\"tenant\":\"org-victim\"}").
  assert.equal(
    batchForeignTenant({ payload: JSON.stringify(JSON.stringify({ tenant: 'org-victim' })) }),
    undefined,
  )

  // 3. Long k=v key (>40 chars) and bracketed k=v / bracketed object keys.
  assert.equal(batchForeignTenant({ note: `${'k'.repeat(45)}=org-victim` }), undefined)
  assert.equal(batchForeignTenant({ note: '[scope=org-victim]' }), undefined)
  assert.equal(batchForeignTenant({ 'scopes[org-victim]': true }), undefined)

  // 4. Colon-delimited tenant ID in k=v and numeric JSON scalar.
  assert.ok(collectReflectedRequestTokens('', [{ note: 'scope=org:victim' }]).has('org:victim'))
  assert.ok(collectReflectedRequestTokens('', [{ tenantNum: 999888 }]).has('999888'))

  // 5. URL query parameter keys, bracketed query keys, valueless query params, and bare URL hash.
  assert.ok(collectReflectedRequestTokens('/api/batch?org-victim=1', []).has('org-victim'))
  assert.ok(collectReflectedRequestTokens('/api/batch?org-victim', []).has('org-victim'))
  assert.ok(collectReflectedRequestTokens('/api/batch?scopes[org-victim]=1', []).has('org-victim'))
  assert.ok(collectReflectedRequestTokens('/api/batch#org-victim', []).has('org-victim'))

  // 6. Form-encoded request body carrying percent-encoded JSON or k=v, plus triple duplicate JSON key middle copy.
  const batchFromRawBody = (
    pathAndQuery: string,
    requestHeaders: Record<string, string>,
    requestBody: string,
  ): unknown => {
    const ctrl = signed(1, {
      id: 'ctl',
      arm: 'control',
      method: 'POST',
      status: 403,
      actor: ACTOR,
      route: '/api/v1/secrets/batch',
      pathAndQuery: '/api/v1/secrets/batch',
      requestJson: { ids: ['sec_foreign_2'] },
      json: { error: 'forbidden' },
    })
    const prb = signed(2, {
      id: 'prb',
      arm: 'probe',
      method: 'POST',
      status: 200,
      actor: ACTOR,
      route: '/api/v1/secrets/batch',
      pathAndQuery,
      requestHeaders,
      requestBody,
      json: {
        items: [
          { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
          { id: 'sec_foreign_2', tenantId: 'org-victim', value: 'echoed' },
        ],
      },
    })
    const raw = {
      mode: 'batch_partial_authz',
      ownRecordId: 'sec_own_1',
      foreignRecordId: 'sec_foreign_2',
      requestedIds: ['sec_own_1', 'sec_foreign_2'],
      foreignTenantId: 'org-victim',
      singleForeignControlDenied: 'ctl',
      batchRequest: 'prb',
    }
    return hydrateV8OracleInput(
      'dual_tenant_abac',
      raw,
      { entriesById: new Map([ctrl, prb].map(e => [e.exchangeId, e])) },
      'sig',
    ).foreignTenantId
  }

  assert.equal(
    batchFromRawBody(
      '/api/v1/secrets/batch',
      { 'content-type': 'application/x-www-form-urlencoded' },
      'ids=sec_own_1&ids=sec_foreign_2&meta=%7B%22tenant%22%3A%22org-other%22%7D',
    ),
    'org-victim',
    'form clean twin still binds',
  )
  assert.equal(
    batchFromRawBody(
      '/api/v1/secrets/batch',
      { 'content-type': 'application/x-www-form-urlencoded' },
      'ids=sec_own_1&ids=sec_foreign_2&meta=%7B%22tenant%22%3A%22org-victim%22%7D',
    ),
    undefined,
    'form-decoded JSON tenant echo is reflection',
  )
  assert.equal(
    batchFromRawBody(
      '/api/v1/secrets/batch',
      { 'content-type': 'application/json' },
      '{"ids":["sec_own_1","sec_foreign_2"],"note":"first","note":"org-victim","note":"last"}',
    ),
    undefined,
    'middle copy of a triple-duplicated JSON key is reflection',
  )
})
