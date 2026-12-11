/**
 * Structural tenant custody (hermetic, < 5s): path-parent harvesting accepts ANY `/<collection>/<opaqueId>` pair (no
 * noun map, no auth-path wordlist), and tenant-context headers are classified by custody (never credential /
 * transport / framing) instead of a header-name regex.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  MAX_TENANT_HEADERS_PER_PERSONA,
  PersonaObjectLedger,
  tenantContextHeaderValue,
} from '../src/server/engine/persona-object-ledger.ts'

const ORIGIN = 'http://127.0.0.1:1'
const principals = () =>
  new PersonaObjectLedger({
    principals: [
      {
        id: 'org_a_owner',
        tenantId: 'org-a',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'org_b_owner',
        tenantId: 'org-b',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ],
  })
const harvest = (ledger: PersonaObjectLedger, urlOrPath: string) =>
  ledger
    .ingestRedirectOrPathIds({
      origin: ORIGIN,
      urlOrPath,
      ownerPersona: 'org_a_owner',
      status: 302,
    })
    .map(e => [e.entityKind, e.fieldName, e.resourceId])

test('path harvest: any /<collection>/<opaqueId> pair names a parent entity; plain path words harvest nothing', () => {
  const ledger = principals()
  assert.deepEqual(harvest(ledger, '/stores/st_9fK2x/orders'), [['store', 'storeId', 'st_9fK2x']])
  assert.deepEqual(harvest(ledger, '/boards/42/cards'), [['board', 'boardId', '42']])
  assert.deepEqual(harvest(ledger, '/api/v1/line-items/li_7Qa2/notes/9'), [
    ['line-item', 'lineItemId', 'li_7Qa2'],
    ['note', 'noteId', '9'],
  ])
  assert.deepEqual(harvest(ledger, '/login/next'), [])
  assert.deepEqual(harvest(ledger, '/orgs/acme/projects'), [])
  assert.deepEqual(harvest(ledger, 'http://evil.example/stores/st_9fK2x'), [])
  // Secret-keyed collections never become ledger entities.
  assert.deepEqual(harvest(ledger, '/sessions/se_8hJ3k/refresh'), [])
})

test('tenant headers: custom tenant selectors are recorded by custody; credentials and transport never are', () => {
  const ledger = principals()
  const added = ledger.recordObservedTenantHeaders('org_a_owner', {
    'x-tenant': 'acme',
    'x-store-id': 'st_42',
    'x-company-id': '1001',
    'x-org-slug': 'acme-labs',
    authorization: 'Bearer abc.def.ghi',
    cookie: 'sid=s3cr3t',
    'x-session-token': 'tok_9fK2xZZ',
    'x-api-key': 'k_123456',
    'content-type': 'application/json',
    accept: 'application/json',
    'user-agent': 'kovo',
    host: '127.0.0.1',
    'next-action': 'a'.repeat(40),
    'sec-fetch-mode': 'cors',
  })
  assert.equal(added, 4)
  assert.deepEqual(
    ledger.listTenantHeaders('org_a_owner').map(h => [h.headerName, h.value]),
    [
      ['x-company-id', '1001'],
      ['x-org-slug', 'acme-labs'],
      ['x-store-id', 'st_42'],
      ['x-tenant', 'acme'],
    ],
  )
  // A value stays bound to ONE tenant: persona B replaying A's store id never owns it.
  assert.equal(ledger.recordObservedTenantHeaders('org_b_owner', { 'x-store-id': 'st_42' }), 0)
  assert.equal(tenantContextHeaderValue('x-tenant', ' acme '), 'acme')
  assert.equal(tenantContextHeaderValue('authorization', 'acme'), null)
  assert.equal(tenantContextHeaderValue('x-session-token', 'acme'), null)
  assert.equal(tenantContextHeaderValue('content-type', 'json'), null)
})

test('tenant headers: a per-request header never starves a persona tenant selector of capacity', () => {
  const ledger = principals()
  for (let i = 0; i < MAX_TENANT_HEADERS_PER_PERSONA + 8; i += 1) {
    ledger.recordObservedTenantHeaders('org_a_owner', { 'x-request-id': `req_${i}a` })
  }
  assert.equal(ledger.recordObservedTenantHeaders('org_a_owner', { 'x-tenant': 'acme' }), 1)
  const names = ledger.listTenantHeaders('org_a_owner').map(h => h.headerName)
  assert.equal(names.filter(n => n === 'x-request-id').length, MAX_TENANT_HEADERS_PER_PERSONA)
  assert.ok(names.includes('x-tenant'))
})
