/**
 * `personaCoverage`: which comparison pairs a test-account set covers, from attested `tenantRef` / `privilege` only.
 * `cross_tenant` = two personas in different tenants; `privilege` = one tenant, two different privileges. A thin set is
 * reported (with the missing pairs and a one-sentence hint) but never blocks a scan.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const { personaCoverage, planScanPersonas } = await import(
  pathToFileURL(join(ROOT, 'packages', 'cli', 'src', 'persona-scan.mjs')).href
)

const persona = (handle: string, tenantRef: string | null, privilege: string | null) => ({
  id: `id-${handle}`,
  handle,
  roleLabel: handle,
  tenantRef,
  privilege,
  entitlement: null as unknown,
  authKind: 'login',
  adapter: 'browser_session',
  originAllowlist: ['http://web:3000'],
  accountKey: `account-${handle}`,
  // A PersonaView signs in; the stored row the scan plan reads says the same through `signInCheck`.
  signIn: { state: 'working', path: '/account', accountKeys: [] },
  signInCheck: { outcome: 'ok', path: '/account', checkedAt: 1, accountKeys: [] },
})
const NONE = { duplicates: [], unconfirmed: [], notWorking: [] }

test('an app without roles is covered by two accounts in different tenants', () => {
  assert.deepEqual(
    personaCoverage([persona('alice', 'org-a', null), persona('bob', 'org-b', null)]),
    { kind: 'covered', pairs: ['cross_tenant'], notApplicable: [], accounts: NONE, hint: '' },
  )
})

test('an app with roles is covered by an admin and a member in tenant A and a member in tenant B', () => {
  const set = [
    persona('ada', 'org-a', 'admin'),
    persona('alice', 'org-a', 'member'),
    persona('bob', 'org-b', 'member'),
  ]
  assert.deepEqual(personaCoverage(set), {
    kind: 'covered',
    pairs: ['cross_tenant', 'privilege'],
    notApplicable: [],
    accounts: NONE,
    hint: '',
  })
})

test('roles split across tenants without a same-tenant pair is thin on privilege', () => {
  const coverage = personaCoverage([
    persona('ada', 'org-a', 'admin'),
    persona('bob', 'org-b', 'member'),
  ])
  assert.equal(coverage.kind, 'thin')
  assert.deepEqual(coverage.pairs, ['cross_tenant'])
  assert.deepEqual(coverage.missing, ['privilege'])
  assert.match(coverage.hint, /different --privilege in the same --tenant/)
})

test('two accounts in one tenant with different roles cover privilege; cross-tenant is not applicable', () => {
  const coverage = personaCoverage([
    persona('ada', 'app', 'admin'),
    persona('alice', 'app', 'member'),
  ])
  assert.equal(coverage.kind, 'covered')
  assert.deepEqual(coverage.pairs, ['privilege'])
  assert.deepEqual(coverage.notApplicable, ['cross_tenant'])
  assert.match(
    coverage.hint,
    /^Cross-tenant access is not applicable: every account is in one tenant/,
  )
})

test('a single persona is thin and points at a second account in another tenant', () => {
  const coverage = personaCoverage([persona('alice', 'org-a', 'member')])
  assert.deepEqual(
    { kind: coverage.kind, pairs: coverage.pairs, missing: coverage.missing },
    { kind: 'thin', pairs: [], missing: ['cross_tenant'] },
  )
  assert.match(coverage.hint, /kovo persona add --tenant <other-tenant>/)
})

test('personas without a tenant join no pair and an empty set is thin', () => {
  const untenanted = personaCoverage([persona('alice', null, null), persona('bob', null, null)])
  assert.equal(untenanted.kind, 'thin')
  assert.deepEqual(untenanted.missing, ['cross_tenant'])
  assert.match(untenanted.hint, /give each user its own --tenant/)
  const empty = personaCoverage([])
  assert.equal(empty.kind, 'thin')
  assert.match(
    empty.hint,
    /^No test accounts: add two in different tenants \(three when the app has roles/,
  )
})

test('an unset privilege is unknown, not a second role', () => {
  assert.deepEqual(
    personaCoverage([persona('alice', 'org-a', 'member'), persona('bob', 'org-b', null)]),
    { kind: 'covered', pairs: ['cross_tenant'], notApplicable: [], accounts: NONE, hint: '' },
  )
})

test('the scan plan reports the coverage of the personas it signs in as, and a thin set still plans', () => {
  const detail = {
    personas: [persona('alice', 'org-a', 'member'), persona('bob', 'org-b', 'member')],
  }
  const both = planScanPersonas({ projectId: 'p', detail, refs: ['alice', 'bob'], tier: undefined })
  assert.equal(both.kind, 'planned')
  assert.equal(both.summary.coverage.kind, 'covered')
  assert.deepEqual(both.summary.coverage.pairs, ['cross_tenant'])
  const one = planScanPersonas({ projectId: 'p', detail, refs: ['alice'], tier: undefined })
  assert.equal(one.kind, 'planned')
  assert.deepEqual(one.approvedIds, ['id-alice'])
  assert.equal(one.summary.coverage.kind, 'thin')
  const signedOut = planScanPersonas({ projectId: 'p', detail, refs: [], tier: undefined })
  assert.equal(signedOut.summary.coverage.kind, 'thin')
})
