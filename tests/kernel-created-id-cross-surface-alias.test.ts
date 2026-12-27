/**
 * `tenancy_canary` read over a server-rendered PRG create, probed on a cross-surface alias route @kernel
 * (COHORT-B-N2-CROSS-SURFACE-ALIAS-PRG).
 *
 * The owner's form `POST /partners/requests` answers `302 Location: /partners/requests/42`, and the owner reads that page back
 * (canary echoed) on the create's credential lineage. A cross-tenant HTML read of `/requests/42/cancelation/new` (another
 * static prefix, same collection segment before the id, static tail) binds the same created object. Clean twins reject:
 * the id sighted by another named tenant before the probe (the prober's own same-id object), the id under another
 * collection (cross-resource numeric collision), digit-bearing prefixes / tails, and a different id.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4418'
const CANARY = 'kovo_tc_9b1d7e3a5c0f86b2d4e1a7c3f5b9d0e8'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c', role: 'owner' }
type Actor = typeof OWNER | null

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly form?: string
  readonly html?: string
  readonly json?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  const json = s.json !== undefined
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.fp ?? s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status,
    responseHeaders: {
      ...(json ? { 'content-type': 'application/json' } : {}),
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: json ? JSON.stringify(s.json) : (s.html ?? ''),
    ...(json ? { responseJson: s.json } : {}),
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Request</h1><p class="title">${title}</p></body></html>`
const OWNED = '/partners/requests/42'
const ALIAS = '/requests/42/cancelation/new'

interface Round {
  readonly probe?: Partial<Spec>
  readonly create?: string
  readonly owner?: string
  readonly later?: readonly Spec[]
}
function verdict(o: Round = {}): string {
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: o.create ?? '/partners/requests',
    status: 302,
    form: `title=${CANARY}`,
    headers: { location: o.owner ?? OWNED, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  const owned = { path: o.owner ?? OWNED, status: 200, actor: OWNER, html: page(CANARY) }
  const follow = ex({
    id: 'follow',
    seq: 11,
    ...owned,
    headers: { 'set-cookie': 'sessionid=r2; HttpOnly' },
    fp: 'fp-b1',
  })
  const readback = ex({ id: 'readback', seq: 12, ...owned, fp: 'fp-b2' })
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: PROBER,
    path: ALIAS,
    status: 200,
    html: page(CANARY),
    ...o.probe,
  })
  const anon = ex({
    id: 'anon',
    seq: 21,
    actor: null,
    path: probe.path,
    status: 302,
    headers: { location: `/login/?next=${probe.path}` },
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [create, follow, readback, ...(o.later ?? []).map(ex), anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const listing = (actor: typeof PROBER, href: string): Spec => ({
  id: `listing-${actor.persona}`,
  seq: 15,
  actor,
  path: '/requests/',
  status: 200,
  html: `<html><body><a href="${href}">Mine</a></body></html>`,
})

describe('PRG cross-surface alias: true positives', () => {
  it('binds /partners/requests/42 -> /requests/42/cancelation/new through the owner canary readback', () => {
    assert.equal(verdict(), 'effect_policy_open')
  })
  it('binds a bare alias show path and an added static prefix', () => {
    assert.equal(verdict({ probe: { path: '/requests/42' } }), 'effect_policy_open')
    assert.equal(
      verdict({ probe: { path: '/portal/partners/requests/42/edit' } }),
      'effect_policy_open',
    )
  })
  it('the owner itself mentioning the id later is not a foreign sighting', () => {
    const own: Spec = { ...listing(OWNER, '/requests/42/'), fp: 'fp-b2' }
    assert.equal(verdict({ later: [own] }), 'effect_policy_open')
  })
})

describe('PRG cross-surface alias: clean-twin rejections (0 FP)', () => {
  it('foreign-sighted id: the prober (or a third tenant) saw the id before the probe', () => {
    assert.equal(verdict({ later: [listing(PROBER, '/requests/42/')] }), 'effect_policy_open')
    assert.equal(verdict({ later: [listing(THIRD, '/requests/42/')] }), 'effect_policy_open')
  })
  it('cross-resource numeric collision: the same id under another collection segment', () => {
    assert.equal(verdict({ probe: { path: '/invoices/42/cancelation/new' } }), 'effect_policy_open')
    assert.equal(verdict({ probe: { path: '/requests/partners/42' } }), 'effect_policy_open')
  })
  it('an alias prefix spelling an attested tenant is a tenant-scoped route (J-N1 owns that swap)', () => {
    assert.equal(
      verdict({ probe: { path: '/tenant-a/requests/42/cancelation/new' } }),
      'effect_policy_open',
    )
    const third: Spec = {
      ...listing(THIRD, '/requests/'),
      html: '<html><body>Requests</body></html>',
    }
    assert.equal(verdict({ later: [third] }), 'effect_policy_open')
    assert.equal(
      verdict({ later: [third], probe: { path: '/tenant-c/requests/42' } }),
      'effect_policy_open',
    )
  })
  it('digit-bearing prefix or tail segments, a different id, or an escaped target never bind', () => {
    assert.equal(
      verdict({ probe: { path: '/v2/requests/42/cancelation/new' } }),
      'effect_policy_open',
    )
    assert.equal(verdict({ probe: { path: '/requests/42/7' } }), 'effect_policy_open')
    assert.equal(verdict({ probe: { path: '/requests/43/cancelation/new' } }), 'effect_policy_open')
    assert.equal(
      verdict({ probe: { path: '/requests/%34%32/cancelation/new' } }),
      'effect_policy_open',
    )
  })
  it('R3-05 review: a verb segment before the id never stands in for the collection (cross-resource collision)', () => {
    const verb = { create: '/items', owner: '/items/edit/42' }
    assert.equal(verdict({ ...verb, probe: { path: '/invoices/edit/42' } }), 'effect_policy_open')
    assert.equal(verdict({ ...verb, probe: { path: '/edit/42' } }), 'effect_policy_open')
    const posted = { create: '/items/edit', owner: '/items/edit/42' }
    assert.equal(verdict({ ...posted, probe: { path: '/invoices/edit/42' } }), 'effect_policy_open')
    assert.equal(verdict({ probe: { path: '/customers/requests/42' } }), 'effect_policy_open')
  })
  it('a JSON alias probe never binds through the HTML PRG readback', () => {
    assert.notEqual(verdict({ probe: { html: undefined, json: { title: CANARY } } }), 'confirmed')
  })
})
