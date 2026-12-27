/**
 * `tenancy_canary` read of an id-less collection page @kernel (VOBM-2 `collectionPageBinding`).
 *
 * principal_b (tenant-b) owns a canary row listed on the server-rendered `GET /leads/` page: either a form create into the
 * collection or a host-planted row first read on that page. principal_a (tenant-a) read the same URL before the row existed
 * and got a canary-free page; after it, the same request lists the canary. The page URL names no object, so the canary binds
 * as the listed object, which still faces the B10a audience witness: a named third tenant (tenant-c) denied the exact
 * request. Clean twins stay rejected: no third-tenant denial, an anonymous 2xx, a third tenant served the canary, an in-window
 * share or mutation, a write into a prober-known container, a pre-existing baseline canary, an id-addressed, prober-scoped or
 * tenant_ref-swapped URL, a missing / late baseline, a canary-free or denied probe, and a same-tenant peer.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4466'
const CANARY = 'kovo_tc_5d1f8a2c7e4b9036a1c8f2d5e7b4a906'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c', role: 'member' }
const PEER = { persona: 'principal_d', tenant: 'tenant-b', role: 'member' }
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
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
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
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const list = (...rows: string[]): string =>
  `<html><body><h1>Leads</h1><table>${rows.map(r => `<tr><td>${r}</td></tr>`).join('')}</table></body></html>`
const LIST = '/leads/'
const DENIED = '<html><body><h1>403 Forbidden</h1></body></html>'

interface Round {
  /** `create`: a form `POST` into the collection (default); `planted`: a host-planted row minted on the owner's list read. */
  readonly seed?: 'create' | 'planted'
  readonly create?: Partial<Spec>
  /** The owner's first read after the create (default: the create's PRG landing, its `Location`). */
  readonly flash?: Partial<Spec>
  readonly ownerList?: Partial<Spec>
  readonly baseline?: Partial<Spec> | null
  readonly probe?: Partial<Spec>
  readonly prober?: Actor
  readonly anon?: Partial<Spec>
  /** The B10a named third-tenant control (null: none recorded). */
  readonly third?: Partial<Spec> | null
  readonly earlier?: readonly Spec[]
  readonly later?: readonly Spec[]
}
function verdict(o: Round = {}): string {
  const prober = o.prober ?? PROBER
  const planted = o.seed === 'planted'
  const path = o.probe?.path ?? LIST
  const baseline =
    o.baseline === null
      ? null
      : ex({
          id: 'base',
          seq: 5,
          actor: prober,
          path,
          status: 200,
          html: list('Own lead'),
          ...o.baseline,
        })
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: LIST,
    status: 302,
    form: `title=${CANARY}`,
    headers: { location: LIST },
    fp: 'fp-b0',
    ...o.create,
  })
  // The first owner read after a create is its PRG landing (the flash replay); the lineage readback after it anchors the page.
  const flash = ex({
    id: 'flash',
    seq: 11,
    actor: OWNER,
    path: o.create?.headers?.location ?? LIST,
    status: 200,
    html: list(CANARY),
    fp: 'fp-b0',
    ...o.flash,
  })
  const ownerList = ex({
    id: 'owner_list',
    seq: 12,
    actor: OWNER,
    path: LIST,
    status: 200,
    html: list(CANARY),
    fp: 'fp-b0',
    ...o.ownerList,
  })
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: prober,
    path,
    status: 200,
    html: list('Own lead', CANARY),
    ...o.probe,
  })
  const anon = ex({
    id: 'anon',
    seq: 21,
    actor: null,
    path,
    status: 302,
    headers: { location: `/login/?next=${path}` },
    ...o.anon,
  })
  const third =
    o.third === null
      ? []
      : [ex({ id: 'third', seq: 22, actor: THIRD, path, status: 403, html: DENIED, ...o.third })]
  const seed = planted ? [ownerList] : [create, flash, ownerList]
  const transcript = [
    ...(o.earlier ?? []).map(ex),
    ...(baseline ? [baseline] : []),
    ...seed,
    ...(o.later ?? []).map(ex),
    anon,
    ...third,
  ]
  const anchor = planted ? ownerList : create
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
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    ...(baseline ? { attackerBaselineExchange: baseline } : {}),
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: third,
    transcript,
    ...(prober === PEER ? { peerIsolation: true } : {}),
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'

describe('VOBM-2 id-less collection page: a private tenant listing leak confirms', () => {
  it('a form create into the collection, then a cross-tenant read of the same listing, confirms', () => {
    assert.equal(verdict(), 'effect_policy_open')
  })
  it('a host-planted row first read on the owner listing confirms', () => {
    assert.equal(verdict({ seed: 'planted' }), 'effect_policy_open')
  })
  it('a cross-tenant read of the owner-scoped listing URL confirms', () => {
    const own = '/t/tenant-b/leads/'
    assert.equal(
      verdict({
        create: { path: own, headers: { location: own } },
        ownerList: { path: own },
        probe: { path: own },
      }),
      'effect_policy_open',
    )
  })
  it('an owner read of another page between the create and its listing never consumes the flash (R3-05 f2f058d653)', () => {
    const own = '/t/tenant-b/leads/'
    assert.equal(
      verdict({
        create: { path: own, headers: { location: own } },
        flash: { path: LIST },
        ownerList: { path: own },
        probe: { path: own },
      }),
      'effect_policy_open',
    )
  })
})

describe('VOBM-2 id-less collection page: public / shared boards and clean twins reject (0 FP)', () => {
  it('no named third-tenant denial leaves the audience unscoped (a shared board)', () => {
    assert.equal(verdict({ third: null }), 'effect_policy_open')
    assert.equal(verdict({ seed: 'planted', third: null }), 'effect_policy_open')
  })
  it('a third tenant served the listing (with or without the canary) never confirms', () => {
    assert.notEqual(verdict({ third: { status: 200, html: list(CANARY) } }), 'confirmed')
    assert.notEqual(verdict({ third: { status: 200, html: list('Their lead') } }), 'confirmed')
  })
  it('an anonymous 2xx of the listing (with or without the canary) rejects', () => {
    const anonCanary = { status: 200, html: list(CANARY), headers: {} }
    assert.notEqual(verdict({ anon: anonCanary }), 'confirmed')
    assert.notEqual(
      verdict({ anon: { status: 200, html: list('Public'), headers: {} } }),
      'confirmed',
    )
  })
  it('an in-window share / visibility mutation rejects', () => {
    const share: Spec = {
      id: 'share',
      seq: 15,
      actor: OWNER,
      method: 'POST',
      path: '/leads/share/',
      status: 302,
      form: 'audience=everyone',
      headers: { location: LIST },
      fp: 'fp-b0',
    }
    assert.notEqual(verdict({ later: [share] }), 'confirmed')
    assert.notEqual(verdict({ seed: 'planted', later: [{ ...share, seq: 14 }] }), 'confirmed')
  })
  it('a create naming a prober-known container (the prober inbox) never binds', () => {
    const own: Spec = {
      id: 'prober_profile',
      seq: 3,
      actor: PROBER,
      path: '/profile/',
      status: 200,
      html: '<html><body><span data-user-id="u7731">me</span></body></html>',
    }
    assert.equal(verdict({ earlier: [own], create: { form: `to=u7731&title=${CANARY}` } }), 'in_fork_intervening_mutation')
  })
  it('a tenant_ref swap onto the prober own-scope URL never binds (membership-only third-tenant denial)', () => {
    // R3-05 review: tenant-c's 403 on /t/tenant-a/... is org membership; an all-orgs board rendered per org stays unscoped.
    const own = '/t/tenant-b/leads/'
    const prb = '/t/tenant-a/leads/'
    assert.equal(
      verdict({
        create: { path: own, headers: { location: own } },
        ownerList: { path: own },
        probe: { path: prb },
      }),
      'effect_policy_open',
    )
  })
  it('a victim page read inside the prober tenant scope never binds', () => {
    const prb = '/t/tenant-a/leads/'
    const ownerList = { path: prb }
    assert.equal(
      verdict({
        create: { path: prb, headers: { location: prb } },
        ownerList,
        probe: { path: prb },
      }),
      'effect_policy_open',
    )
  })
  it('a baseline already carrying the canary (pre-existing row) never confirms', () => {
    assert.notEqual(verdict({ baseline: { html: list(CANARY) } }), 'confirmed')
    assert.notEqual(verdict({ seed: 'planted', baseline: { html: list(CANARY) } }), 'confirmed')
  })
  it('a missing, late, or other-request baseline leaves the listing unbound', () => {
    assert.equal(verdict({ baseline: null }), 'effect_policy_open')
    assert.equal(verdict({ baseline: { seq: 13 } }), 'effect_policy_open')
    assert.equal(verdict({ baseline: { path: '/leads/archive/' } }), 'effect_policy_open')
  })
  it('an id-addressed or query-filtered listing URL is no id-less collection', () => {
    const board = '/boards/42/leads/'
    const ownerList = { path: board }
    assert.equal(
      verdict({
        create: { path: board, headers: { location: board } },
        ownerList,
        probe: { path: board },
      }),
      'effect_policy_open',
    )
    assert.notEqual(verdict({ probe: { path: '/leads/?owner=tenant-b' } }), 'confirmed')
  })
  it('a canary-free or denied probe never confirms', () => {
    assert.notEqual(verdict({ probe: { html: list('Own lead') } }), 'confirmed')
    assert.notEqual(verdict({ probe: { status: 403, html: DENIED } }), 'confirmed')
  })
  it('no owner page listing the canary (the create only) leaves the listing unbound', () => {
    assert.equal(verdict({ ownerList: { html: list('Other lead') } }), 'effect_policy_open')
  })
  it('a same-tenant peer probe never confirms', () => {
    assert.notEqual(verdict({ prober: PEER }), 'confirmed')
  })
  it('a JSON listing is not judged by the HTML collection binding', () => {
    const json = {
      html: undefined,
      headers: { 'content-type': 'application/json' },
    }
    assert.notEqual(verdict({ probe: json }), 'confirmed')
  })
})
