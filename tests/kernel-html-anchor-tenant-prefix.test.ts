/**
 * `tenancy_canary` read-mode HTML anchor under a `tenant_ref` path prefix @kernel (C10V2-HTML-ANCHOR-TENANT-PREFIX).
 *
 * Server-rendered tenant-prefixed apps address every page under the tenant's ref (`/<tenant_ref>/submissions/42/`).
 * principal_b (tenant-b) creates by form and reads its own show page `/tenant-b/submissions/42/` (canary echoed).
 * principal_a (tenant-a) reads the object either under the owner's prefix or under its OWN prefix (J-N1: only the attested
 * owner -> prober `tenant_ref` segment may differ) and gets the canary: both bind. Clean twins stay rejected: a static
 * non-tenant prefix (`/admin/...`), a third tenant's prefix, a swapped collection segment, a sub-view the owner never
 * read, an anonymous 2xx on the swapped path, a folded numeric non-tenant prefix (two ids), and a same-tenant peer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_5d1f8a3c7e2b4096d5f1a8c3e7b2d409'
interface Actor {
  readonly persona: string
  readonly tenant: string
}
const OWNER: Actor = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER: Actor = { persona: 'principal_a', tenant: 'tenant-a' }
const PEER: Actor = { persona: 'principal_c', tenant: 'tenant-b' }

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor | null
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
}
function ex(s: Spec): TenancyCanaryExchange {
  const fp = s.actor ? `fp-${s.actor.persona}` : null
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${fp}` } : {}),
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
    actorRole: s.actor ? 'member' : null,
    credentialFingerprint: fp,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Submission</h1><p class="title">${title}</p></body></html>`

interface Round {
  /** Owner tenant prefix (create + dashboard + show page live under it). */
  readonly prefix?: string
  /** The owner's show page (default `/<prefix>/submissions/42/`). */
  readonly show?: string
  /** The probe path (default: the owner show page). */
  readonly probe?: string
  readonly prober?: Actor
  readonly owner?: Actor
  readonly anon?: Partial<Spec>
}
function verdict(o: Round = {}): string {
  const owner = o.owner ?? OWNER,
    prober = o.prober ?? PROBER,
    prefix = o.prefix ?? `/${owner.tenant}`,
    show = o.show ?? `${prefix}/submissions/42/`,
    target = o.probe ?? show
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: owner,
    method: 'POST',
    path: `${prefix}/submissions/start/`,
    status: 302,
    form: `title=${CANARY}`,
    headers: { location: `${prefix}/dashboard/` },
  })
  const follow = ex({
    id: 'follow',
    seq: 11,
    actor: owner,
    path: `${prefix}/dashboard/`,
    status: 200,
    html: '<html><body>Dashboard</body></html>',
  })
  const readback = ex({
    id: 'readback',
    seq: 12,
    actor: owner,
    path: show,
    status: 200,
    html: page(CANARY),
  })
  const base = ex({
    id: 'prober_list',
    seq: 16,
    actor: prober,
    path: `/${prober.tenant}/submissions/`,
    status: 200,
    html: `<html><body><a href="/${prober.tenant}/submissions/7/">own submission</a></body></html>`,
  })
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: prober,
    path: target,
    status: 200,
    html: page(CANARY),
  })
  const anon = ex({
    id: 'anon',
    seq: 21,
    actor: null,
    path: target,
    status: 302,
    headers: { location: `/login/?next=${target}` },
    ...o.anon,
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: owner.persona,
        ownerTenant: owner.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    attackerBaselineExchange: base,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [create, follow, readback, base, anon],
    ...(prober.tenant === owner.tenant ? { peerIsolation: true } : {}),
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'

describe('C10V2 HTML anchor: a tenant_ref path prefix binds the owner page id', () => {
  it('a cross-tenant read under the owner prefix (/<owner_ref>/submissions/42/) confirms', () => {
    assert.equal(verdict(), 'effect_policy_open')
  })
  it('a cross-tenant read under the prober own prefix (J-N1 tenant_ref swap) confirms', () => {
    assert.equal(verdict({ probe: '/tenant-a/submissions/42/' }), 'effect_policy_open')
  })
  it('a folded numeric tenant_ref prefix binds the same way (owner and swapped)', () => {
    const owner = { persona: 'principal_b', tenant: '7' },
      prober = { persona: 'principal_a', tenant: '8' }
    assert.equal(verdict({ owner, prober }), 'effect_policy_open')
    assert.equal(verdict({ owner, prober, probe: '/8/submissions/42/' }), 'effect_policy_open')
  })
})

describe('C10V2 HTML anchor tenant prefix: clean-twin rejections (0 FP)', () => {
  it('a static non-tenant prefix never swaps for the prober tenant_ref', () => {
    assert.equal(verdict({ prefix: '/admin', probe: '/tenant-a/submissions/42/' }), 'effect_policy_open')
  })
  it('a third tenant prefix, or a non-tenant probe prefix, never matches the owner page', () => {
    assert.equal(verdict({ probe: '/tenant-c/submissions/42/' }), 'effect_policy_open')
    assert.equal(verdict({ probe: '/admin/submissions/42/' }), 'effect_policy_open')
  })
  it('a collection segment never swaps (only the attested tenant_ref segment may differ)', () => {
    assert.equal(verdict({ probe: '/tenant-b/tenant-a/42/' }), 'effect_policy_open')
    assert.equal(verdict({ probe: '/tenant-a/reviews/42/' }), 'effect_policy_open')
  })
  it('a swapped sub-view the owner never read is another operation and never binds', () => {
    assert.equal(verdict({ probe: '/tenant-a/submissions/42/edit/' }), 'effect_policy_open')
  })
  it('an anonymous 2xx on the swapped path rejects', () => {
    const anon = { status: 200, html: page(CANARY), headers: {} }
    assert.notEqual(verdict({ probe: '/tenant-a/submissions/42/', anon }), 'confirmed')
  })
  it('a folded numeric prefix that is not the owner tenant_ref is a second id (ambiguous)', () => {
    const owner = { persona: 'principal_b', tenant: '7' },
      prober = { persona: 'principal_a', tenant: '8' }
    assert.equal(verdict({ owner, prober, prefix: '/9' }), 'effect_policy_open')
    assert.equal(verdict({ owner, prober, prefix: '/9', probe: '/8/submissions/42/' }), 'effect_policy_open')
  })
  it('a same-tenant peer under the shared prefix never binds via the owner page', () => {
    assert.notEqual(verdict({ prober: PEER }), 'confirmed')
  })
})

describe('C10V2 HTML anchor tenant prefix R3-05 FP parity pin', () => {
  const id = 'r305-c10v2-html-anchor-non-tenant-prefix-fp'
  it(`${id} pins a rejecting signature`, () => {
    const dir = join(import.meta.dirname, 'parity')
    const pin = JSON.parse(readFileSync(join(dir, 'corpus', `${id}.json`), 'utf8'))
    const sig = JSON.parse(readFileSync(join(dir, 'pin-signatures', `${id}.json`), 'utf8'))
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.equal(sig.signature, 'authz_effect/effect_policy_open')
  })
})
