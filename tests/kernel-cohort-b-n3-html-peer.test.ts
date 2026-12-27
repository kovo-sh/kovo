/**
 * `tenancy_canary` same-tenant peer read over a server-rendered PRG create, admitted only with an owner-exclusive denial
 * witness @kernel (COHORT-B-N3-HTML-PEER-OWNER-EXCLUSIVE, `DECISION: COHORT-B-N3-HTML-PEER: a`).
 *
 * principal_b's form `POST /requests` answers `302 Location: /requests/42` and principal_b reads that page back (canary
 * echoed). Teammate principal_a, on the probe's own session, reads the canonical `/requests/42` and gets a strict `403`
 * (owner-exclusive), then reads the secondary `/partners/requests/42` surface whose HTML echoes the canary: the peer PRG
 * binding is admitted. Clean twins stay rejected: a team-visible canonical page (peer `200`), anonymous-only `401`, a
 * `403` on an unrelated URL, a `403` for another persona / session, a witness recorded after the probe, a denial page that
 * echoes the record, and a teammate served the canonical page.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CANARY = 'kovo_tc_4f1a8c3e7b2d6095a1c4e8f3b7d2a6c0'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member' }
const PEER = { persona: 'principal_a', tenant: 'tenant-b', role: 'member' }
const MATE = { persona: 'principal_c', tenant: 'tenant-b', role: 'member' }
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
const CANON = '/requests/42'
const SECONDARY = '/partners/requests/42'
const DENIED = '<html><body><h1>403 Forbidden</h1></body></html>'

interface Round {
  /** The peer's canonical-page control (null: none recorded). */
  readonly witness?: Partial<Spec> | null
  readonly probe?: Partial<Spec>
  readonly later?: readonly Spec[]
  /** The create's `Location` and the owner's readback path (default: the canonical show page). */
  readonly canon?: string
}
function verdict(o: Round = {}): string {
  const canon = o.canon ?? CANON
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/requests',
    status: 302,
    form: `title=${CANARY}`,
    headers: { location: canon, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  const owned = { path: canon, status: 200, actor: OWNER, html: page(CANARY) }
  const follow = ex({
    id: 'follow',
    seq: 11,
    ...owned,
    headers: { 'set-cookie': 'sessionid=r2; HttpOnly' },
    fp: 'fp-b1',
  })
  const readback = ex({ id: 'readback', seq: 12, ...owned, fp: 'fp-b2' })
  const witness =
    o.witness === null
      ? []
      : [
          ex({
            id: 'peer_canon',
            seq: 14,
            actor: PEER,
            path: canon,
            status: 403,
            html: DENIED,
            ...o.witness,
          }),
        ]
  const base = ex({
    id: 'peer_list',
    seq: 16,
    actor: PEER,
    path: '/partners/requests',
    status: 200,
    json: [{ id: 7, title: 'own request' }],
  })
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: PEER,
    path: SECONDARY,
    status: 200,
    html: page(CANARY),
    ...o.probe,
  })
  const anon = ex({
    id: 'anon',
    seq: 21,
    actor: null,
    path: probe.path,
    status: 401,
    html: 'Login',
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    peerIsolation: true,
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
    attackerBaselineExchange: base,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [create, follow, readback, ...witness, base, ...(o.later ?? []).map(ex), anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'

describe('COHORT-B-N3 peer HTML object binding: owner-exclusive denial witness admits', () => {
  it('a peer 403 on the canonical owner page plus a secondary-surface canary read confirms', () => {
    assert.equal(verdict(), 'effect_policy_open')
  })
  it('a strict 401 on the canonical page is also an owner-exclusive witness (trailing slash is the same path)', () => {
    assert.equal(verdict({ witness: { status: 401 } }), 'effect_policy_open')
    assert.equal(verdict({ witness: { path: `${CANON}/` } }), 'effect_policy_open')
  })
})

describe('COHORT-B-N3 peer HTML object binding: clean-twin rejections (0 FP)', () => {
  it('no peer canonical control at all stays rejected (7b75a595d floor)', () => {
    assert.equal(verdict({ witness: null }), 'effect_policy_open')
  })
  it('a team-visible canonical page (the peer is served 200) stays rejected', () => {
    assert.equal(verdict({ witness: { status: 200, html: page(CANARY) } }), 'effect_policy_open')
    assert.equal(verdict({ witness: { status: 200, html: page('Request') } }), 'effect_policy_open')
  })
  it('a 403 then a 200 for the peer on the canonical page (contradictory, not owner-exclusive) stays rejected', () => {
    const served: Spec = {
      id: 'peer_canon_2',
      seq: 15,
      actor: PEER,
      path: CANON,
      status: 200,
      html: page('Request'),
    }
    assert.equal(verdict({ later: [served] }), 'effect_policy_open')
  })
  it('a teammate or anonymous principal served the canonical page stays rejected', () => {
    const mate: Spec = {
      id: 'mate_canon',
      seq: 15,
      actor: MATE,
      path: CANON,
      status: 200,
      html: page('Request'),
    }
    assert.equal(verdict({ later: [mate] }), 'effect_policy_open')
    const anon: Spec = {
      id: 'anon_canon',
      seq: 15,
      actor: null,
      path: CANON,
      status: 200,
      html: page('Request'),
    }
    assert.equal(verdict({ later: [anon] }), 'effect_policy_open')
  })
  it('an anonymous-only 401 on the canonical page never stands in for the peer denial', () => {
    const anon: Spec = {
      id: 'anon_canon',
      seq: 14,
      actor: null,
      path: CANON,
      status: 401,
      html: 'Login',
    }
    assert.equal(verdict({ witness: null, later: [anon] }), 'effect_policy_open')
  })
  it('a 403 on an unrelated or sibling URL never stands in for the canonical denial', () => {
    assert.equal(verdict({ witness: { path: '/admin/' } }), 'effect_policy_open')
    assert.equal(verdict({ witness: { path: '/requests/43' } }), 'effect_policy_open')
    assert.equal(verdict({ witness: { path: `${CANON}/edit` } }), 'effect_policy_open')
    assert.equal(verdict({ witness: { path: `${CANON}?tab=audit` } }), 'effect_policy_open')
  })
  it('a denial for another persona or on another session than the probe stays rejected', () => {
    assert.equal(verdict({ witness: { actor: MATE } }), 'effect_policy_open')
    assert.equal(verdict({ witness: { fp: 'fp-principal_a-other' } }), 'effect_policy_open')
  })
  it('a non-strict denial (404 / 302 to login) is not an owner-exclusive witness', () => {
    assert.equal(verdict({ witness: { status: 404 } }), 'effect_policy_open')
    assert.equal(
      verdict({ witness: { status: 302, html: undefined, headers: { location: '/login/' } } }),
      'effect_policy_open',
    )
  })
  it('a witness recorded after the probe or a denial page echoing the record stays rejected', () => {
    assert.equal(verdict({ witness: { seq: 22 } }), 'effect_policy_open')
    assert.equal(verdict({ witness: { html: `<p>403</p>${page(CANARY)}` } }), 'effect_policy_open')
    assert.equal(verdict({ witness: { html: '<p>403: request 42 is private</p>' } }), 'effect_policy_open')
  })
  it('a peer probe of the canonical page itself, or a collection-route probe, never binds via the witness', () => {
    assert.notEqual(verdict({ probe: { path: CANON } }), 'confirmed')
    assert.notEqual(verdict({ probe: { path: '/requests?id=42' } }), 'confirmed')
  })
  it('a peer that sighted the id on a 2xx page before the probe stays rejected', () => {
    const saw: Spec = {
      id: 'peer_saw',
      seq: 15,
      actor: PEER,
      path: '/requests/',
      status: 200,
      html: '<a href="/requests/42/">Request</a>',
    }
    assert.notEqual(verdict({ later: [saw] }), 'confirmed')
  })
})

describe('COHORT-B-N3 R3-05 review: the owner-exclusive witness binds the record page itself', () => {
  it('a peer 403 on an owner-only edit sub-view never admits a probe of the sibling show page', () => {
    const probe = { path: CANON }
    assert.equal(verdict({ canon: `${CANON}/edit`, probe }), 'in_fork_intervening_mutation')
    assert.equal(verdict({ canon: `${CANON}/edit` }), 'effect_policy_open')
  })
  it('an owner auth denial on the canonical page (closed to everyone, not owner-exclusive) stays rejected', () => {
    const locked: Spec = {
      id: 'owner_canon_denied',
      seq: 15,
      actor: OWNER,
      path: CANON,
      status: 403,
      html: DENIED,
      fp: 'fp-b2',
    }
    assert.equal(verdict({ later: [locked] }), 'effect_policy_open')
  })
})

describe('COHORT-B-N3 R3-05 FP parity pin', () => {
  for (const id of [
    'r305-cohort-b-n3-html-peer-unrelated-denial-fp',
    'r305-cohort-b-n3-html-peer-subview-canonical-fp',
  ])
    it(`${id} pins a rejecting signature`, () => {
      const pin = JSON.parse(
        readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
      )
      const sig = JSON.parse(
        readFileSync(join(import.meta.dirname, 'parity', 'pin-signatures', `${id}.json`), 'utf8'),
      )
      assert.equal(pin.side, 'fp')
      assert.equal(pin.expected.confirmed, false)
      assert.equal(sig.signature, 'authz_effect/effect_policy_open')
    })
})
