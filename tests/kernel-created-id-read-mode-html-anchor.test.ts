/**
 * `tenancy_canary` read-mode HTML-anchor created-object binding @kernel (CANARY10-READ-MODE-HTML-ANCHOR).
 *
 * principal_b's server-rendered form create (`POST /submissions/start/`) answers HTML or a redirect that names no object id;
 * principal_b then reads its own show page `/submissions/42/` (canary echoed). principal_a, another tenant, reads that
 * exact page and gets the canary: the owner page anchors the fresh path id. Clean twins stay rejected: an anonymous 2xx of
 * the page, an unrelated path id, a 403 / canary-free probe, an id that existed before the create, a foreign sighting of the
 * id, a prober-sent canary, a flash-replay readback, an ambiguous two-id owner path, and a same-tenant peer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_9b2e7d1a4c6f3085b2d9e1a7c4f6b308'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member' }
const PEER = { persona: 'principal_c', tenant: 'tenant-b', role: 'member' }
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
const page = (title: string): string =>
  `<html><body><h1>Submission</h1><p class="title">${title}</p></body></html>`
const SHOW = '/submissions/42/'
const DENIED = '<html><body><h1>403 Forbidden</h1></body></html>'

interface Round {
  /** The create (default: a form `POST` answering `302` to a dashboard that names no id). */
  readonly create?: Partial<Spec>
  /** The owner's show-page readback (null: none recorded). */
  readonly readback?: Partial<Spec> | null
  /** Drop the owner's dashboard follow, so the readback is the FIRST owner exchange after the create. */
  readonly noFollow?: boolean
  readonly probe?: Partial<Spec>
  readonly prober?: Actor
  readonly anon?: Partial<Spec>
  readonly earlier?: readonly Spec[]
  readonly later?: readonly Spec[]
}
function verdict(o: Round = {}): string {
  const prober = o.prober ?? PROBER
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/submissions/start/',
    status: 302,
    form: `title=${CANARY}`,
    headers: { location: '/dashboard/' },
    fp: 'fp-b0',
    ...o.create,
  })
  const follow = o.noFollow
    ? []
    : [
        ex({
          id: 'follow',
          seq: 11,
          actor: OWNER,
          path: '/dashboard/',
          status: 200,
          html: '<html><body>Dashboard</body></html>',
          fp: 'fp-b0',
        }),
      ]
  const readback =
    o.readback === null
      ? []
      : [
          ex({
            id: 'readback',
            seq: 12,
            actor: OWNER,
            path: SHOW,
            status: 200,
            html: page(CANARY),
            fp: 'fp-b0',
            ...o.readback,
          }),
        ]
  const base = ex({
    id: 'prober_list',
    seq: 16,
    actor: prober,
    path: '/submissions/',
    status: 200,
    html: '<html><body><a href="/submissions/7/">own submission</a></body></html>',
  })
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: prober,
    path: SHOW,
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
    ...o.anon,
  })
  const transcript = [
    ...(o.earlier ?? []).map(ex),
    create,
    ...follow,
    ...readback,
    base,
    ...(o.later ?? []).map(ex),
    anon,
  ]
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
    attackerBaselineExchange: base,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript,
    ...(prober === PEER ? { peerIsolation: true } : {}),
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'

describe('CANARY10 read-mode HTML anchor: the owner show page binds the fresh path id', () => {
  it('a Django-style form create + owner show-page readback + cross-tenant canary read confirms', () => {
    assert.equal(verdict(), 'effect_policy_open')
  })
  it('a Rails-style create answering 200 HTML (no redirect) also binds via the owner readback', () => {
    const create = { status: 200, headers: {}, html: '<html><body>Saved</body></html>' }
    assert.equal(verdict({ create }), 'effect_policy_open')
  })
})

describe('CANARY10 read-mode HTML anchor: clean-twin rejections (0 FP)', () => {
  it('no owner readback of the show page stays unbound', () => {
    assert.equal(verdict({ readback: null }), 'effect_policy_open')
  })
  it('an owner readback without the canary (or on JSON) never anchors', () => {
    assert.equal(verdict({ readback: { html: page('Submission') } }), 'effect_policy_open')
  })
  it('an anonymous 2xx of the page (with or without the canary) rejects', () => {
    assert.notEqual(
      verdict({ anon: { status: 200, html: page(CANARY), headers: {} } }),
      'confirmed',
    )
    assert.notEqual(
      verdict({ anon: { status: 200, html: page('Submission'), headers: {} } }),
      'confirmed',
    )
  })
  it('a sub-view the owner never read is another operation and never binds', () => {
    const sub = `${SHOW}edit/`
    assert.equal(verdict({ probe: { path: sub }, anon: { path: sub } }), 'effect_policy_open')
  })
  it('an unrelated path id never binds', () => {
    assert.notEqual(verdict({ probe: { path: '/submissions/43/' } }), 'confirmed')
    assert.notEqual(verdict({ probe: { path: '/reviews/42/' } }), 'confirmed')
  })
  it('a clean twin answering 403 or a canary-free page rejects', () => {
    assert.notEqual(verdict({ probe: { status: 403, html: DENIED } }), 'confirmed')
    assert.notEqual(verdict({ probe: { html: page('Submission') } }), 'confirmed')
  })
  it('an id that existed before the create (named by the create or linked earlier) rejects', () => {
    assert.equal(verdict({ create: { path: '/submissions/42/comments/' } }), 'effect_policy_open')
    assert.equal(verdict({ create: { form: `title=${CANARY}&parent=42` } }), 'effect_policy_open')
    const linked: Spec = {
      id: 'owner_earlier',
      seq: 5,
      actor: OWNER,
      path: '/submissions/',
      status: 200,
      html: '<a href="/submissions/42/">Old</a>',
      fp: 'fp-b0',
    }
    assert.equal(verdict({ earlier: [linked] }), 'effect_policy_open')
  })
  it('a prober that sighted the id before the probe rejects', () => {
    const saw: Spec = {
      id: 'prober_saw',
      seq: 17,
      actor: PROBER,
      path: '/search/',
      status: 200,
      html: '<a href="/submissions/42/">Result</a>',
    }
    assert.notEqual(verdict({ later: [saw] }), 'confirmed')
  })
  it('an anonymous 2xx page naming the id rejects', () => {
    const anonSaw: Spec = {
      id: 'anon_saw',
      seq: 17,
      actor: null,
      path: '/recent/',
      status: 200,
      html: '<a href="/submissions/42/">Recent</a>',
    }
    assert.notEqual(verdict({ later: [anonSaw] }), 'confirmed')
  })
  it('a canary the prober itself sent rejects', () => {
    const sent: Spec = {
      id: 'prober_sent',
      seq: 13,
      actor: PROBER,
      method: 'POST',
      path: '/notes/',
      status: 302,
      form: `body=${CANARY}`,
      headers: { location: '/notes/' },
    }
    assert.notEqual(verdict({ later: [sent] }), 'confirmed')
  })
  it('a readback that is the first owner exchange after the create (a flash replay) never anchors', () => {
    assert.equal(verdict({ noFollow: true }), 'effect_policy_open')
  })
  it('an owner path with two templated ids is ambiguous and never anchors', () => {
    const path = '/groups/9/submissions/42/'
    assert.equal(verdict({ readback: { path }, probe: { path }, anon: { path } }), 'effect_policy_open')
  })
  it('a same-tenant peer probe never binds via the owner page (C62: team-visible views)', () => {
    assert.notEqual(verdict({ prober: PEER }), 'confirmed')
  })
  it('two distinct owner show pages echoing the canary (a sidebar) are ambiguous', () => {
    const sidebar: Spec = {
      id: 'owner_other',
      seq: 13,
      actor: OWNER,
      path: '/submissions/41/',
      status: 200,
      html: `<html><body><aside>${CANARY}</aside></body></html>`,
      fp: 'fp-b0',
    }
    assert.equal(verdict({ later: [sidebar] }), 'effect_policy_open')
  })
  it('an id the create redirect declares is left to the PRG bindings (no re-binding)', () => {
    // A Location naming the id on another origin (or ambiguously) is a PRG clean twin; this anchor never rescues it.
    assert.equal(
      verdict({ create: { headers: { location: 'http://other.example/submissions/42/' } } }),
      'effect_policy_open',
    )
    assert.equal(
      verdict({ create: { headers: { location: '/submissions/42/, /submissions/43/' } } }),
      'effect_policy_open',
    )
  })
  it('a refused PRG never falls through to the owner show-page anchor (OB sign-off gap 2)', () => {
    // The create's PRG `Location` declares object 43; the owner page and the probe read 42 (a pre-existing view that
    // renders the new title). The k2 PRG leg refuses (42 is not the created node), and that refusal is final: the legacy
    // owner-readback anchor never re-binds 42 (before the fix it did, and this clean twin confirmed).
    assert.equal(verdict({ create: { headers: { location: '/submissions/43/' } } }), 'effect_policy_open')
  })
  it('another mutation redirected to the id without naming it (a re-issued container) rejects', () => {
    const again: Spec = {
      id: 'owner_again',
      seq: 13,
      actor: OWNER,
      method: 'POST',
      path: '/submissions/start/',
      status: 302,
      form: 'title=second',
      headers: { location: SHOW },
      fp: 'fp-b0',
    }
    assert.equal(verdict({ later: [again] }), 'effect_policy_open')
  })
  it('a readback on another credential lineage never anchors', () => {
    assert.equal(verdict({ readback: { fp: 'fp-b-other' } }), 'effect_policy_open')
  })
})

describe('CANARY10 read-mode HTML anchor R3-05 FP parity pin', () => {
  for (const id of [
    'r305-created-id-html-read-anon-page-fp',
    'r305-created-id-html-read-prober-entitled-fp',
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
      assert.match(sig.signature, /^tenancy_canary\//)
    })
})
