/**
 * `tenancy_canary` same-tenant peer read over a server-rendered PRG create @kernel (JUDGE-N3-302-PEER-DENIAL-AND-ALIAS).
 *
 * principal_b's form `POST /expense` answers `302 Location: /expense/42` and principal_b reads that page back (canary
 * echoed). Teammate principal_a, on the probe's own session, reads the canonical `/expense/42` and is redirected to a
 * denial page that the same session then reads and is answered a strict `403` (the owner-exclusive witness, N3-302), then
 * reads the namespaced alias `/team/expense/42` (baseline: its own `/team/expense` list), whose HTML echoes the canary: the peer
 * PRG binding is admitted and the claim confirms. A `/expense/42/receipt` sub-resource probe binds too, then stops at the
 * (unchanged) attacker-baseline gate, which needs an id-terminal probe template. Clean twins stay rejected: a login bounce (`/login?next=...`, or a login form answered `2xx`), a redirect to a
 * home page, a redirect never followed, a follow answered `401` or on another session, a cookie-resetting redirect, and any
 * `/<collection>/<word>/<id>` route (R3-05: `/expense/page/42` is a page parameter over a team list, never an action alias).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4421'
const CANARY = 'kovo_tc_9b2e4d6f8a1c3e5079b1d3f5a7c9e2b4'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member' }
const PEER = { persona: 'principal_a', tenant: 'tenant-b', role: 'member' }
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
  `<html><body><h1>Expense</h1><p class="title">${title}</p></body></html>`
const CANON = '/expense/42'
const DENIED = '<html><body><h1>403 Forbidden</h1></body></html>'

interface Round {
  /** The peer's canonical-page read (default: a `302` to `/forbidden`). */
  readonly witness?: Partial<Spec>
  /** The same session's follow of the redirect (null: none recorded). */
  readonly follow?: Partial<Spec> | null
  readonly probe?: Partial<Spec>
  /** The prober's baseline list path (default: the namespaced alias's own collection). */
  readonly baseline?: string
  readonly later?: readonly Spec[]
}
function verdict(o: Round = {}): string {
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/expense',
    status: 302,
    form: `title=${CANARY}`,
    headers: { location: CANON, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  const owned = { path: CANON, status: 200, actor: OWNER, html: page(CANARY) }
  const follow = ex({
    id: 'follow',
    seq: 11,
    ...owned,
    headers: { 'set-cookie': 'sessionid=r2; HttpOnly' },
    fp: 'fp-b1',
  })
  const readback = ex({ id: 'readback', seq: 12, ...owned, fp: 'fp-b2' })
  const witness = ex({
    id: 'peer_canon',
    seq: 14,
    actor: PEER,
    path: CANON,
    status: 302,
    headers: { location: '/forbidden' },
    ...o.witness,
  })
  const denial =
    o.follow === null
      ? []
      : [
          ex({
            id: 'peer_denied',
            seq: 15,
            actor: PEER,
            path: '/forbidden',
            status: 403,
            html: DENIED,
            ...o.follow,
          }),
        ]
  const base = ex({
    id: 'peer_list',
    seq: 16,
    actor: PEER,
    path: o.baseline ?? '/team/expense',
    status: 200,
    json: [{ id: 7, title: 'own expense' }],
  })
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: PEER,
    path: '/team/expense/42',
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
    transcript: [
      create,
      follow,
      readback,
      witness,
      ...denial,
      base,
      ...(o.later ?? []).map(ex),
      anon,
    ],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const RECEIPT = { path: `${CANON}/receipt` }

describe('N3-302 peer denial witness: a redirect landing on a strict 403 admits', () => {
  it('a peer 302 to a page the same session reads as 403, then a namespaced-alias canary read, confirms', () => {
    assert.equal(verdict(), 'effect_policy_open')
  })
  it('the same witness binds the /expense/42/receipt sub-resource (only the id-terminal baseline gate remains)', () => {
    assert.equal(verdict({ probe: RECEIPT, baseline: '/expense' }), 'effect_policy_open')
    assert.equal(
      verdict({ probe: RECEIPT, baseline: '/expense', follow: null }),
      'effect_policy_open',
    )
  })
  it('a 303 or an absolute same-origin Location is the same witness', () => {
    assert.equal(verdict({ witness: { status: 303 } }), 'effect_policy_open')
    assert.equal(
      verdict({ witness: { headers: { location: `${ORIGIN}/forbidden` } } }),
      'effect_policy_open',
    )
  })
  it('the namespaced alias also binds through a strict 403 witness on the canonical page', () => {
    assert.equal(
      verdict({ witness: { status: 403, html: DENIED, headers: {} }, follow: null }),
      'effect_policy_open',
    )
  })
})

describe('N3-302 peer denial witness: clean-twin rejections (0 FP)', () => {
  it('a login bounce with a return-to query never stands in for the denial', () => {
    const login = '/login?next=/expense/42'
    const follow = { path: login, status: 200, html: '<form>Sign in</form>' }
    assert.equal(
      verdict({ witness: { headers: { location: login } }, follow }),
      'effect_policy_open',
    )
    assert.equal(
      verdict({ witness: { headers: { location: login } }, follow: { path: login } }),
      'effect_policy_open',
    )
  })
  it('a redirect to a login form or a home page answered 2xx is not a denial', () => {
    const login = { path: '/login', status: 200, html: '<form>Sign in</form>' }
    assert.equal(
      verdict({ witness: { headers: { location: '/login' } }, follow: login }),
      'effect_policy_open',
    )
    const home = { path: '/', status: 200, html: '<h1>Dashboard</h1>' }
    assert.equal(
      verdict({ witness: { headers: { location: '/' } }, follow: home }),
      'effect_policy_open',
    )
  })
  it('a redirect never followed, or followed to a 401 / 404, stays rejected', () => {
    assert.equal(verdict({ follow: null }), 'effect_policy_open')
    assert.equal(verdict({ follow: { status: 401 } }), 'effect_policy_open')
    assert.equal(verdict({ follow: { status: 404 } }), 'effect_policy_open')
  })
  it('a denial page the same session is also served 2xx is no strict denial', () => {
    const served: Spec = {
      id: 'peer_denied_2',
      seq: 17,
      actor: PEER,
      path: '/forbidden',
      status: 200,
      html: '<h1>Welcome</h1>',
    }
    assert.equal(verdict({ later: [served] }), 'effect_policy_open')
  })
  it('a follow on another session, another path, or naming the record stays rejected', () => {
    assert.equal(verdict({ follow: { fp: 'fp-principal_a-other' } }), 'effect_policy_open')
    assert.equal(verdict({ follow: { path: '/forbidden/x' } }), 'effect_policy_open')
    assert.equal(
      verdict({ follow: { html: '<p>403: expense 42 is private</p>' } }),
      'effect_policy_open',
    )
  })
  it('a cookie-resetting, cross-origin, multi-valued, or self redirect stays rejected', () => {
    const reset = { headers: { location: '/forbidden', 'set-cookie': 'sessionid=; Max-Age=0' } }
    assert.equal(verdict({ witness: reset }), 'effect_policy_open')
    assert.equal(
      verdict({ witness: { headers: { location: 'http://127.0.0.2:4421/forbidden' } } }),
      'effect_policy_open',
    )
    assert.equal(
      verdict({ witness: { headers: { location: '/forbidden, /x' } } }),
      'effect_policy_open',
    )
    assert.equal(
      verdict({ witness: { headers: { location: CANON } }, follow: { path: CANON } }),
      'effect_policy_open',
    )
  })
  it('an owner denial-shaped redirect on the record page vetoes, followed or not (R3-05: closed to everyone)', () => {
    const lock = {
      id: 'owner_locked',
      seq: 17,
      actor: OWNER,
      path: CANON,
      status: 302,
      fp: 'fp-b2',
    }
    const to = (location: string): Spec => ({ ...lock, headers: { location } })
    assert.equal(verdict({ later: [to('/forbidden')] }), 'effect_policy_open')
    assert.equal(verdict({ later: [to('/locked')] }), 'effect_policy_open')
    assert.equal(verdict({ later: [to('/login?next=/expense/42')] }), 'effect_policy_open')
  })
  it('a /<collection>/<word>/<id> route never binds, whatever the witness (R3-05: list parameters)', () => {
    const strict = { witness: { status: 403, html: DENIED, headers: {} }, follow: null }
    for (const path of ['/expense/clone/42', '/expense/page/42', '/expense/since/42']) {
      const baseline = path.slice(0, path.lastIndexOf('/'))
      assert.equal(verdict({ probe: { path }, baseline }), 'effect_policy_open', path)
      assert.equal(verdict({ ...strict, probe: { path }, baseline }), 'effect_policy_open', path)
    }
  })
  it('another collection, two inner segments, or another id never binds', () => {
    assert.equal(verdict({ probe: { path: '/team/invoice/42' } }), 'effect_policy_open')
    assert.equal(verdict({ probe: { path: '/invoice/clone/42' } }), 'effect_policy_open')
    assert.equal(verdict({ probe: { path: '/expense/clone/copy/42' } }), 'effect_policy_open')
    assert.equal(verdict({ probe: { path: '/team/expense/43' } }), 'effect_policy_open')
  })
})

describe('N3-302 R3-05 FP parity pins', () => {
  for (const id of [
    'r305-n3-302-peer-login-redirect-fp',
    'r305-review-n3-302-action-alias-collection-param-fp',
    'r305-n3-302-redirect-witness-collection-filter-fp',
    'r305-review-n3-302-owner-redirect-lock-fp',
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
