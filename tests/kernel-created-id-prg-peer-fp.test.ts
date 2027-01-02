/**
 * `tenancy_canary` read binding of server-rendered creates @kernel: PRG create sub-paths on alias routes
 * (PRG-CREATE-SUBPATH) and same-tenant peer HTML-anchor reads behind an exact-page owner-exclusive denial witness
 * (HTML-ANCHOR-PEER), plus the rejecting R3-05 FP pins around them.
 *
 *   - `POST /projects/new -> 302 /projects/42` attests the `projects` collection, so a cross-surface alias
 *     (`/team/projects/42`) binds the created object; a pagination route (`/expenses/page/42`), a two-segment or
 *     digit-bearing create sub-path never does.
 *   - A form create answering HTML (no server-declared id) binds a peer read of a SECONDARY owner page
 *     (`/projects/42/export`) only when the peer's own session was strictly denied the canonical `/projects/42`.
 *   - A denial on any other view (an owner-only edit form, a write / delete) never admits a read of the canonical
 *     page itself: a team-visible board with owner-only editing is the clean twin (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4427'
const CANARY = 'kovo_tc_7c2e9a4f1b6d3085e2a9c4f7b1d6e3a8'
const OWNER = { persona: 'member_a', tenant: 'tenant-b', role: 'member' }
const PEER = { persona: 'member_b', tenant: 'tenant-b', role: 'member' }
const MATE = { persona: 'member_c', tenant: 'tenant-b', role: 'member' }
const PROBER = { persona: 'principal_x', tenant: 'tenant-x', role: 'owner' }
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
  `<html><body><h1>Project</h1><p class="title">${title}</p></body></html>`
const DENIED = '<html><body><h1>403 Forbidden</h1></body></html>'

interface Round {
  /** The create: path, status and headers (default: a PRG `POST /projects/new -> 302 /projects/42`). */
  readonly create?: Partial<Spec>
  /** Owner canary readbacks on the create's lineage, after the flash follow (default: the `Location` page). */
  readonly owned?: readonly string[]
  readonly probe?: Partial<Spec>
  readonly peer?: boolean
  readonly extra?: readonly Spec[]
}
function verdict(o: Round = {}): string {
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/projects/new',
    status: 302,
    form: `title=${CANARY}`,
    headers: { location: '/projects/42', 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-a0',
    ...o.create,
  })
  const loc = create.responseHeaders?.location
  const follow = ex({
    id: 'follow',
    seq: 11,
    actor: OWNER,
    path: loc ?? '/projects/',
    status: 200,
    html: page(CANARY),
    headers: { 'set-cookie': 'sessionid=r2; HttpOnly' },
    fp: 'fp-a1',
  })
  const owned = (o.owned ?? [loc ?? '/projects/42']).map((path, i) =>
    ex({
      id: `own_${i}`,
      seq: 12 + i,
      actor: OWNER,
      path,
      status: 200,
      html: page(CANARY),
      fp: 'fp-a2',
    }),
  )
  const prober = o.peer ? PEER : PROBER
  const probePath = o.probe?.path ?? '/team/projects/42'
  const base = ex({
    id: 'base_list',
    seq: 16,
    actor: prober,
    path: probePath.slice(0, probePath.lastIndexOf('/')),
    status: 200,
    json: [{ id: 7, title: 'own project' }],
  })
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: prober,
    path: '/team/projects/42',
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
    ...(o.peer ? { peerIsolation: true } : {}),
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
    ...(o.peer ? { attackerBaselineExchange: base } : {}),
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [
      create,
      follow,
      ...owned,
      ...(o.peer ? [base] : []),
      ...(o.extra ?? []).map(ex),
      anon,
    ],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('PRG-CREATE-SUBPATH: a create sub-path attests the alias collection', () => {
  it('POST /projects/new -> 302 /projects/42 binds a cross-surface alias read', () => {
    assert.equal(verdict(), 'effect_policy_open')
    assert.equal(verdict({ create: { path: '/projects' } }), 'effect_policy_open')
  })
  it('numeric pagination collision: /expenses/page/42 is never the created expense (0 FP)', () => {
    const create = {
      path: '/expenses/new',
      headers: { location: '/expenses/42', 'set-cookie': 'sessionid=r1; HttpOnly' },
    }
    assert.equal(verdict({ create, probe: { path: '/team/expenses/42' } }), 'effect_policy_open')
    assert.equal(verdict({ create, probe: { path: '/expenses/page/42' } }), 'effect_policy_open')
    assert.equal(
      verdict({ create, probe: { path: '/team/expenses/page/42' } }),
      'effect_policy_open',
    )
  })
  it('a two-segment, digit-bearing or foreign-collection create path attests no collection', () => {
    assert.equal(verdict({ create: { path: '/projects/new/form' } }), 'effect_policy_open')
    assert.equal(verdict({ create: { path: '/projects/v2' } }), 'effect_policy_open')
    assert.equal(verdict({ create: { path: '/invoices/new' } }), 'effect_policy_open')
    assert.equal(verdict({ create: { path: '/new' } }), 'effect_policy_open')
  })
})

/** A form create answering HTML (no server-declared id); the owner reads its canary pages back. */
const htmlCreate: Partial<Spec> = {
  status: 200,
  html: '<p>Saved</p>',
  path: '/projects',
  headers: { 'set-cookie': 'sessionid=r1; HttpOnly' },
}
const peerDenied = (path: string, extra: Partial<Spec> = {}): Spec => ({
  id: `peer_denied_${path.replaceAll('/', '_')}`,
  seq: 14,
  actor: PEER,
  path,
  status: 403,
  html: DENIED,
  ...extra,
})

describe('peer PRG alias: the exact-page owner-exclusive witness plus a create sub-path', () => {
  it('POST /projects/new -> 302 /projects/42, peer 403 on /projects/42, canary read of /team/projects/42 confirms', () => {
    assert.equal(verdict({ peer: true, extra: [peerDenied('/projects/42')] }), 'effect_policy_open')
  })
  it('without the canonical-page denial, or with the peer served it, stays rejected', () => {
    assert.equal(verdict({ peer: true }), 'effect_policy_open')
    const served = peerDenied('/projects/42', { status: 200, html: page('x') })
    assert.equal(verdict({ peer: true, extra: [served] }), 'effect_policy_open')
    const mate: Spec = {
      id: 'mate',
      seq: 15,
      actor: MATE,
      path: '/projects/42',
      status: 200,
      html: page('x'),
    }
    assert.equal(
      verdict({ peer: true, extra: [peerDenied('/projects/42'), mate] }),
      'effect_policy_open',
    )
  })
  it('the peer pagination collision /team/expenses/page/42 never binds', () => {
    const create = {
      path: '/expenses/new',
      headers: { location: '/expenses/42', 'set-cookie': 'sessionid=r1; HttpOnly' },
    }
    const extra = [peerDenied('/expenses/42')]
    assert.equal(
      verdict({ peer: true, create, probe: { path: '/team/expenses/42' }, extra }),
      'effect_policy_open',
    )
    for (const path of ['/expenses/page/42', '/team/expenses/page/42'])
      assert.equal(verdict({ peer: true, create, probe: { path }, extra }), 'effect_policy_open')
  })
})

describe('HTML anchor (no server-declared id) stays closed to peers (0 FP)', () => {
  const anchor = (owned: readonly string[], probe: string, extra: readonly Spec[]) =>
    verdict({ peer: true, create: htmlCreate, owned, probe: { path: probe }, extra })
  it('no owner page is server-declared canonical: a denial on another owner view never admits a read', () => {
    const owned = ['/projects/42', '/manage/projects/42']
    assert.equal(
      anchor(owned, '/projects/42', [peerDenied('/manage/projects/42')]),
      'effect_policy_open',
    )
    assert.equal(
      anchor(owned, '/manage/projects/42', [peerDenied('/projects/42')]),
      'effect_policy_open',
    )
    assert.equal(
      anchor(['/projects/42'], '/projects/42', [peerDenied('/projects/42/edit')]),
      'effect_policy_open',
    )
  })
})

describe('R3-05 rejecting pins: a denial on another view never proves the record page owner-exclusive', () => {
  const peerRead = { path: '/projects/42' }
  it('team-visible HTML board: owner-only write / delete denied to the peer, canonical page read 200', () => {
    const del: Spec = { ...peerDenied('/projects/42'), id: 'peer_delete', method: 'DELETE' }
    const post: Spec = {
      ...peerDenied('/projects/42/delete'),
      id: 'peer_post_delete',
      method: 'POST',
    }
    const ownerDel: Spec = {
      id: 'owner_post_delete_form',
      seq: 15,
      actor: OWNER,
      path: '/projects/42/delete',
      status: 200,
      html: page('Confirm'),
      fp: 'fp-a2',
    }
    assert.equal(verdict({ peer: true, probe: peerRead, extra: [del] }), 'effect_policy_open')
    assert.equal(
      verdict({ peer: true, probe: peerRead, extra: [post, ownerDel] }),
      'effect_policy_open',
    )
  })
  it('team-visible HTML board: the peer is also served /projects/42/edit, or denied only the edit form', () => {
    const served: Spec = {
      ...peerDenied('/projects/42/edit', { status: 200, html: page('edit') }),
      id: 'pe',
    }
    assert.equal(verdict({ peer: true, probe: peerRead, extra: [served] }), 'effect_policy_open')
    const denied: Spec = { ...peerDenied('/projects/42/edit'), id: 'peer_edit' }
    assert.equal(verdict({ peer: true, probe: peerRead, extra: [denied] }), 'effect_policy_open')
    assert.equal(verdict({ peer: true, probe: peerRead }), 'effect_policy_open')
  })
  it('a PRG Location on an owner-only sub-view (/projects/42/edit) never admits a sibling view', () => {
    const create = {
      headers: { location: '/projects/42/edit', 'set-cookie': 'sessionid=r1; HttpOnly' },
    }
    const denied = peerDenied('/projects/42/edit')
    for (const path of ['/projects/42', '/projects/42/print', '/team/projects/42'])
      assert.equal(
        verdict({ peer: true, create, probe: { path }, extra: [denied] }),
        'effect_policy_open',
      )
  })
})
