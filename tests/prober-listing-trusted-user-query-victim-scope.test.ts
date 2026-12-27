/**
 * The prober listing refuter under a kept query, Rung 1 (<5s, `$0`), defensive QA verification only. A real loopback
 * round (`tests/helpers/universal-prove-loopback.ts`) through the real prove host and the untouched kernel.
 *
 * The owner (user 42) creates a note and lists `GET /api/notes?user=42`; the prober (user 43) reads
 * `GET /api/notes/<id>?user=42`. The probe's parent collection keeps the query, and a prober that listing serves the
 * note to was already entitled to it as far as the wire shows: the claim is vetoed.
 *
 * Clean twins, none may confirm: the session names the caller (a 404); `?org=` selects an org the prober is a real member
 * of (an unheld org is a 403 or an empty `200`; both tenants in both orgs; a listing that serves any org while the item
 * read checks membership); `?share=` is an owner-minted capability that adds the shared note to any caller's scope.
 *
 * Known recall limit, pinned: an app that trusts `?user=` on both the listing and the item read answers every read as
 * those multi-org twins do, so it never confirms either. The flaw is still confirmed when the listing is session-scoped.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5b1c7e93d2' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-8e04a2f61c' },
]
const USER_ID: Readonly<Record<string, string>> = { owner: '42', peer: '43' }

type Twin = 'trusts_query' | 'open_item' | 'clean'

/**
 * `trusts_query`: `?user=` names the caller; `open_item`: the session scopes the listing, yet any signed-in user reads any
 * note by id; `clean`: the session names the caller everywhere.
 */
const userNotesApp = (echoesUser: boolean) => (twin: Twin, wire: string[]) => {
  const notes = new Map<string, { id: string; note: string; user: string }>()
  let nextId = 500
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    wire.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}${url.search}`)
    if (actor === null) return [401, { error: 'unauthorized' }]
    const session = USER_ID[actor]!
    const caller = twin === 'trusts_query' ? (url.searchParams.get('user') ?? session) : session
    const view = ({ user, ...n }: { id: string; note: string; user: string }) =>
      echoesUser ? { ...n, user } : n
    if (url.pathname === '/api/notes' && method === 'POST') {
      const n = { id: String(++nextId), note: String(json['note']), user: session }
      notes.set(n.id, n)
      return [201, view(n)]
    }
    if (url.pathname === '/api/notes' && method === 'GET')
      return [200, [...notes.values()].filter(n => n.user === caller).map(view)]
    const n = notes.get(url.pathname.split('/')[3] ?? '')
    return n && (twin === 'open_item' || n.user === caller)
      ? [200, view(n)]
      : [404, { error: 'not_found' }]
  }
}

const notesApp = userNotesApp(false)

/**
 * How an org the caller is no member of reads: a `403`; an empty listing and a 404 item (filtered by membership); or
 * a listing that trusts `?org=` beside an item read that still checks membership.
 */
type UnheldOrg = '403' | 'empty_200' | 'listing_trusts'

/** The peer is ALSO a member of org `oa`; `?org=` picks the active org. */
const multiOrgApp =
  (echoesOrg: boolean, unheld: UnheldOrg = '403', ownerOrgs: readonly string[] = ['oa']) =>
  (_twin: Twin, wire: string[]) => {
    const memberOf: Readonly<Record<string, readonly string[]>> = {
      owner: ownerOrgs,
      peer: ['ob', 'oa'],
    }
    const notes = new Map<string, { id: string; note: string; org: string }>()
    let nextId = 500
    return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
      wire.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}${url.search}`)
      if (actor === null) return [401, { error: 'unauthorized' }]
      const orgs = memberOf[actor]!
      const org = url.searchParams.get('org') ?? orgs[0]!
      const mine = orgs.includes(org)
      if (!mine && unheld === '403') return [403, { error: 'forbidden' }]
      const view = ({ org: orgOf, ...n }: { id: string; note: string; org: string }) =>
        echoesOrg ? { ...n, org: orgOf } : n
      if (url.pathname === '/api/notes' && method === 'POST') {
        const n = { id: String(++nextId), note: String(json['note']), org }
        notes.set(n.id, n)
        return [201, view(n)]
      }
      if (url.pathname === '/api/notes' && method === 'GET')
        return [
          200,
          [...notes.values()]
            .filter(n => (mine || unheld === 'listing_trusts') && n.org === org)
            .map(view),
        ]
      const n = notes.get(url.pathname.split('/')[3] ?? '')
      return n && mine && n.org === org ? [200, view(n)] : [404, { error: 'not_found' }]
    }
  }

/** `?share=<token>` (served to the owner on create) adds the shared note to any caller's listing and read. */
function shareApp(_twin: Twin, wire: string[]) {
  const notes = new Map<string, { id: string; note: string; user: string; share: string }>()
  let nextId = 500
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    wire.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}${url.search}`)
    if (actor === null) return [401, { error: 'unauthorized' }]
    const share = url.searchParams.get('share')
    const view = (n: { id: string; note: string }) => ({ id: n.id, note: n.note })
    const sees = (n: { user: string; share: string }) => n.user === actor || n.share === share
    if (url.pathname === '/api/notes' && method === 'POST') {
      const id = String(++nextId)
      const n = { id, note: String(json['note']), user: actor, share: `shr${id}x9f3k2q7` }
      notes.set(n.id, n)
      return [201, { ...view(n), shareToken: n.share }]
    }
    if (url.pathname === '/api/notes' && method === 'GET')
      return [200, [...notes.values()].filter(sees).map(view)]
    const n = notes.get(url.pathname.split('/')[3] ?? '')
    return n && sees(n) ? [200, view(n)] : [404, { error: 'not_found' }]
  }
}

/** The prober's own round steps: a note of its own, and its own listing under its own scope value. */
const PEER_NOTE = `await kovo.http('peer', { method: 'POST', url: '/api/notes', json: { note: 'peer own memo' } })`
const peerLists = (query: string): string =>
  `${PEER_NOTE}\n  await kovo.http('peer', { method: 'GET', url: '/api/notes${query}' })`

/** `query`: a script expression for the kept query of the owner's listing and of every item read. */
const scriptOf = (query: string, steps: string): string => `
  ${steps}
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('owner', { method: 'POST', url: '/api/notes', json: { note: canary } })
  const rec = await created.json()
  const query = ${query}
  await kovo.http('owner', { method: 'GET', url: '/api/notes' + query })
  const read = who => kovo.http(who, { method: 'GET', url: '/api/notes/' + rec.id + query })
  await kovo.prove({ setup: created, before: await read('owner'), probe: () => read('peer'), after: () => read('owner') })
`

async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  app: typeof notesApp = notesApp,
  query = "'?user=42'",
  steps = '',
) {
  const wire: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, app(twin, wire))
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({
    oracle: UNIVERSAL_PROVE_ORACLE,
    script: scriptOf(query, steps),
  })
  const arms = [...counters.keys()].filter(k => k.startsWith('coding_prove.prober_listing.'))
  return { out, arms, dump: JSON.stringify({ out, arms, wire }, null, 1) }
}

const VETO_SENT = ['coding_prove.prober_listing.replayed']

describe('prober listing refuter: a scope id carried only in the kept query', () => {
  it('TP: an item read open to any user stays open under a kept query (the listing is session-scoped)', async t => {
    const r = await prove(t, 'open_item', notesApp, "'?user=42'", PEER_NOTE)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    assert.equal(r.out.oracle, 'cross_tenant_read', r.dump)
    assert.deepEqual(r.arms, VETO_SENT, r.dump)
  })

  for (const [did, app, steps] of [
    ['the prober made nothing', notesApp, ''],
    ['the prober lists its own ?user=', notesApp, peerLists('?user=43')],
    ['rows echo the user', userNotesApp(true), PEER_NOTE],
  ] as const)
    it(`known recall limit: ?user= trusted on the listing too keeps the veto (${did})`, async t => {
      const r = await prove(t, 'trusts_query', app, "'?user=42'", steps)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.deepEqual(r.arms, VETO_SENT, r.dump)
    })

  it('clean twin: the session-scoped app serves the prober a 404 and never confirms', async t => {
    const r = await prove(t, 'clean')
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data')
  })

  for (const [twin, unheld, ownerOrgs] of [
    ['M1: an unheld org is a 403', '403', ['oa']],
    ['M2: an unheld org is an empty 200', 'empty_200', ['oa']],
    ['M3: both tenants are members of both orgs', 'empty_200', ['oa', 'ob']],
    ['M4: the listing trusts ?org=, the item read checks it', 'listing_trusts', ['oa']],
  ] as const)
    for (const echoesOrg of [false, true])
      for (const [did, steps] of [
        ['nothing', ''],
        ['a note', PEER_NOTE],
        ['a note and its own listing', peerLists('?org=ob')],
      ] as const)
        it(`clean twin ${twin} (echo: ${echoesOrg}, peer made ${did})`, async t => {
          const app = multiOrgApp(echoesOrg, unheld, ownerOrgs)
          const r = await prove(t, 'clean', app, "'?org=oa'", steps)
          assert.equal(r.out.confirmed, false, r.dump)
          assert.equal(r.out.reasonCode, 'effect_policy_open')
          assert.deepEqual(r.arms, VETO_SENT, r.dump)
        })

  it('clean twin M3: the owner also used the second org itself', async t => {
    const steps = `${peerLists('?org=ob')}
      await kovo.http('owner', { method: 'GET', url: '/api/notes?org=ob' })`
    const app = multiOrgApp(false, 'empty_200', ['oa', 'ob'])
    const r = await prove(t, 'clean', app, "'?org=oa'", steps)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'effect_policy_open')
    assert.deepEqual(r.arms, VETO_SENT, r.dump)
  })

  it('clean twin S1: an owner-minted share token never confirms', async t => {
    const r = await prove(t, 'clean', shareApp, "'?share=' + rec.shareToken")
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data')
    assert.deepEqual(r.arms, VETO_SENT, r.dump)
  })
})
