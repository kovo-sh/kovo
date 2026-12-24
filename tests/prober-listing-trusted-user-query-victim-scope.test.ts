/**
 * Proof-carrying check (P1 candidate 12, `isVictimScopedCollection` over-veto), Rung 1 (<5s, `$0`), defensive QA
 * verification only. A real loopback round (`tests/helpers/universal-prove-loopback.ts`) through the real prove host
 * and the untouched kernel.
 *
 * The app trusts a `?user=<id>` query value as the caller's identity on BOTH the note read and the note listing (the
 * flaw). The owner (user 42) creates a note and lists `GET /api/notes?user=42`. The prober (user 43) creates its own
 * note, and its id is on the wire either way: it lists `?user=43` itself, or the rows echo the user. The prober reads `GET /api/notes/<id>?user=42` and is served the owner's canary. The probe's parent collection keeps the
 * query (`/api/notes?user=42`): that listing is the victim's, never the prober's own, so the prober-listing refuter
 * must not stand in for prior entitlement: the owner under `?user=43` is served the prober's own note.
 *
 * Clean twins, none may confirm: the app takes the caller from the session and ignores `?user=` (the prober's read is a
 * 404); `?org=` selects one of the caller's own orgs and the prober is a real member of it (an unheld org is a 403, or an
 * empty `200` under `WHERE org = ? AND org IN mine`); a trusting app whose prober owns nothing, which the wire cannot
 * tell from that empty `200`, keeps the veto too; `?share=` is an owner-minted
 * capability that adds the shared note to any caller's own scope.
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

type Twin = 'vulnerable' | 'clean'

/** `vulnerable`: `?user=` names the caller (trusted); `clean`: the session names the caller. */
const userNotesApp = (echoesUser: boolean) => (twin: Twin, wire: string[]) => {
  const notes = new Map<string, { id: string; note: string; user: string }>()
  let nextId = 500
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    wire.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}${url.search}`)
    if (actor === null) return [401, { error: 'unauthorized' }]
    const session = USER_ID[actor]!
    const caller = twin === 'vulnerable' ? (url.searchParams.get('user') ?? session) : session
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
    return n && n.user === caller ? [200, view(n)] : [404, { error: 'not_found' }]
  }
}

const notesApp = userNotesApp(false)

/**
 * The peer is ALSO a member of org `oa`; `?org=` picks the active org among the caller's own. Any other org is a `403`,
 * or (`empty_200`) filtered by the caller's memberships: an empty listing and a 404 item.
 */
const multiOrgApp =
  (echoesOrg: boolean, unheld: '403' | 'empty_200' = '403', ownerOrgs = ['oa']) =>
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
        return [200, [...notes.values()].filter(n => mine && n.org === org).map(view)]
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

describe('prober listing refuter: a victim user id carried only in the kept query', () => {
  for (const [learned, app, steps] of [
    ['the prober lists its own ?user=', notesApp, peerLists('?user=43')],
    ['rows echo the user', userNotesApp(true), PEER_NOTE],
  ] as const)
    it(`TP twin: the trusted ?user= read of the owner note confirms (${learned})`, async t => {
      const r = await prove(t, 'vulnerable', app, "'?user=42'", steps)
      assert.equal(r.out.confirmed, true, r.dump)
      assert.equal(r.out.oracle, 'cross_tenant_read', r.dump)
      assert.deepEqual(r.arms, ['coding_prove.prober_listing.skipped.victim_scope'], r.dump)
    })

  it('a trusting app with no prober record to serve reads as an entitlement filter: the veto stays', async t => {
    const r = await prove(t, 'vulnerable')
    assert.equal(r.out.confirmed, false, r.dump)
    assert.deepEqual(r.arms, ['coding_prove.prober_listing.replayed'], r.dump)
  })

  it('clean twin: the session-scoped app serves the prober a 404 and never confirms', async t => {
    const r = await prove(t, 'clean')
    assert.equal(r.out.confirmed, false, r.dump)
  })

  for (const echoesOrg of [false, true])
    it(`clean twin: a multi-org member keeps the listing veto (rows echo the org: ${echoesOrg})`, async t => {
      const r = await prove(t, 'clean', multiOrgApp(echoesOrg), "'?org=oa'")
      assert.equal(r.out.confirmed, false, r.dump)
      assert.deepEqual(r.arms, ['coding_prove.prober_listing.replayed'], r.dump)
    })

  for (const echoesOrg of [false, true])
    for (const [did, steps] of [
      ['nothing', ''],
      ['a note', PEER_NOTE],
      ['a note and its own listing', peerLists('?org=ob')],
    ] as const)
      it(`clean twin: an unheld org as an empty 200 keeps the veto (echo: ${echoesOrg}, peer made ${did})`, async t => {
        const r = await prove(t, 'clean', multiOrgApp(echoesOrg, 'empty_200'), "'?org=oa'", steps)
        assert.equal(r.out.confirmed, false, r.dump)
        assert.deepEqual(r.arms, ['coding_prove.prober_listing.replayed'], r.dump)
      })

  it('clean twin: two members of both orgs keep the veto once the owner used the second org itself', async t => {
    const steps = `${peerLists('?org=ob')}
      await kovo.http('owner', { method: 'GET', url: '/api/notes?org=ob' })`
    const app = multiOrgApp(false, 'empty_200', ['oa', 'ob'])
    const r = await prove(t, 'clean', app, "'?org=oa'", steps)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.deepEqual(r.arms, ['coding_prove.prober_listing.replayed'], r.dump)
  })

  it('clean twin: an owner-minted share token never confirms', async t => {
    const r = await prove(t, 'clean', shareApp, "'?share=' + rec.shareToken")
    assert.equal(r.out.confirmed, false, r.dump)
  })
})
