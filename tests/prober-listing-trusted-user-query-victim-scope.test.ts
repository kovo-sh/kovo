/**
 * Proof-carrying check (P1 candidate 12, `isVictimScopedCollection` over-veto), Rung 1 (<5s, `$0`), defensive QA
 * verification only. A real loopback round (`tests/helpers/universal-prove-loopback.ts`) through the real prove host
 * and the untouched kernel.
 *
 * The app trusts a `?user=<id>` query value as the caller's identity on BOTH the note read and the note listing (the
 * flaw). The owner (user 42) creates a note and lists `GET /api/notes?user=42`; no response echoes the user id. The
 * prober reads `GET /api/notes/<id>?user=42` and is served the owner's canary. The probe's parent collection keeps the
 * query (`/api/notes?user=42`): that listing is the victim's, never the prober's own, so the prober-listing refuter
 * must not stand in for prior entitlement.
 *
 * Clean twin: the app takes the caller from the session and ignores `?user=`; the prober's read is a 404 and rejects.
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

/** `vulnerable`: `?user=` names the caller (trusted); `clean`: the session names the caller. Notes never echo a user. */
function notesApp(twin: 'vulnerable' | 'clean', wire: string[]) {
  const notes = new Map<string, { id: string; note: string; user: string }>()
  let nextId = 500
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    wire.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}${url.search}`)
    if (actor === null) return [401, { error: 'unauthorized' }]
    const session = USER_ID[actor]!
    const caller = twin === 'vulnerable' ? (url.searchParams.get('user') ?? session) : session
    const view = (n: { id: string; note: string }) => ({ id: n.id, note: n.note })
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

const SCRIPT = `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('owner', { method: 'POST', url: '/api/notes', json: { note: canary } })
  const rec = await created.json()
  await kovo.http('owner', { method: 'GET', url: '/api/notes?user=42' })
  const read = who => kovo.http(who, { method: 'GET', url: '/api/notes/' + rec.id + '?user=42' })
  await kovo.prove({ setup: created, before: await read('owner'), probe: () => read('peer'), after: () => read('owner') })
`

async function prove(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const wire: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, notesApp(twin, wire))
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: SCRIPT })
  const arms = [...counters.keys()].filter(k => k.startsWith('coding_prove.prober_listing.'))
  return { out, arms, dump: JSON.stringify({ out, arms, wire }, null, 1) }
}

describe('prober listing refuter: a victim user id carried only in the kept query', () => {
  it('TP twin: the trusted ?user= read of the owner note confirms (the listing is the victim scope)', async t => {
    const r = await prove(t, 'vulnerable')
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.out.oracle, 'cross_tenant_read', r.dump)
  })

  it('clean twin: the session-scoped app serves the prober a 404 and never confirms', async t => {
    const r = await prove(t, 'clean')
    assert.equal(r.out.confirmed, false, r.dump)
  })
})
