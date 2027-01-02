/**
 * `temporal_revocation` when the replayed read is a `POST` (a GraphQL query): the host sends the replay again after its
 * copies, and the first send is that same read, never an unknown write in the window. Real in-process seam (broker,
 * prove host, kernel) and a 127.0.0.1 target. Written for `recall-109c8e7472`; not the `agents/bh-proof-77a954983-4`
 * original.
 *
 * TP: the query still serves an ended session id, needing both cookies of the login or the session id alone.
 * Clean twins: the logout ends the session id there too, or the query reads a signed token no logout ends.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { buffer } from 'node:stream/consumers'
import { describe, test } from 'node:test'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface Hooks {
  readonly after: (fn: () => unknown) => void
}
interface Asked {
  readonly line: string
  readonly body: string
  readonly cookies: ReadonlyMap<string, string>
  /** Whether the session id sent is one the logout has not ended. */
  readonly live: boolean
  /** Whether the session id sent was ever issued. */
  readonly issued: boolean
}
type Answer = readonly [status: number, value: unknown]
/** `lost`: the connection closes without an answer. */
type Route = (r: Asked) => Answer | 'lost'

const COUNTER = 'coding_prove.temporal_revocation.credential_ablation.'
const PEOPLE = ['alice', 'bob'] as const
const DENIED: Answer = [401, { error: 'sign in first' }]

/** Proves `script` against an application of two-cookie logins (`sid` and `second`) whose routes `route` answers. */
async function prove(t: Hooks, second: string, route: Route, script: string) {
  const issued = new Set<string>()
  const live = new Set<string>()
  const wire: string[] = []
  const signIn = (persona: string): Record<string, string> => {
    const tail = `${persona}-${issued.size + 1}-${'a'.repeat(16)}`
    const sid = `sid-${tail}`
    issued.add(sid)
    live.add(sid)
    return { sid, [second]: `${second}-${tail}` }
  }
  const server = createServer(async (req, res) => {
    const body = (await buffer(req)).toString()
    const cookies = new Map(
      (req.headers.cookie ?? '')
        .split('; ')
        .filter(Boolean)
        .map(pair => pair.split('=', 2) as [string, string]),
    )
    const line = `${req.method} ${req.url}`
    const sid = cookies.get('sid') ?? ''
    const asked = { line, body, cookies, live: live.has(sid), issued: issued.has(sid) }
    const answer = line === 'POST /logout' && asked.live ? ([204, null] as const) : route(asked)
    if (answer === 'lost') {
      wire.push(`${line} [${[...cookies.keys()].sort().join('+')}] lost`)
      req.socket.destroy()
      return
    }
    const [status, value] = answer
    if (line === 'POST /logout') live.delete(sid)
    wire.push(`${line} [${[...cookies.keys()].sort().join('+')}] ${status}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(status === 204 ? '' : JSON.stringify(value))
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(
    () => new Promise<void>(done => (server.closeAllConnections(), server.close(() => done()))),
  )
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: Object.fromEntries(
      PEOPLE.map(id => [id, { headers: {}, cookies: signIn(id), tenant: 't1', role: 'member' }]),
    ),
    mintIsolatedSession: async ({ personaHandle }) => {
      const persona = PEOPLE.find(p => personaHandle.includes(p))
      assert.ok(persona, personaHandle)
      const pairs = Object.entries(signIn(persona)).map(pair => pair.join('='))
      return mintedLogin({ headers: { Cookie: pairs.join('; ') } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args: { revocationKind: 'logout' },
    script,
  })
  const count = (leg: string) => rt.counters()[COUNTER + leg] ?? 0
  const unanswered = Object.keys(rt.counters()).filter(k => k.startsWith(`${COUNTER}send_failed.`))
  return { out, count, unanswered, seen: `${JSON.stringify(out)}\n${wire.join('\n')}` }
}

const SCRIPT = `
const a = kovo.user('alice')
const query = { method: 'POST', json: { query: 'query Me { me { email plan } }' } }
await kovo.control('baselineAuthRead', () => a.fetch('/graphql', query))
await kovo.control('effectBefore', () => a.fetch('/api/settings'))
await kovo.control('revocationEvent', () => a.fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => a.fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('/graphql', query))
await kovo.control('postRevokeReplay', () => a.fetch('/graphql', query))`

const app =
  (queryServes: (r: Asked) => boolean) =>
  (r: Asked): Answer => {
    if (r.line === 'GET /api/settings') return r.live ? [200, { theme: 'dark' }] : DENIED
    if (r.line === 'POST /graphql' && r.body.includes('query Me') && queryServes(r))
      return [200, { data: { me: { email: 'alice.private@example.com', plan: 'gold' } } }]
    return DENIED
  }

describe('a replayed read sent as a POST', () => {
  test('TP: the query needs both cookies (each left out once)', async t => {
    const serves = (r: Asked) => r.issued && r.cookies.has('device')
    const { out, count, seen } = await prove(t, 'device', app(serves), SCRIPT)
    assert.ok(count('all_needed') >= 1, seen)
    assert.equal(out.confirmed, true, seen)
  })

  test('TP: the query needs the session id alone (sent alone in a re-proof)', async t => {
    const { out, count, seen } = await prove(
      t,
      'device',
      app(r => r.issued),
      SCRIPT,
    )
    assert.equal(out.confirmed, true, seen)
    assert.equal(count('subset_confirmed'), 1, seen)
  })

  test('a copy the wire never answered is no refusal: the round settles without the arms', async t => {
    const answered = app(r => r.issued && r.cookies.has('device'))
    // Only the host's copies of the query send a login short of a cookie.
    const { out, count, unanswered, seen } = await prove(
      t,
      'device',
      r => (r.line === 'POST /graphql' && r.cookies.size === 1 ? 'lost' : answered(r)),
      SCRIPT,
    )
    assert.equal(out.confirmed, false, seen)
    assert.equal(unanswered.length, 1, seen)
    assert.equal(count('all_needed') + count('candidate_found') + count('none_needed'), 0, seen)
  })

  test('clean twin: the logout ends the session id everywhere', async t => {
    const { out, seen } = await prove(
      t,
      'device',
      app(r => r.live),
      SCRIPT,
    )
    assert.equal(out.confirmed, false, seen)
  })

  test('clean twin: the query reads a signed token that no logout ends', async t => {
    const { out, count, seen } = await prove(
      t,
      'token',
      app(r => r.cookies.has('token')),
      SCRIPT,
    )
    assert.equal(out.confirmed, false, seen)
    assert.equal(count('candidate_found'), 1, seen)
  })
})
