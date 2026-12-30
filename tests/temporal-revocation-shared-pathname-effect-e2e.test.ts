/**
 * `temporal_revocation` when the script reads one pathname twice before the logout, with different queries: the re-proof
 * must copy the read the script named `effectBefore`, never the earlier one. Real in-process seam (broker, prove host,
 * kernel) and a 127.0.0.1 target. Written for `recall-bdafc210f6`; not the `agents/bh-proof-77a954983-2` original.
 *
 * TP: `/api/me` still serves an ended session id and ignores the cookie beside it.
 * Clean twins: the logout ends the session id there too, or the page reads a signed token no logout ends.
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

const COUNTER = 'coding_prove.temporal_revocation.credential_ablation.'
const PEOPLE = ['alice', 'bob'] as const
const DENIED: Answer = [401, { error: 'sign in first' }]

/** Proves `script` against an application of two-cookie logins (`sid` and `second`) whose routes `route` answers. */
async function prove(t: Hooks, second: string, route: (r: Asked) => Answer, script: string) {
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
    const [status, value] = line === 'POST /logout' && asked.live ? [204, null] : route(asked)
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
  return { out, count, seen: `${JSON.stringify(out)}\n${wire.join('\n')}` }
}

const SCRIPT = `
const a = kovo.user('alice')
await a.fetch('/api/view?tab=help')
await kovo.control('baselineAuthRead', () => a.fetch('/api/me'))
await kovo.control('effectBefore', () => a.fetch('/api/view?tab=settings'))
await kovo.control('revocationEvent', () => a.fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => a.fetch('/api/view?tab=settings'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('/api/me'))
await kovo.control('postRevokeReplay', () => a.fetch('/api/me'))`

const app =
  (meServes: (r: Asked) => boolean) =>
  (r: Asked): Answer => {
    if (r.line === 'GET /api/view?tab=help') return [200, { help: 'how to sign in' }]
    if (r.line === 'GET /api/view?tab=settings') return r.live ? [200, { theme: 'dark' }] : DENIED
    if (r.line === 'GET /api/me' && meServes(r))
      return [200, { email: 'alice.private@example.com', plan: 'gold' }]
    return DENIED
  }

describe('two reads of one pathname before the logout', () => {
  test('TP: an ended session id still served confirms on the read the script named', async t => {
    const { out, count, seen } = await prove(
      t,
      'theme',
      app(r => r.issued),
      SCRIPT,
    )
    assert.equal(out.confirmed, true, seen)
    assert.equal(count('subset_confirmed'), 1, seen)
  })

  test('clean twin: the logout ends the session id everywhere', async t => {
    const { out, seen } = await prove(
      t,
      'theme',
      app(r => r.live),
      SCRIPT,
    )
    assert.equal(out.confirmed, false, seen)
  })

  test('clean twin: a signed token serves the page, and the help tab never stands for it', async t => {
    const { out, count, seen } = await prove(
      t,
      'token',
      app(r => r.cookies.has('token')),
      SCRIPT,
    )
    assert.equal(out.confirmed, false, seen)
    assert.equal(count('subset_not_served_before'), 1, seen)
  })
})
