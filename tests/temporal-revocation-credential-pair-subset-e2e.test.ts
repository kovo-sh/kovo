/**
 * `temporal_revocation` on a login of three cookies whose ended session is still served on two of them, over the real
 * in-process seam (`createSeamScanRuntime`: real broker, prove host and kernel) and a 127.0.0.1 target.
 *
 * TP: after the logout `/api/me` still serves the session id beside its device cookie, and ignores the anti-forgery
 * cookie. The re-proof must send the pair alone before and after the logout (`isolated_subset`).
 * Clean twins: the logout ends the session id everywhere; or the page reads only a signed token beside the device
 * cookie, which no logout ends and which the effect read refuses on its own.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface Hooks {
  readonly after: (fn: () => unknown) => void
}
interface App {
  /** The cookies of one login. */
  readonly login: readonly string[]
  /** The cookies `/api/me` wants; it ignores the others. `device` here makes every signed-in route want it. */
  readonly pageNeeds: readonly string[]
  /** Whether `/api/me` serves an ended session (the flaw). */
  readonly keepsEnded: boolean
}

const COUNTER = 'coding_prove.temporal_revocation.credential_ablation.'
const PEOPLE = ['alice', 'bob'] as const
const SCRIPT = `
const a = kovo.user('alice')
await kovo.control('baselineAuthRead', () => a.fetch('/api/me'))
await kovo.control('effectBefore', () => a.fetch('/api/settings'))
await kovo.control('revocationEvent', () => a.fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => a.fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('/api/me'))
await kovo.control('postRevokeReplay', () => a.fetch('/api/me'))`

async function startApp(t: Hooks, app: App) {
  const live = new Set<string>()
  const wire: string[] = []
  let serial = 0
  const signIn = (persona: string): Record<string, string> => {
    const n = ++serial
    const cookies = Object.fromEntries(
      app.login.map(name => [name, `${name}-${persona}-${n}-${'a'.repeat(16)}`]),
    )
    live.add(cookies.sid!)
    return cookies
  }
  const server = createServer((req, res) => {
    req.resume()
    const cookies = new Map(
      (req.headers.cookie ?? '')
        .split('; ')
        .filter(Boolean)
        .map(pair => [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)]),
    )
    const line = `${req.method} ${req.url}`
    const answer = (status: number, value: unknown): void => {
      wire.push(`${line} [${[...cookies.keys()].sort().join('+')}] ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(status === 204 ? '' : JSON.stringify(value))
    }
    const signedIn =
      live.has(cookies.get('sid') ?? '') &&
      (!app.pageNeeds.includes('device') || cookies.has('device'))
    const denied = () => answer(401, { error: 'sign in first' })
    if (line === 'GET /api/settings') return signedIn ? answer(200, { theme: 'dark' }) : denied()
    if (line === 'GET /api/me') {
      const known = app.pageNeeds.every(name => cookies.has(name))
      const current = !app.pageNeeds.includes('sid') || app.keepsEnded || signedIn
      return known && current
        ? answer(200, { email: 'alice.private@example.com', plan: 'gold' })
        : denied()
    }
    if (line === 'POST /logout') {
      if (!signedIn) return denied()
      live.delete(cookies.get('sid')!)
      return answer(204, null)
    }
    return answer(404, { error: 'not found' })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(
    () => new Promise<void>(done => (server.closeAllConnections(), server.close(() => done()))),
  )
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, signIn, wire }
}

async function prove(t: Hooks, app: App) {
  const { origin, signIn, wire } = await startApp(t, app)
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: Object.fromEntries(
      PEOPLE.map(id => [id, { headers: {}, cookies: signIn(id), tenant: 't1', role: 'member' }]),
    ),
    mintIsolatedSession: async ({ personaHandle }) => {
      const persona = PEOPLE.find(p => personaHandle.includes(p))
      assert.ok(persona, personaHandle)
      const Cookie = Object.entries(signIn(persona))
        .map(([name, value]) => `${name}=${value}`)
        .join('; ')
      return mintedLogin({ headers: { Cookie } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args: { revocationKind: 'logout' },
    script: SCRIPT,
  })
  const count = (leg: string) => rt.counters()[COUNTER + leg] ?? 0
  return { out, count, wire, seen: `${JSON.stringify(out)}\n${wire.join('\n')}` }
}

const LOGIN = ['sid', 'device', 'csrftoken'] as const

describe('an ended session still served on part of a three-cookie login', () => {
  test('confirms when the page needs the session id alone', async t => {
    const app: App = { login: LOGIN, pageNeeds: ['sid'], keepsEnded: true }
    const { out, count, seen } = await prove(t, app)
    assert.equal(out.confirmed, true, seen)
    assert.equal(count('subset_confirmed'), 1, seen)
  })

  test('confirms when the page needs the session id and the device cookie', async t => {
    const app: App = { login: LOGIN, pageNeeds: ['sid', 'device'], keepsEnded: true }
    const { out, seen } = await prove(t, app)
    assert.equal(out.confirmed, true, seen)
  })
})

describe('clean twins never confirm', () => {
  test('the logout ends the session id everywhere', async t => {
    const app: App = { login: LOGIN, pageNeeds: ['sid', 'device'], keepsEnded: false }
    const { out, wire, seen } = await prove(t, app)
    assert.equal(out.confirmed, false, seen)
    assert.ok(wire.includes('GET /api/me [csrftoken+device+sid] 401'), seen)
  })

  test('the page reads a signed token that no logout ends', async t => {
    const login = ['sid', 'device', 'token']
    const app: App = { login, pageNeeds: ['token', 'device'], keepsEnded: false }
    const { out, count, seen } = await prove(t, app)
    assert.equal(out.confirmed, false, seen)
    assert.equal(count('candidate_found'), 1, seen)
    assert.equal(count('subset_confirmed'), 0, seen)
  })
})
