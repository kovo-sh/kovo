/**
 * `temporal_revocation` on an application with rolling sessions: every served answer sends the session cookie again,
 * same value, with a new expiry. The login also holds an idle cookie that no route reads. Real in-process seam (broker,
 * prove host, kernel) and a 127.0.0.1 target; the script is sent once and the host sends the credential-ablation arms.
 *
 * TP: `/api/me` ends with the logout, while the private note is still served on the signed-out session id.
 * Clean twins: the note enforces the logout too, or the note is served on a signed token that no logout ends.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  ablationRequest,
  type AblationHop,
  readRound,
  subset,
  subsetHops,
} from './helpers/temporal-ablation-round.ts'

interface Hooks {
  readonly after: (fn: () => unknown) => void
}
interface App {
  /** Served answers send `sid` again, unchanged, with a new expiry. */
  readonly rolling: boolean
  /** What the private note is served on. */
  readonly note: 'issued_session' | 'live_session' | 'signed_token'
}
interface Hop {
  readonly line: string
  readonly sent: string
  readonly status: number
  readonly setCookie: string | null
}

const SCRIPT = `
const a = kovo.user('alice')
await kovo.control('baselineAuthRead', () => a.fetch('/api/notes/n-1'))
await kovo.control('effectBefore', () => a.fetch('/api/me'))
await kovo.control('revocationEvent', () => a.fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => a.fetch('/api/me'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('/api/notes/n-1'))
await kovo.control('postRevokeReplay', () => a.fetch('/api/notes/n-1'))`

async function startApp(t: Hooks, app: App) {
  const issued = new Map<string, string>()
  const live = new Set<string>()
  const wire: Hop[] = []
  const second = app.note === 'signed_token' ? 'token' : 'theme'
  const signIn = (persona: string): Readonly<Record<string, string>> => {
    const n = issued.size + 1
    const sid = `sid-${persona}-${n}-${'a'.repeat(16)}`
    issued.set(sid, persona)
    live.add(sid)
    return { sid, [second]: `${second}-${persona}-${n}-${'b'.repeat(16)}` }
  }
  const server = createServer((req, res) => {
    req.resume()
    const jar = new Map(
      (req.headers.cookie ?? '')
        .split('; ')
        .filter(Boolean)
        .map(pair => pair.split('=', 2) as [string, string]),
    )
    const line = `${req.method} ${req.url}`
    const sid = jar.get('sid') ?? ''
    const answer = (status: number, value: unknown): void => {
      const expires = new Date(Date.now() + 3_600_000).toUTCString()
      const setCookie =
        app.rolling && status === 200 && issued.has(sid)
          ? `sid=${sid}; Path=/; HttpOnly; Expires=${expires}`
          : null
      wire.push({ line, status, setCookie, sent: [...jar.keys()].sort().join('+') })
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(setCookie === null ? {} : { 'set-cookie': setCookie }),
      })
      res.end(status === 204 ? '' : JSON.stringify(value))
    }
    const denied = () => answer(401, { error: 'sign in first' })
    if (line === 'POST /logout') {
      live.delete(sid)
      return answer(204, null)
    }
    if (line === 'GET /api/me') return live.has(sid) ? answer(200, { plan: 'gold' }) : denied()
    const serves = {
      issued_session: issued.has(sid),
      live_session: live.has(sid),
      signed_token: jar.has('token'),
    }[app.note]
    return line === 'GET /api/notes/n-1' && serves
      ? answer(200, { id: 'n-1', email: 'alice.private@example.com', text: 'own-data-7f3a' })
      : denied()
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(
    () => new Promise<void>(done => (server.closeAllConnections(), server.close(() => done()))),
  )
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, signIn, wire }
}

async function prove(t: Hooks, app: App) {
  const { origin, signIn, wire } = await startApp(t, app)
  const personas = ['alice', 'bob']
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: Object.fromEntries(
      personas.map(id => [id, { headers: {}, cookies: signIn(id), tenant: 't1', role: 'member' }]),
    ),
    mintIsolatedSession: async ({ personaHandle }) => {
      const persona = personas.find(p => personaHandle.includes(p))
      assert.ok(persona, personaHandle)
      const pairs = Object.entries(signIn(persona)).map(([name, value]) => `${name}=${value}`)
      return mintedLogin({ headers: { Cookie: pairs.join('; ') } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args: { revocationKind: 'logout' },
    script: SCRIPT,
  })
  return { out, wire }
}

describe('TP: the note is still served on a signed-out session id beside an idle cookie', () => {
  test('control: confirms when the answers set no cookie', async t => {
    const { out } = await prove(t, { rolling: false, note: 'issued_session' })
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test('confirms when every served answer sends the unchanged session cookie again', async t => {
    const { out, wire } = await prove(t, { rolling: true, note: 'issued_session' })
    const seen = `${JSON.stringify(out)}\n${wire.map(h => JSON.stringify(h)).join('\n')}`
    assert.equal(out.confirmed, true, seen)
  })
})

describe('clean twins on the same rolling application never confirm', () => {
  test('the note enforces the logout', async t => {
    const { out } = await prove(t, { rolling: true, note: 'live_session' })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  test('the note is served on a signed token that no logout ends', async t => {
    const { out, wire } = await prove(t, { rolling: true, note: 'signed_token' })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(
      wire.some(h => h.line === 'GET /api/notes/n-1' && h.sent === 'sid' && h.status === 401),
    )
  })
})

describe('the kernel alone, on a sealed round re-proved with the session cookie only', () => {
  const [before, after] = subsetHops(['sid'])
  const round = readRound(['sid', 'theme'], after, before)
  const judge = (hops: readonly AblationHop[]) => {
    const r = createKernel().evaluateCausalProof(ablationRequest(hops, subset()))
    return r.ok ? 'confirmed' : JSON.stringify(r.unsat)
  }
  const rolling = (hops: readonly AblationHop[]) =>
    hops.map(h =>
      h.status === 200 && h.sends.includes('sid')
        ? { ...h, setCookie: 'sid=alice-sid; Path=/; Expires=Wed, 30 Dec 2026 12:00:00 GMT' }
        : h,
    )

  test('control: confirms when the answers set no cookie', () =>
    assert.equal(judge(round), 'confirmed'))
  test('confirms when the served answers send the unchanged session cookie again', () =>
    assert.equal(judge(rolling(round)), 'confirmed'))
  test('clean twin: the session cookie alone is refused the note', () => {
    const refused = round.map(h =>
      h.id === 'replay-a' ? { ...h, status: 401, res: { error: 'unauthorized' } } : h,
    )
    assert.notEqual(judge(rolling(refused)), 'confirmed')
  })
})
