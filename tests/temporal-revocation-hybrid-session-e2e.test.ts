/**
 * `temporal_revocation` on logins of several credentials, over the real in-process seam (`createSeamScanRuntime`: real
 * broker, prove host and kernel) and a 127.0.0.1 target.
 *
 * FP: the `ended-session*` fixtures end the session at sign-out, as they say, and a signed token given before it lives
 * on for up to a minute. Nothing there survived a revocation that should have ended it.
 * TP: an application that keeps serving a signed-out session id beside an anti-forgery cookie, on a read that ignores
 * the second cookie, a read that wants both, and a protected write. The script is sent once; the host does the rest.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { buffer } from 'node:stream/consumers'
import { describe, test } from 'node:test'
import { startLab } from './fixtures/service-event-pairs/lab.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface Hooks {
  readonly after: (fn: () => unknown) => void
}
interface Login {
  readonly cookies: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
}
type SignIn = (persona: string) => Promise<Login> | Login

const UNABLATED = 'multi_atom_credential_unablated'
const COUNTER = 'coding_prove.temporal_revocation.credential_ablation.'

async function prove(
  t: Hooks,
  target: string,
  personas: readonly string[],
  signIn: SignIn,
  script: string,
) {
  const headersOf = ({ cookies, headers }: Login) => ({
    ...headers,
    Cookie: Object.entries(cookies)
      .map(([name, value]) => `${name}=${value}`)
      .join('; '),
  })
  const held = await Promise.all(
    personas.map(async id => {
      const { cookies, headers = {} } = await signIn(id)
      return [id, { headers, cookies, tenant: 't1', role: 'member' }] as const
    }),
  )
  const rt = await createSeamScanRuntime({
    target,
    personas: Object.fromEntries(held),
    mintIsolatedSession: async ({ personaHandle }) => {
      const persona = personas.find(p => personaHandle.includes(p))
      assert.ok(persona, personaHandle)
      return mintedLogin({ headers: headersOf(await signIn(persona)) })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args: { revocationKind: 'logout' },
    script,
  })
  return { out, count: (leg: string) => rt.counters()[COUNTER + leg] ?? 0 }
}

/** The revocation round of `alice`: `effect` stops at the logout, `replayed` is read again after it. */
const readScript = (effect: string, replayed: string, logout: string, first = '') => `
const a = kovo.user('alice')
${first}
await kovo.control('baselineAuthRead', () => a.fetch('${replayed}'))
await kovo.control('effectBefore', () => a.fetch('${effect}'))
await kovo.control('revocationEvent', () => a.fetch('${logout}', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => a.fetch('${effect}'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('${replayed}'))
await kovo.control('postRevokeReplay', () => a.fetch('${replayed}'))`

const probeScript = (effect: string, replayed: string, logout: string) => `
const a = kovo.user('alice')
await kovo.probe(() => a.fetch('${logout}', { method: 'POST', json: {} }), { observe: async () => {
  const mine = await a.fetch('${replayed}')
  await a.fetch('${effect}')
  return mine
} })`

describe('FP: a signed token outlives the sign-out that ends its session', () => {
  const pairsOf = (response: Response): Record<string, string> =>
    Object.fromEntries(
      response.headers.getSetCookie().map(line => {
        const pair = line.split(';')[0]!
        return [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)]
      }),
    )
  const signInTo =
    (origin: string, carrier: 'cookie' | 'json'): SignIn =>
    async persona => {
      const answer = await fetch(`${origin}/sign-in`, {
        method: 'POST',
        body: new URLSearchParams({ username: persona, password: `${persona}-lab-password` }),
        redirect: 'manual',
      })
      assert.equal(answer.status, 303)
      const session = pairsOf(answer)
      const cookie = `session=${session.session}`
      const renewed = await fetch(`${origin}/session/renew`, {
        headers: { cookie },
        redirect: 'manual',
      })
      if (carrier === 'cookie') return { cookies: { ...session, ...pairsOf(renewed) } }
      const { token } = (await renewed.json()) as { token: string }
      return { cookies: session, headers: { Authorization: `Bearer ${token}` } }
    }

  for (const [lab, carrier] of [
    ['ended-session/main', 'cookie'],
    ['ended-session-json/main', 'json'],
    ['ended-session-pair/main', 'cookie'],
  ] as const)
    for (const [shape, scriptOf] of [
      ['controls', readScript],
      ['probe', probeScript],
    ] as const)
      test(`${lab} never confirms (${shape})`, async t => {
        const app = await startLab(lab, {})
        t.after(() => app[Symbol.asyncDispose]())
        const script = scriptOf('/session/renew', '/api/profile', '/sign-out')
        const signIn = signInTo(app.origin, carrier)
        const { out, count } = await prove(t, app.origin, ['alice', 'mallory'], signIn, script)
        assert.equal(out.confirmed, false, JSON.stringify(out))
        if (carrier !== 'json') return
        // The profile is served on the token alone, which the renewal route refuses before the sign-out too.
        assert.equal(count('candidate_found'), 1)
        assert.equal(count('subset_not_served_before'), 1)
        assert.equal(count('subset_rejected'), 1)
      })
})

interface Hop {
  readonly line: string
  readonly sent: string
  readonly status: number
}
interface Shop {
  /** Whether `/api/me` serves an ended session (the flaw). */
  readonly keepsEnded: boolean
  /** Whether `/api/me` wants the anti-forgery cookie too. */
  readonly readWantsBoth?: boolean
  /** The login holds the session id alone; `/start` sets the anti-forgery cookie. */
  readonly csrfFromPage?: boolean
  /** `/api/me` reads a signed token that no logout ends, in place of the session id. */
  readonly tokenPage?: boolean
}

/** Sessions, notes and an anti-forgery cookie that every write must repeat in a header. */
async function startShop(t: Hooks, shop: Shop) {
  const issued = new Map<string, string>()
  const live = new Set<string>()
  const notes = new Map<string, string>()
  const wire: Hop[] = []
  let serial = 0
  const signIn = (persona: string): Login => {
    const n = ++serial
    const sid = `sid-${persona}-${n}-${'a'.repeat(16)}`
    issued.set(sid, persona)
    live.add(sid)
    const second = shop.tokenPage ? 'token' : 'csrftoken'
    const pair = { [second]: `${second}-${persona}-${n}-${'b'.repeat(16)}` }
    return { cookies: { sid, ...(shop.csrfFromPage ? {} : pair) } }
  }
  const server = createServer(async (req, res) => {
    const body = (await buffer(req)).toString()
    const cookies = Object.fromEntries(
      (req.headers.cookie ?? '')
        .split('; ')
        .filter(Boolean)
        .map(pair => [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)]),
    ) as Record<string, string | undefined>
    const line = `${req.method} ${req.url}`
    const answer = (status: number, value: unknown, setCookie?: string): void => {
      wire.push({ line, status, sent: Object.keys(cookies).sort().join('+') })
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(setCookie ? { 'set-cookie': setCookie } : {}),
      })
      res.end(status === 204 ? '' : JSON.stringify(value))
    }
    const who = issued.get(cookies.sid ?? '')
    const signedIn = who !== undefined && live.has(cookies.sid ?? '')
    const kept = shop.keepsEnded ? who !== undefined : signedIn
    const denied = () => answer(401, { error: 'sign in first' })
    if (line === 'GET /start')
      return answer(200, { ready: true }, `csrftoken=page-csrf-${'c'.repeat(16)}; Path=/`)
    if (line === 'GET /api/settings') return signedIn ? answer(200, { theme: 'dark' }) : denied()
    if (line === 'GET /api/me') {
      const serves = shop.tokenPage
        ? cookies.token !== undefined
        : kept && (!shop.readWantsBoth || cookies.csrftoken !== undefined)
      return serves ? answer(200, { email: 'alice.private@example.com', plan: 'gold' }) : denied()
    }
    const headers = Object.values(req.headers)
    const guarded = cookies.csrftoken !== undefined && headers.includes(cookies.csrftoken)
    if (line === 'POST /logout') {
      if (!shop.tokenPage && !guarded) return answer(403, { error: 'anti-forgery check failed' })
      live.delete(cookies.sid ?? '')
      return answer(204, null)
    }
    const id = /^\/api\/notes\/(\S+)$/.exec(req.url ?? '')?.[1]
    if (req.method === 'GET' && id !== undefined)
      return signedIn ? answer(200, { id, text: notes.get(id) }) : denied()
    if (!kept) return denied()
    if (!guarded) return answer(403, { error: 'anti-forgery check failed' })
    const { text } = JSON.parse(body) as { text: string }
    const at = id ?? `note-${++serial}-7f3a91c2`
    notes.set(at, text)
    return answer(id === undefined ? 201 : 200, { id: at, text })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(
    () => new Promise<void>(done => (server.closeAllConnections(), server.close(() => done()))),
  )
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, signIn, wire }
}

const WRITE_SCRIPT = `
const a = kovo.user('alice')
const bob = kovo.user('bob')
const note = await (await bob.fetch('/api/notes', { method: 'POST', json: { text: 'first' } })).json()
const url = '/api/notes/' + note.id
const mark = kovo.mint('mutationCanary', { format: 'slug' })
const change = { method: 'PATCH', json: { text: mark } }
await kovo.control('baselineAuthRead', () => a.fetch('/api/me'))
await kovo.control('effectBefore', () => a.fetch('/api/settings'))
await kovo.control('revocationEvent', () => a.fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => a.fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.users.anon.fetch(url, change))
await bob.fetch(url)
await kovo.control('postRevokeReplay', () => a.fetch(url, change))
await bob.fetch(url)`

describe('TP: an ended session id is still served beside an anti-forgery cookie', () => {
  const people = ['alice', 'bob']
  const arms = ['/api/settings', '/api/me', '/logout'] as const

  for (const [shape, script] of [
    ['controls', readScript(...arms)],
    ['probe', probeScript(...arms)],
  ] as const)
    test(`a read that needs the session id alone (${shape})`, async t => {
      const shop = await startShop(t, { keepsEnded: true })
      const { out, count } = await prove(t, shop.origin, people, shop.signIn, script)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal(count('candidate_found'), 1)
      assert.ok(count('subset_sent') >= 1)
      assert.equal(count('subset_confirmed'), 1)
      assert.ok(
        shop.wire.some(h => h.line === 'GET /api/me' && h.sent === 'sid' && h.status === 200),
      )
    })

  test('the anti-forgery cookie comes from a page of the round', async t => {
    const shop = await startShop(t, { keepsEnded: true, csrfFromPage: true })
    const script = readScript(...arms, `await a.fetch('/start')`)
    const { out, count } = await prove(t, shop.origin, people, shop.signIn, script)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(count('subset_confirmed'), 1)
  })

  test('a read that needs both confirms without a re-proof', async t => {
    const shop = await startShop(t, { keepsEnded: true, readWantsBoth: true })
    const { out, count } = await prove(t, shop.origin, people, shop.signIn, readScript(...arms))
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(count('all_needed') >= 1)
    assert.equal(count('candidate_found'), 0)
  })

  test('a protected write confirms without a re-proof', async t => {
    const shop = await startShop(t, { keepsEnded: true })
    const { out, count } = await prove(t, shop.origin, people, shop.signIn, WRITE_SCRIPT)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(count('all_needed') >= 1)
    assert.equal(count('candidate_found'), 0)
  })

  test('clean twins: an enforced logout, and a page that reads a signed token', async t => {
    const script = readScript(...arms)
    const enforced = await startShop(t, { keepsEnded: false })
    for (const s of [script, WRITE_SCRIPT]) {
      const { out } = await prove(t, enforced.origin, people, enforced.signIn, s)
      assert.equal(out.confirmed, false, JSON.stringify(out))
    }
    const hybrid = await startShop(t, { keepsEnded: false, tokenPage: true })
    const { out, count } = await prove(t, hybrid.origin, people, hybrid.signIn, script)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(JSON.stringify(out).includes(UNABLATED), JSON.stringify(out))
    assert.equal(count('subset_rejected'), 1)
  })
})
