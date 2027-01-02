/**
 * recall-a86a57f88a: `forced_session_invalidation` on a login that sets two credentials, over the real in-process seam
 * (`createSeamScanRuntime`), a 127.0.0.1 target and the untouched kernel. A denied anonymous replay drops both at once,
 * so round 1 rejects `bystander_read_unproven`; the host then re-proves with each credential that alone keeps the
 * bystander served and alone leaves the ended session denied (`prove-vault-atom-isolation.ts`).
 *
 * TP: the read checks the session credential only. FP twins: the bystander's session is gone too and its read is served
 * as an anonymous visitor's, behind a second cookie that is a gate, a signature of the session, or a feature flag.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const PERSONAS = ['victor', 'carol', 'bob'] as const
type Persona = (typeof PERSONAS)[number]
type Credentials = Readonly<Record<string, string>>
interface Hooks {
  readonly after: (fn: () => unknown) => void
}

/** A login's session as the server holds it: `ended` by a logout is refused, `purged` is unknown to the server. */
type SessionState = 'live' | 'ended' | 'purged'

interface App {
  /** The second cookie a login of `persona` sets beside `sid`. */
  readonly second: (persona: Persona, sid: string) => readonly [name: string, value: string]
  /** Whether `GET /me` answers 200, from the request's own cookies and what the server holds for its `sid`. */
  readonly serves: (cookies: Credentials, session: SessionState | undefined) => boolean
  /** What the forced logout of the victim does to the bystander's newest session. */
  readonly bystander: SessionState
  /** `header`: the session token rides `Authorization` instead of the `sid` cookie. */
  readonly sidCarrier?: 'cookie' | 'header'
  /** The connection closes without an answer when `GET /me` carries one credential alone. */
  readonly loseLoneReads?: true
}

const SIGNING_KEY = 'app-a-signing-key'
const signed = (sid: string): string => createHmac('sha256', SIGNING_KEY).update(sid).digest('hex')

/** Only the session authenticates; the second cookie is an anti-forgery token the read never checks. */
const sessionApp = (name: string): App => ({
  second: (persona, sid) => [name, `${name}-${persona}-${signed(sid).slice(0, 12)}`],
  serves: (_cookies, session) => session === 'live',
  bystander: 'live',
})

/** An edge gate, then a page that refuses an ended session and serves everybody else. */
const gatedPublicApp: App = {
  second: (persona, sid) => ['gate', `gate-${persona}-${signed(sid).slice(0, 12)}`],
  serves: (cookies, session) => cookies.gate !== undefined && session !== 'ended',
  bystander: 'purged',
}

/** The same page behind a gate that signs the session cookie: neither cookie passes alone. */
const signedGateApp: App = {
  second: (_persona, sid) => ['gate', signed(sid)],
  serves: (cookies, session) =>
    cookies.sid !== undefined && cookies.gate === signed(cookies.sid) && session !== 'ended',
  bystander: 'purged',
}

/** A feature flag opens the page to everybody who carries it on; without it the page needs a live session. */
const featureFlagApp: App = {
  second: persona => ['beta_public', persona === 'carol' ? '1' : '0'],
  serves: (cookies, session) => cookies.beta_public === '1' || session === 'live',
  bystander: 'purged',
}

interface Hop {
  readonly who: string
  readonly path: string
  readonly carries: readonly string[]
  readonly status: number
}

const cookiesOf = (header: string | undefined): Credentials =>
  Object.fromEntries(
    (header ?? '')
      .split('; ')
      .filter(Boolean)
      .map(pair => [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)]),
  )

async function prove(t: Hooks, app: App) {
  const sessions = new Map<string, { readonly persona: Persona; state: SessionState }>()
  const newest = new Map<Persona, string>()
  const ownerOfSecond = new Map<string, Persona>()
  const wire: Hop[] = []
  const logins: Persona[] = []
  const login = (persona: Persona): Credentials => {
    logins.push(persona)
    const sid = `sid-${logins.length}-${signed(`${persona}${logins.length}`).slice(0, 24)}`
    sessions.set(sid, { persona, state: 'live' })
    newest.set(persona, sid)
    const [name, value] = app.second(persona, sid)
    ownerOfSecond.set(value, persona)
    return { sid, [name]: value }
  }
  const end = (persona: Persona, state: SessionState): void => {
    sessions.get(newest.get(persona) ?? '')!.state = state
  }
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    const bearer = req.headers.authorization?.replace(/^Bearer /, '')
    const sent = { ...(bearer ? { sid: bearer } : {}), ...cookiesOf(req.headers.cookie) }
    const session = sessions.get(sent.sid ?? '')
    const second = Object.entries(sent).find(([name]) => name !== 'sid')?.[1] ?? ''
    const who = session?.persona ?? ownerOfSecond.get(second) ?? 'anon'
    const answer = (status: number, body: unknown): void => {
      wire.push({ who, path: url.pathname, carries: Object.keys(sent).sort(), status })
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    // The flaw: a forced logout of whichever account the request names.
    if (url.pathname === '/rp/hint') {
      if (url.searchParams.get('hint') === 'victor') {
        end('victor', 'ended')
        end('carol', app.bystander)
      }
      return answer(200, { ok: true })
    }
    if (url.pathname !== '/me') return answer(404, {})
    if (app.loseLoneReads && Object.keys(sent).length === 1) {
      req.socket.destroy()
      return
    }
    return app.serves(sent, session?.state)
      ? answer(200, { page: 'home', items: [{ id: 7, label: 'Welcome' }] })
      : answer(401, { error: 'unauthenticated' })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))

  const wireOf = (creds: Credentials) => {
    const headers: Record<string, string> = {}
    const inHeader = app.sidCarrier === 'header'
    const cookies = Object.entries(creds).filter(([name]) => !inHeader || name !== 'sid')
    if (inHeader) headers.Authorization = `Bearer ${creds.sid}`
    return {
      headers,
      cookies: Object.fromEntries(cookies),
      cookieHeader: cookies.map(([name, value]) => `${name}=${value}`).join('; '),
    }
  }
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: Object.fromEntries(
      PERSONAS.map(id => {
        const { headers, cookies } = wireOf(login(id))
        return [id, { headers, cookies, tenant: 't1', role: 'member' }]
      }),
    ),
    mintIsolatedSession: async ({ personaHandle }) => {
      const persona = PERSONAS.find(p => personaHandle.includes(p))
      assert.ok(persona, personaHandle)
      const { headers, cookieHeader } = wireOf(login(persona))
      return mintedLogin({ headers: { ...headers, Cookie: cookieHeader } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
    script: SCRIPT,
  })
  const counter = (leg: string): number =>
    rt.counters()[`coding_prove.forced_session_invalidation.vault_atom.${leg}`] ?? 0
  const unanswered = Object.keys(rt.counters()).filter(k =>
    k.includes('.vault_atom.replay_failed.'),
  )
  return { out, wire, counter, unanswered }
}

const SCRIPT = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/me'))
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/rp/hint'))
await kovo.probe(() => kovo.user('bob').fetch('/rp/hint', { query: { hint: 'victor' } }), {
  observe: () => kovo.user('victor').fetch('/me'),
})`

/** The rounds on the wire: each one sends the baseline and the probe to `/rp/hint`. */
const roundsOf = (wire: readonly Hop[]): number =>
  wire.filter(h => h.path === '/rp/hint').length / 2

for (const [label, app] of [
  ['csrf cookie', sessionApp('csrf')],
  ['any other name', sessionApp('zeta')],
  ['session in a header, csrf cookie', { ...sessionApp('csrf'), sidCarrier: 'header' }],
] as const satisfies readonly (readonly [string, App])[]) {
  test(`TP: a surviving bystander confirms on its session credential alone (${label})`, async t => {
    const { out, wire, counter } = await prove(t, app)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2, JSON.stringify(out))
    assert.equal(counter('candidates_found'), 1)
    assert.equal(counter('confirmed'), 1)
    // Round 1, then a fresh two-round re-proof.
    assert.equal(roundsOf(wire), 3, JSON.stringify(wire))
    const probes = wire.flatMap((h, i) => (h.path === '/rp/hint' ? [i] : []))
    const reproof = wire.slice(probes[2]! - 2)
    const reads = reproof.filter(h => h.path === '/me')
    assert.ok(reads.length >= 12, JSON.stringify(reads))
    for (const read of reads)
      assert.deepEqual(read.carries, read.who === 'anon' ? [] : ['sid'], JSON.stringify(read))
    // The actor's own requests always present its whole login.
    for (const h of wire.filter(x => x.path === '/rp/hint')) assert.equal(h.carries.length, 2)
  })
}

test('a lone-credential replay the wire never answered names no candidate', async t => {
  const app: App = { ...sessionApp('csrf'), loseLoneReads: true }
  const { out, wire, counter, unanswered } = await prove(t, app)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'forced_session_invalidation_bystander_read_unproven')
  assert.equal(unanswered.length, 1, unanswered.join())
  assert.equal(counter('candidates_found'), 0)
  assert.equal(roundsOf(wire), 1, JSON.stringify(wire))
})

for (const [label, app, candidates] of [
  ['a gate cookie before an optional-auth page', gatedPublicApp, 0],
  ['a gate cookie that signs the session cookie', signedGateApp, 0],
  ['a feature flag that opens the page', featureFlagApp, 1],
] as const) {
  test(`FP: a bystander whose session is gone never confirms behind ${label}`, async t => {
    const { out, wire, counter } = await prove(t, app)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.round, 1, JSON.stringify(out))
    assert.equal(
      out.reasonCode,
      'forced_session_invalidation_bystander_read_unproven',
      JSON.stringify(out),
    )
    assert.equal(counter('candidates_found'), candidates)
    assert.equal(counter('no_candidate'), 1 - candidates)
    assert.equal(counter('rejected'), candidates)
    assert.equal(counter('confirmed'), 0)
    // A credential both reads settle on costs one more round, which rejects; otherwise no round is added.
    assert.equal(roundsOf(wire), 1 + candidates, JSON.stringify(wire))
  })
}
