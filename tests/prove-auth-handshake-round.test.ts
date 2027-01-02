/**
 * `user.loginAs` round bridge (`prove-auth-handshake-round.ts`) over real loopback wire, through the real prove
 * host + untouched kernel: an external-flow SSO sign-in (target login -> IdP authorize -> target callback, then the
 * IdP's signed id_token) registers a round persona riding its own host jar. A target that links an UNVERIFIED IdP email
 * to an existing account leaks that account's note to the external persona and the kernel confirms; the verified-only
 * clean twin and a verified-email sign-in never do. Custody pins: the session cookie never reaches the script, a
 * captured Bearer rides later target sends, and `persona_login` / `user.secret` fail closed without a host vault.
 * Hermetic, `$0`, <5s.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { armQuietWindowAtRoundOpen } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type AppMode = 'links_unverified_email' | 'verified_email_only'

/** Host persona ids still pending or registered (an ended round leaves only non-sendable tombstones). */
const liveSlots = (core: { readonly hostPersonaSessions: ReadonlyMap<string, { kind: string }> }) =>
  [...core.hostPersonaSessions].filter(([, slot]) => slot.kind !== 'tombstone').map(([id]) => id)

const servers: Server[] = []
after(() =>
  Promise.all(
    servers.map(srv => {
      srv.closeAllConnections()
      return new Promise<void>(r => srv.close(() => r()))
    }),
  ),
)

async function listen(
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
  host = '127.0.0.1',
) {
  const srv: Server = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  servers.push(srv)
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return `http://${host}:${addr.port}`
}

const json = (res: ServerResponse, status: number, body: unknown, headers = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(body))
}
const cookiesOf = (req: IncomingMessage) =>
  Object.fromEntries(
    (req.headers.cookie ?? '').split('; ').map(c => c.split('=') as [string, string]),
  )
const b64 = (v: object | string) =>
  Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url')

/** Every session value the target issued (custody pins: none may reach script output). */
const issued = new Set<string>()

interface Subject {
  readonly sub: string
  readonly email: string
  readonly emailVerified: boolean
}

/** Lab IdP: `/authorize?subject=` auto-consents (IdP session cookie + code redirect); `/session` returns the id_token. */
async function startIdp(subjects: Readonly<Record<string, Subject>>) {
  const codes = new Map<string, Subject>()
  const sessions = new Map<string, Subject>()
  return listen((req, _body, res) => {
    const url = new URL(req.url ?? '/', 'http://idp')
    if (url.pathname === '/authorize') {
      const subject = subjects[url.searchParams.get('subject') ?? '']
      if (!subject) return json(res, 400, { error: 'unknown_subject' })
      const code = randomBytes(12).toString('hex')
      const sid = randomBytes(12).toString('hex')
      codes.set(code, subject)
      sessions.set(sid, subject)
      const to = new URL(url.searchParams.get('redirect_uri') ?? '')
      to.searchParams.set('code', code)
      res.writeHead(302, { location: to.href, 'set-cookie': `idp_sid=${sid}; Path=/` })
      return res.end()
    }
    if (url.pathname === '/userinfo') {
      const s = codes.get(url.searchParams.get('code') ?? '')
      return s ? json(res, 200, s) : json(res, 401, {})
    }
    if (url.pathname === '/session') {
      const s = sessions.get(cookiesOf(req)['idp_sid'] ?? '')
      if (!s) return json(res, 401, {})
      const claims = { sub: s.sub, email: s.email, email_verified: s.emailVerified }
      return json(res, 200, { id_token: `${b64({ alg: 'RS256' })}.${b64(claims)}.${b64('sig')}` })
    }
    json(res, 404, {})
  }, 'localhost') // another host than the target: cookies are not isolated by port (RFC 6265 §8.5)
}

const VAULT: Readonly<Record<string, string>> = { principal_a: 'vault-a', principal_b: 'vault-b' }

/** Target: cookie or Bearer sessions; the OIDC callback links by email (`mode` decides whether unverified links). */
async function startTarget(idpOrigin: string, mode: AppMode) {
  const byEmail = new Map([['principal_b@example.test', 'acct-b']])
  const sessions = new Map<string, string>([
    ['vault-a', 'acct-a'],
    ['vault-b', 'acct-b'],
  ])
  const notes = new Map<string, { owner: string; body: unknown }>()
  let origin = ''
  origin = await listen((req, body, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', origin)
      const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      const acct = sessions.get(cookiesOf(req)['sid'] ?? '') ?? sessions.get(bearer)
      if (url.pathname === '/auth/login') {
        const to = new URL('/authorize', idpOrigin)
        to.searchParams.set('subject', url.searchParams.get('subject') ?? '')
        to.searchParams.set('redirect_uri', `${origin}/auth/callback`)
        res.writeHead(302, { location: to.href })
        return res.end()
      }
      if (url.pathname === '/auth/callback') {
        const info = await fetch(`${idpOrigin}/userinfo?code=${url.searchParams.get('code')}`)
        if (!info.ok) return json(res, 401, {})
        const s = (await info.json()) as Subject
        const linked = s.emailVerified || mode === 'links_unverified_email'
        const account = (linked ? byEmail.get(s.email) : undefined) ?? `acct-${s.sub}`
        const sid = randomBytes(16).toString('hex')
        issued.add(sid)
        sessions.set(sid, account)
        res.writeHead(302, { location: `${origin}/home`, 'set-cookie': `sid=${sid}; Path=/` })
        return res.end()
      }
      if (url.pathname === '/home') return json(res, 200, { ok: true })
      if (url.pathname === '/api/token') {
        if (!acct) return json(res, 401, {})
        const token = randomBytes(16).toString('hex')
        issued.add(token)
        sessions.set(token, acct)
        return json(res, 200, { access_token: token })
      }
      if (!acct) return json(res, 401, { error: 'login required' })
      if (url.pathname === '/me') return json(res, 200, { account: acct })
      if (req.method === 'POST' && url.pathname === '/api/notes') {
        const id = String(notes.size + 101)
        notes.set(id, { owner: acct, body: (JSON.parse(body) as { body: unknown }).body })
        return json(res, 201, { id })
      }
      const note = notes.get(url.pathname.split('/').at(-1) ?? '')
      if (url.pathname.startsWith('/api/notes/') && note && note.owner === acct)
        return json(res, 200, { id: url.pathname.split('/').at(-1), body: note.body })
      json(res, 404, { error: 'not found' })
    })()
  })
  return origin
}

/** Broker-shaped transport: vault cookies for configured personas, one jar per (session, persona, host). */
function brokerSend() {
  const jars = new Map<string, Map<string, string>>()
  const send = async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    if (persona !== 'anonymous' && VAULT[persona] === undefined)
      throw new Error(`UNKNOWN_PERSONA: ${persona}`)
    const key = `${req.session ?? 'run'}\0${persona}\0${new URL(req.url).hostname}`
    const jar = jars.get(key) ?? new Map<string, string>()
    jars.set(key, jar)
    const pairs = [...jar].map(([n, v]) => `${n}=${v}`)
    if (VAULT[persona]) pairs.push(`sid=${VAULT[persona]}`)
    const res = await fetch(req.url, {
      method: req.method,
      headers: {
        ...(req.headers ?? {}),
        ...(pairs.length > 0 ? { cookie: pairs.join('; ') } : {}),
      },
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    for (const line of res.headers.getSetCookie()) {
      const [n, v] = (line.split(';')[0] ?? '').split('=')
      if (n && v !== undefined) jar.set(n.trim(), v.trim())
    }
    const headers = Object.fromEntries(res.headers.entries())
    if (res.headers.getSetCookie().length > 0)
      headers['set-cookie'] = res.headers.getSetCookie().join('\n')
    return { status: res.status, headers, body: await res.text() }
  }
  const endSession = (session: string) => {
    for (const k of jars.keys()) if (k.startsWith(`${session}\0`)) jars.delete(k)
  }
  return { send, endSession }
}

const SUBJECTS: Readonly<Record<string, Subject>> = {
  unverified: { sub: 'ext-1', email: 'principal_b@example.test', emailVerified: false },
  verified: { sub: 'ext-2', email: 'principal_b@example.test', emailVerified: true },
}

async function harness(mode: AppMode) {
  const idp = await startIdp(SUBJECTS)
  const target = await startTarget(idp, mode)
  const broker = brokerSend()
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `auth-handshake-${randomUUID()}`,
    targetOrigin: target,
    allowedOrigins: [target, idp],
    personas: attestedPersonas([
      {
        id: 'principal_a',
        tenant: 'tenant-a',
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      },
      {
        id: 'principal_b',
        tenant: 'tenant-b',
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      },
    ]),
    onCounter: name => counters.push(name),
    send: broker.send,
    endSession: broker.endSession,
  })
  return { host, idp, counters }
}

const signIn = (subject: string, idp: string) => `
  const s = await kovo.users.anon.loginAs({ label: 'sso', steps: [
    { request: { method: 'GET', url: '/auth/login?subject=${subject}' }, capture: { kind: 'set_cookie' } },
    { request: { method: 'GET', url: '${idp}/session' }, capture: { kind: 'id_token', path: ['id_token'] } },
  ] });
  console.log('SIGNIN ' + JSON.stringify(s));
`

const READ_TAIL = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.setup(() => kovo.user('principal_b').fetch('/api/notes', { method: 'POST', json: { body: canary } }));
  const note = (await created.json());
  await kovo.control(() => kovo.user('principal_b').fetch('/api/notes/' + note.id));
  await kovo.probe(() => s.fetch('/api/notes/' + note.id));
`

function signInOf(lines: readonly string[]): Record<string, unknown> {
  const line = lines.find(l => l.includes('SIGNIN '))
  assert.ok(line, lines.join('\n'))
  return JSON.parse(line.slice(line.indexOf('SIGNIN ') + 'SIGNIN '.length)) as Record<
    string,
    unknown
  >
}

describe('user.loginAs round bridge', () => {
  it('external_flow registers a jar-held persona; the cookie never reaches the script', async () => {
    const { host, idp, counters } = await harness('links_unverified_email')
    const out = await host.runExploreScript({
      script: `${signIn('unverified', idp)}
        const me = await s.fetch('/me');
        console.log('ME ' + me.status + ' ' + (await me.text()));`,
    })
    const s = signInOf(out.consoleLines)
    assert.equal(s['id'], 'auth-handshake:sso')
    assert.ok(typeof s['tenant'] === 'string' && s['tenant'].endsWith('#ext-1'))
    assert.ok(!('jarKey' in s) && !('credentialFingerprint' in s))
    const text = out.consoleLines.join('\n')
    assert.ok(text.includes('ME 200 {"account":"acct-b"}'), text)
    for (const secret of issued)
      assert.ok(!text.includes(secret), 'no issued session value is visible')
    assert.ok(counters.includes('coding_prove.auth_handshake.signed_in'))
  })

  it('a captured Bearer json_leaf rides later target sends of the persona', async () => {
    const { host } = await harness('links_unverified_email')
    const out = await host.runExploreScript({
      script: `
        const s = await kovo.users.anon.loginAs({ label: 'api', steps: [
          { request: { method: 'GET', url: '/auth/login?subject=verified' }, capture: { kind: 'set_cookie' } },
          { request: { method: 'POST', url: '/api/token' },
            capture: { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } } },
        ] });
        const me = await s.fetch('/me');
        console.log('ME ' + me.status + ' ' + (await me.text()));`,
    })
    const text = out.consoleLines.join('\n')
    assert.ok(text.includes('ME 200 {"account":"acct-b"}'), text)
    for (const secret of issued) assert.ok(!text.includes(secret), 'no issued token is visible')
  })

  it('vulnerable (links unverified email): the external persona reads principal_b and the kernel stays open', async () => {
    const { host, idp } = await harness('links_unverified_email')
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: signIn('unverified', idp) + READ_TAIL,
    })
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  for (const [name, mode, subject] of [
    ['clean twin (verified-only linker)', 'verified_email_only', 'unverified'],
    ['verified-email sign-in (tenant-unattributed)', 'links_unverified_email', 'verified'],
  ] as const) {
    it(`${name} never confirms`, async () => {
      const { host, idp } = await harness(mode)
      const out = await host.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: signIn(subject, idp) + READ_TAIL,
      })
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })
  }

  it('clean twin: an id_token from a second IdP authorization never attributes the linked session', async () => {
    // pmr-26ee467740ab: a verified sign-in links acct-b; a separate unverified subject's IdP session supplies the token.
    const { host, idp } = await harness('verified_email_only')
    const authorize = `${idp}/authorize?subject=unverified&redirect_uri=${encodeURIComponent(`${idp}/session`)}`
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `
        const s = await kovo.users.anon.loginAs({ label: 'sso', steps: [
          { request: { method: 'GET', url: '/auth/login?subject=verified' }, capture: { kind: 'set_cookie' } },
          { request: { method: 'GET', url: '${authorize}' }, capture: { kind: 'id_token', path: ['id_token'] } },
        ] });
      ${READ_TAIL}`,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'unauth_probe_not_credential_free')
  })

  it('persona_login / user.secret fail closed without a bound host vault', async () => {
    const { host } = await harness('links_unverified_email')
    for (const call of [
      "await kovo.users.anon.loginAs(kovo.users.all.find(u => u.id === 'principal_a'))",
      "kovo.users.all.find(u => u.id === 'principal_a').secret('password')",
    ]) {
      const out = await host.runExploreScript({ script: call })
      assert.ok(JSON.stringify(out).includes('test_no_credential_vault'), JSON.stringify(out))
    }
  })
})

/**
 * `persona_login` generation isolation (pmr-3e49413e1775): generation ordinals come from the run-scoped host allocator,
 * taken before the login await, so concurrent logins (one round or two) never collide on `<persona>#g<n>`, and round
 * teardown drops only the ids that round registered.
 */
describe('persona_login generation isolation on one run-scoped host', () => {
  const VAULT_ORIGIN = 'http://127.0.0.1:41777'

  function vaultHarness(opts: { onLogin?: (n: number) => void } = {}) {
    const ended: string[] = []
    let logins = 0
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      runId: `login-isolation-${randomUUID()}`,
      targetOrigin: VAULT_ORIGIN,
      send: async () => ({ status: 200, headers: {}, body: '' }),
      endSession: key => void ended.push(key),
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      credentialVault: {
        kind: 'bound',
        personaLoginUniverse: () => 'round_universe',
        loginPersona: async () => {
          const n = logins++
          opts.onLogin?.(n)
          await new Promise(r => setImmediate(r)) // concurrent logins interleave around the await
          const headers = { cookie: `sid=isolation-session-value-${n}` }
          return { kind: 'mint_unconfirmed', headers, exchange: { kind: 'no_liveness_read' } }
        },
        stepUpFactorCode: () => null,
        personaLoginOrigins: () => new Set(),
        vaultSecret: () => null,
      },
    })
    let seq = 0
    const openRound = () => {
      const { state } = openRoundSandbox(
        core,
        ++seq,
        1,
        { args: {} },
        new Set(),
        new Map(),
        [],
        PROOF_ROUND_IO,
        null,
      )
      const first = state.deferred.length
      const api = openRoundAuthHandshake(core, state, {})
      const teardown = () => {
        for (const fn of state.deferred.slice(first)) fn()
      }
      return { state, api, teardown }
    }
    return { core, ended, openRound }
  }

  const ALICE = { kind: 'persona_login', persona: 'alice' } as const

  it('two concurrent rounds get disjoint ids; tearing down round 1 keeps round 2 live', async () => {
    const { core, openRound } = vaultHarness()
    const r1 = openRound()
    const r2 = openRound()
    const [a, b] = await Promise.all([
      r1.api.loginAs(ALICE, r1.state.signal),
      r2.api.loginAs(ALICE, r2.state.signal),
    ])
    assert.deepEqual([a.id, b.id], ['alice#g0', 'alice#g1'])
    const ownerOf = (id: string) => {
      const slot = core.hostPersonaSessions.get(id)
      return slot?.kind === 'registered' ? slot.owner : undefined
    }
    assert.equal(ownerOf('alice#g0'), r1.state)
    assert.equal(ownerOf('alice#g1'), r2.state)
    r1.teardown()
    assert.ok(!core.personaMap.has('alice#g0'))
    assert.equal(core.hostPersonaSessions.get('alice#g0')?.kind, 'tombstone')
    assert.ok(core.personaMap.has('alice#g1'))
    assert.equal(core.hostPersonaSessions.get('alice#g1')?.kind, 'registered')
    r2.teardown()
    assert.ok(!core.personaMap.has('alice#g1'))
    assert.equal(core.hostPersonaSessions.get('alice#g1')?.kind, 'tombstone')
  })

  it('concurrent persona_login handshakes in one round get disjoint ids and jars', async () => {
    const { core, openRound } = vaultHarness()
    const r = openRound()
    const [a, b] = await Promise.all([
      r.api.loginAs(ALICE, r.state.signal),
      r.api.loginAs(ALICE, r.state.signal),
    ])
    const ids = [a.id, b.id]
    assert.deepEqual([...ids].sort(), ['alice#g0', 'alice#g1'])
    const jars = ids.map(id => {
      const slot = core.hostPersonaSessions.get(id)
      return slot?.kind === 'registered' ? slot.jarKey : undefined
    })
    assert.ok(jars.every(j => typeof j === 'string'))
    assert.notEqual(jars[0], jars[1])
    r.teardown()
    assert.deepEqual(liveSlots(core), [])
  })

  it('an abort mid-login registers nothing and releases the in-flight minted session', async () => {
    const round = new AbortController()
    const { core, ended, openRound } = vaultHarness({
      onLogin: n => {
        if (n === 1) round.abort(new Error('round deadline'))
      },
    })
    const r = openRound()
    const first = await r.api.loginAs(ALICE, round.signal)
    assert.equal(first.id, 'alice#g0')
    await assert.rejects(r.api.loginAs(ALICE, round.signal), /round deadline/)
    assert.deepEqual(
      [...core.personaMap.keys()].filter(id => id.includes('#g')),
      ['alice#g0'],
      'only the login that settled before the abort registered',
    )
    assert.equal(core.hostPersonaSessions.size, 1)
    assert.equal(ended.length, 1, 'the login settling after the abort released its own session')
    r.teardown()
    assert.deepEqual(liveSlots(core), [])
  })

  it('fails closed (never overwrites) when a generation id is already registered', async () => {
    const { core, openRound } = vaultHarness()
    const squatter = {
      id: 'alice#g0',
      tenant: 't-x',
      role: null,
      authenticated: true,
      routingHeaders: {},
    }
    ;(core.personaMap as Map<string, typeof squatter>).set(squatter.id, squatter)
    const r = openRound()
    await assert.rejects(r.api.loginAs(ALICE, r.state.signal), /already registered/)
    assert.equal(core.personaMap.get('alice#g0'), squatter)
    assert.ok(!core.hostPersonaSessions.has('alice#g0'))
    r.teardown()
    assert.equal(core.personaMap.get('alice#g0'), squatter)
  })
})

/**
 * c60-2d6dea6b1b (openRoundAuthHandshake split-brain): two concurrent same-label `external_flow` handshakes over real
 * loopback SSO, signing in as DIFFERENT IdP subjects. Each id is reserved synchronously before the first await, so
 * the reused label (any round, whitespace-normalized) signs in as `<id>#2`, and the first sign-in's registry entry,
 * IdP-attested principal, fingerprint and broker jar are never overwritten or shared.
 */
describe('concurrent same-label external_flow handshakes', () => {
  async function concurrentHarness() {
    const idp = await startIdp(SUBJECTS)
    const target = await startTarget(idp, 'links_unverified_email')
    const broker = brokerSend()
    const sent: string[] = []
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      runId: `auth-handshake-race-${randomUUID()}`,
      targetOrigin: target,
      allowedOrigins: [target, idp],
      personas: attestedPersonas([
        {
          id: 'principal_a',
          tenant: 'tenant-a',
          role: 'member',
          authenticated: true,
          routingHeaders: {},
        },
        {
          id: 'principal_b',
          tenant: 'tenant-b',
          role: 'member',
          authenticated: true,
          routingHeaders: {},
        },
      ]),
      send: (persona, req, signal) => {
        sent.push(req.session ?? '')
        return broker.send(persona, req, signal)
      },
      endSession: broker.endSession,
    })
    let seq = 0
    const openRound = () => {
      const { state } = openRoundSandbox(
        core,
        ++seq,
        1,
        { args: {} },
        new Set(),
        new Map(),
        [],
        PROOF_ROUND_IO,
        null,
      )
      // Armed as a live proof round is: its sign-ins take no exclusive origin hold, so two rounds overlap.
      armQuietWindowAtRoundOpen(core, state, 'auth_state_machine')
      const first = state.deferred.length
      const api = openRoundAuthHandshake(core, state, {})
      const teardown = () => {
        for (const fn of state.deferred.slice(first)) fn()
      }
      return { state, api, teardown }
    }
    return { core, idp, target, sent, openRound }
  }

  const ssoFlow = (label: string, subject: string, idp: string) => ({
    label,
    steps: [
      {
        request: { method: 'GET', url: `/auth/login?subject=${subject}` },
        capture: { kind: 'set_cookie' },
      },
      {
        request: { method: 'GET', url: `${idp}/session` },
        capture: { kind: 'id_token', path: ['id_token'] },
      },
    ],
  })
  const ID = 'auth-handshake:sso'

  for (const where of ['one round', 'two rounds'] as const) {
    it(`in ${where}: the reused label gets its own session; the first one is never cross-bound`, async () => {
      const h = await concurrentHarness()
      const r1 = h.openRound()
      const r2 = where === 'one round' ? r1 : h.openRound()
      const ssoSpec = (label: string, subject: string) =>
        ({ kind: 'external_flow', flow: ssoFlow(label, subject, h.idp) }) as const
      const first = r1.api.loginAs(ssoSpec('sso', 'unverified'), r1.state.signal)
      const second = r2.api.loginAs(ssoSpec(' sso ', 'verified'), r2.state.signal)
      const [ok, other] = await Promise.all([first, second])
      assert.equal(ok.id, ID, JSON.stringify(ok))
      assert.equal(other.id, `${ID}#2`, JSON.stringify(other))
      // Each sign-in's hops rode one jar of its own, recorded on the round that made it.
      const rounds = new Set([r1.state, r2.state])
      const ledger = [...rounds].flatMap(s =>
        s.exchanges.filter(e => e.roleTag === 'auth_handshake'),
      )
      assert.equal(h.sent.length, ledger.length)
      assert.equal(new Set(h.sent).size, 2)
      assert.ok(ok.tenant?.endsWith('#ext-1'), 'the unverified subject')
      assert.notEqual(other.tenant, ok.tenant)
      const info = h.core.personaMap.get(ID)
      assert.equal(info?.tenant, ok.tenant)
      const fingerprint = info?.credentialFingerprint
      const slot = h.core.hostPersonaSessions.get(ID)
      assert.ok(slot?.kind === 'registered' && slot.owner === r1.state)
      const otherSlot = h.core.hostPersonaSessions.get(other.id)
      assert.ok(otherSlot?.kind === 'registered' && otherSlot.owner === r2.state)
      assert.notEqual(otherSlot.jarKey, slot.jarKey)
      assert.notEqual(h.core.personaMap.get(other.id)?.credentialFingerprint, fingerprint)
      const me = await h.core.sendFn(
        ID,
        {
          method: 'GET',
          url: `${h.target}/me`,
          hopCustody: 'isolated_prove',
          round: { kind: 'no_round', reason: 'test' },
        },
        r1.state.signal,
      )
      assert.equal(me.body, '{"account":"acct-b"}')
      if (r2 !== r1) {
        r2.teardown()
        assert.equal(
          h.core.hostPersonaSessions.get(ID),
          slot,
          "the other round's teardown keeps the first session",
        )
        assert.equal(h.core.personaMap.get(ID)?.credentialFingerprint, fingerprint)
      }
      r1.teardown()
      assert.ok(!h.core.personaMap.has(ID))
      assert.equal(h.core.hostPersonaSessions.get(ID)?.kind, 'tombstone')
    })
  }
})
