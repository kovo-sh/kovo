/**
 * An `auth_bypass` round that also signs in through `user.loginAs` (recall-61c3faf82e), over real loopback wire and the
 * untouched kernel. The host records its sign-in hops on the round under ids the fact log never issued; they are no
 * script evidence, so they never void the round. Every script exchange still has to be in the fact log, and a session the
 * sign-in legitimately opened is never a bypass.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { HANDSHAKE_LEDGER_RECORDED_COUNTER } from '../src/server/verify/coding-prove/prove-handshake-ledger.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  answersOwner,
  LIVE_OWNER,
  OWNER_REFERENCE,
  ownerSteps,
} from './helpers/auth-bypass-owner-evidence.ts'

type AppMode = 'trusts_forwarded_identity' | 'enforces_session'

const SERVED = { records: [{ note: 'quarterly review draft', reference: OWNER_REFERENCE }] }

/** `/admin` needs a session (cookie or Bearer); the vulnerable build also trusts a client-sent identity header. */
async function startApp(t: TestContext, mode: AppMode): Promise<string> {
  const sessions = new Set<string>()
  const server = createServer((req, res) => {
    if (answersOwner(req, res, SERVED)) return
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    }
    const { pathname } = new URL(req.url ?? '/', 'http://app')
    const cookie = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
    const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const signedIn = sessions.has(cookie ?? '') || sessions.has(bearer)
    const mint = (): string => {
      const value = randomBytes(16).toString('hex')
      sessions.add(value)
      return value
    }
    req.resume()
    if (pathname === '/login')
      return json(302, {}, { location: '/gone', 'set-cookie': `sid=${mint()}; Path=/` })
    if (pathname === '/token') return json(200, { access_token: mint() })
    if (pathname === '/status') return json(200, { ok: true })
    if (pathname !== '/admin') return json(404, { error: 'not found' })
    const forwarded = req.headers['x-forwarded-user'] === 'qa-reviewer'
    if (signedIn || (forwarded && mode === 'trusts_forwarded_identity')) return json(200, SERVED)
    return json(401, { error: 'login required' })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(resolve => server.close(() => resolve()))
  })
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  return `http://127.0.0.1:${address.port}`
}

/** Sign-in hops of different paths and statuses: a `302` cookie login that lands on a `404`, a `200` token issue. */
const SIGN_IN = {
  cookie: `const s = await kovo.users.anon.loginAs({ label: 'local', steps: [
    { request: { method: 'POST', url: '/login' }, capture: { kind: 'set_cookie' } },
  ] });`,
  bearer: `const s = await kovo.users.anon.loginAs({ label: 'local', steps: [
    { request: { method: 'POST', url: '/token' },
      capture: { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } } },
  ] });`,
} as const

const CONTROL = `await kovo.control(() => kovo.users.anon.fetch('/admin'));`
const HEADER_PROBE = `await kovo.probe(() => kovo.users.anon.fetch('/admin', { headers: { 'x-forwarded-user': 'qa-reviewer' } }));`
const SESSION_PROBE = `await kovo.probe(() => s.fetch('/admin'));`

async function prove(t: TestContext, mode: AppMode, script: string) {
  const rt = await createSeamScanRuntime({ target: await startApp(t, mode), personas: LIVE_OWNER })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'auth_bypass',
    mode: 'client_supplied_identity',
    script,
  })
  const signInHops = rt.counters()[HANDSHAKE_LEDGER_RECORDED_COUNTER] ?? 0
  assert.ok(signInHops > 0, `the round recorded a sign-in hop: ${JSON.stringify(out)}`)
  return out
}

describe('auth_bypass round with host sign-in hops', () => {
  for (const [carrier, signIn] of Object.entries(SIGN_IN)) {
    it(`TP twin: a ${carrier} sign-in beside the differential still confirms`, async t => {
      const out = await prove(
        t,
        'trusts_forwarded_identity',
        signIn + ownerSteps('/admin') + CONTROL + HEADER_PROBE,
      )
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(out.receiptId)
    })

    it(`clean twin: a ${carrier} sign-in beside an enforced check never confirms`, async t => {
      const out = await prove(
        t,
        'enforces_session',
        signIn + ownerSteps('/admin') + CONTROL + HEADER_PROBE,
      )
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'auth_bypass_probe_not_served')
      assert.equal(out.receiptId, undefined)
    })

    it(`clean twin: the session a ${carrier} sign-in opened is no bypass`, async t => {
      const out = await prove(t, 'enforces_session', signIn + CONTROL + SESSION_PROBE)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'probe_host_credential_escalation')
      assert.equal(out.receiptId, undefined)
    })
  }

  for (const [carrier, signIn] of Object.entries(SIGN_IN)) {
    it(`a ${carrier} sign-in keeps its place on the run order: refused between the arms, harmless after them`, async t => {
      const mode = 'trusts_forwarded_identity'
      const between = ownerSteps('/admin') + CONTROL + signIn + HEADER_PROBE
      const out = await prove(t, mode, between)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'auth_bypass_control_illegitimate', JSON.stringify(out))
      const after = await prove(t, mode, ownerSteps('/admin') + CONTROL + HEADER_PROBE + signIn)
      assert.equal(after.confirmed, true, JSON.stringify(after))
    })
  }

  it('a script cannot name the sign-in role, so no script exchange escapes the fact-log check', async t => {
    // An untyped options value reaches the round's own check, past the `kovo.d.ts` preflight.
    const forged = `await kovo.users.anon.fetch('/status', JSON.parse('{"role":"auth_handshake"}'));`
    const script = SIGN_IN.cookie + forged + CONTROL + HEADER_PROBE
    const out = await prove(t, 'trusts_forwarded_identity', script)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'misuse_legacy_role_option')
  })
})

/** A prove host whose recording transport loses the hops `lost` picks (sent, answered, never in the fact log). */
async function proveWithLostHops(
  t: TestContext,
  script: string,
  lost: (req: RuntimeHttpRequest) => boolean,
) {
  const target = await startApp(t, 'trusts_forwarded_identity')
  const factLog = new HostFactLog()
  const { send, evidence } = bindRecordedEvidence(factLog, async (persona, req, signal) => {
    const credential = persona === 'member' ? LIVE_OWNER.owner.headers : {}
    const res = await fetch(req.url, {
      method: req.method,
      headers: { ...(req.headers ?? {}), ...credential },
      body: req.body ?? null,
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const headers = Object.fromEntries(res.headers.entries())
    if (lost(req)) return { status: res.status, headers, body }
    const exchangeId = randomUUID()
    const url = new URL(req.url)
    factLog.recordExchange({
      exchangeId,
      method: req.method,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: { ...(req.headers ?? {}) },
      rawRequestBody: req.body ?? null,
      responseHeaders: headers,
      rawResponseBody: body,
      actor: persona,
    })
    return { status: res.status, headers: { ...headers, 'x-kovo-exchange-id': exchangeId }, body }
  })
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(evidence),
    runId: `auth-bypass-sign-in-${randomUUID()}`,
    targetOrigin: target,
    allowedOrigins: [target],
    // `kovo.users.owner` resolves to the run's one persona.
    personas: attestedPersonas([testProvePersona('member', 'tenant-a')]),
    credentialVault: {
      kind: 'bound',
      personaLoginUniverse: () => 'round_universe',
      // The declared liveness read is public here: both its hops land on the round, and the mint stays unconfirmed.
      loginPersona: async (_persona, _sessionKey, _caller, liveness) => {
        const headers = { cookie: `sid=${randomBytes(16).toString('hex')}` }
        const read = await liveness(`${target}/status?liveness=1`, headers)
        return { kind: 'mint_unconfirmed', headers, exchange: { kind: 'anon_not_denied', read } }
      },
      stepUpFactorCode: () => null,
      personaLoginOrigins: () => new Set(),
      vaultSecret: () => null,
    },
    onCounter: name => counters.push(name),
    send,
  })
  const out = await host.runProofScript({
    oracle: 'auth_bypass',
    mode: 'client_supplied_identity',
    script,
  })
  assert.ok(counters.includes(HANDSHAKE_LEDGER_RECORDED_COUNTER), JSON.stringify(out))
  return out
}

describe('auth_bypass round with a script exchange outside the fact log', () => {
  const pathOf = (req: RuntimeHttpRequest) => new URL(req.url).pathname
  const forwarded = (req: RuntimeHttpRequest) => 'x-forwarded-user' in (req.headers ?? {})
  const STEP = `await kovo.users.anon.fetch('/status');`
  const script = SIGN_IN.cookie + STEP + CONTROL + HEADER_PROBE

  const PERSONA_LOGIN = `await kovo.users.anon.loginAs(kovo.users.all.find(u => u.id === 'member'));`

  for (const [name, signIn] of [
    ['external_flow', SIGN_IN.cookie],
    ['persona_login', PERSONA_LOGIN],
  ] as const) {
    it(`${name}: the round with every script exchange recorded confirms`, async t => {
      const out = await proveWithLostHops(
        t,
        signIn + ownerSteps('/admin') + STEP + CONTROL + HEADER_PROBE,
        () => false,
      )
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
  }

  for (const [name, lost] of [
    ['control', req => pathOf(req) === '/admin' && !forwarded(req)],
    ['probe', req => pathOf(req) === '/admin' && forwarded(req)],
    ['setup step', req => pathOf(req) === '/status'],
    ['every script exchange', req => pathOf(req) !== '/login'],
  ] as const satisfies readonly (readonly [string, (req: RuntimeHttpRequest) => boolean])[]) {
    it(`unrecorded ${name}: rejects as evidence_not_in_fact_log`, async t => {
      const out = await proveWithLostHops(t, script, lost)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'evidence_not_in_fact_log', JSON.stringify(out))
    })
  }
})
