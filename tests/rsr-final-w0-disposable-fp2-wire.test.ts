/**
 * RSR-W0 P1 #5 / FP-2 real-wire loopback (non-kernel, Rung-1 < 5s, defensive clean-twin QA): `kovo.users.disposable()`
 * leases over a 127.0.0.1 signup app with a per-account limiter, recorded in a real `HostFactLog`.
 *
 *  - FP-2 (`anti_abuse_parity`, `app_stated_limits`): a proof round of a rate-limit route NEVER rotates to a fresh
 *    account. A `429` keeps the lease live (the same account reaches the wire again), and Round 2 of the same proof call
 *    signs in as Round 1's account (fresh placeholders, same wire identity). Round 1's stale placeholder still refuses
 *    its carrier in Round 2 (`secret_retired`, zero hops); the lease retires at Round 2's end.
 *  - Rotating control (a non-rate-limit round): the same `429` excludes the lease and Round 2 signs up a NEW account.
 *  - `kovo.http` never sends an unsubstituted placeholder: a raw hop carrying one fails closed with zero hops, through
 *    the real `CodingProveHost` explore round.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import {
  DISPOSABLE_PINNED_REUSED_COUNTER,
  DISPOSABLE_RATE_LIMITED_COUNTER,
  DISPOSABLE_RATE_LIMITED_PINNED_COUNTER,
  type DisposableAccount,
} from '../src/server/verify/coding-prove/prove-disposable-pool.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { UNSUBSTITUTED_PLACEHOLDER_COUNTER } from '../src/server/verify/coding-prove/prove-hop-placeholder-guard.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

/** Per-account limiter: an account's 2nd sign-up attempt (and every later one) draws `429`. */
const accounts = new Map<string, number>()
const hits: { readonly path: string; readonly body: string }[] = []
let origin = ''

function reply(res: ServerResponse, status: number, value: unknown, headers = {}): void {
  res
    .writeHead(status, { 'content-type': 'application/json', ...headers })
    .end(JSON.stringify(value))
}

function handle(req: IncomingMessage, res: ServerResponse, raw: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  hits.push({ path: url.pathname, body: raw })
  if (req.method === 'POST' && url.pathname === '/signup') {
    const email = String((JSON.parse(raw || '{}') as { email?: unknown }).email ?? '')
    const attempts = (accounts.get(email) ?? 0) + 1
    accounts.set(email, attempts)
    if (attempts > 1) return reply(res, 429, { error: 'slow down' }, { 'retry-after': '30' })
    return reply(res, 201, { created: true })
  }
  if (req.method === 'POST' && url.pathname === '/login') {
    const email = String((JSON.parse(raw || '{}') as { email?: unknown }).email ?? '')
    if (!accounts.has(email)) return reply(res, 401, { error: 'no such account' })
    return reply(res, 200, { ok: true }, { 'set-cookie': `sid=s-${randomUUID()}; Path=/` })
  }
  reply(res, 200, { ok: true })
}

const server = createServer((req, res) => {
  const chunks: Buffer[] = []
  req.on('data', c => chunks.push(c as Buffer))
  req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
})

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

/** Host options over the real loopback wire, every hop recorded in one run `HostFactLog`. */
function wireOptions(counters: string[]): CodingProveHostOptions {
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  return {
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: `rsr-fp2-${randomUUID()}`,
    targetOrigin: origin,
    onCounter: name => void counters.push(name),
    send: async (actor, req: RuntimeHttpRequest, signal) => {
      const url = new URL(req.url)
      const body = typeof req.body === 'string' ? req.body : undefined
      const res = await fetch(url, { method: req.method, headers: req.headers, body, signal })
      const responseBody = await res.text()
      const responseHeaders = Object.fromEntries(res.headers)
      const exchangeId = `rsr-fp2:x${++seq}`
      factLog.recordExchange({
        exchangeId,
        origin: url.origin,
        method: req.method.toUpperCase(),
        pathAndQuery: `${url.pathname}${url.search}`,
        status: res.status,
        requestHeaders: { ...req.headers },
        rawRequestBody: body ?? null,
        responseHeaders,
        rawResponseBody: responseBody,
        actor: actor === 'anonymous' ? null : actor,
        actorTenant: null,
        ...{ startedAt: Date.now(), endedAt: Date.now(), durationMs: 0 },
      })
      recordedIds.add(exchangeId)
      const headers = { ...responseHeaders, 'x-kovo-exchange-id': exchangeId }
      return { status: res.status, headers, body: responseBody }
    },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  }
}

function harness() {
  const counters: string[] = []
  const core = buildProveHostCore(wireOptions(counters))
  let seq = 0
  /** Round `round` of the proof call `proof` (its `usedPlaintexts` identity), under the declared `oracle`. */
  const openRound = (round: 1 | 2, proof: Set<string>, oracle?: string) => {
    const input = oracle === undefined ? { args: {} } : { args: {}, oracle }
    const { state } = openRoundSandbox(
      core,
      ++seq,
      round,
      input,
      proof,
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    const api = openRoundAuthHandshake(core, state, proof)
    const teardown = () => {
      for (const fn of state.deferred.splice(0).reverse()) fn()
      releaseRoundQuiesce(core, state.session)
    }
    return { state, api, teardown }
  }
  return { counters, openRound }
}

const flow = (label: string, acct: DisposableAccount) => ({
  kind: 'external_flow' as const,
  flow: {
    label,
    steps: [
      {
        request: {
          method: 'POST',
          url: '/signup',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ email: acct.email, password: acct.password }),
        },
      },
      {
        request: {
          method: 'POST',
          url: '/login',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ email: acct.email, password: acct.password }),
        },
        capture: { kind: 'set_cookie' as const },
      },
    ],
  },
})

/** The wire email of every `/signup` hop since `from` (what the target actually saw). */
const signupEmails = (from: number): string[] =>
  hits
    .slice(from)
    .filter(h => h.path === '/signup')
    .map(h => String((JSON.parse(h.body) as { email?: unknown }).email))

describe('RSR-W0 FP-2: a rate-limit proof never rotates its disposable account', () => {
  for (const oracle of ['anti_abuse_parity', 'app_stated_limits']) {
    it(`${oracle}: a 429 keeps the lease, Round 2 reuses Round 1's account, then it retires`, async () => {
      const h = harness()
      const proof = new Set<string>()
      const from = hits.length
      const r1 = h.openRound(1, proof, oracle)
      const a1 = r1.api.disposable()
      await r1.api.loginAs(flow(`${oracle}-1`, a1), r1.state.signal)
      // The account's second sign-up draws the limiter's 429: the evidence, never a reason to rotate.
      await r1.api.loginAs(flow(`${oracle}-2`, a1), r1.state.signal)
      assert.ok(h.counters.includes(DISPOSABLE_RATE_LIMITED_PINNED_COUNTER))
      assert.ok(!h.counters.includes(DISPOSABLE_RATE_LIMITED_COUNTER), 'never excluded on 429')
      assert.equal(r1.api.disposable(), a1, 'the same live lease after the 429')
      const before3 = hits.length
      await r1.api.loginAs(flow(`${oracle}-3`, a1), r1.state.signal)
      assert.ok(hits.length > before3, 'the pinned account still reaches the wire')
      const r1Emails = signupEmails(from)
      assert.equal(new Set(r1Emails).size, 1, `one account across round 1: ${r1Emails.join(',')}`)
      r1.teardown()

      const r2 = h.openRound(2, proof, oracle)
      const a2 = r2.api.disposable()
      assert.notEqual(a2.email, a1.email, 'Round 2 holds fresh placeholders')
      const before4 = hits.length
      await r2.api.loginAs(flow(`${oracle}-4`, a2), r2.state.signal)
      assert.deepEqual(signupEmails(before4), [r1Emails[0]], 'Round 2 rides Round 1 account')
      assert.ok(h.counters.includes(DISPOSABLE_PINNED_REUSED_COUNTER))
      // Round 1's placeholder ended with its round: it refuses its carrier, zero hops.
      const before5 = hits.length
      await assert.rejects(r2.api.loginAs(flow(`${oracle}-5`, a1), r2.state.signal), {
        code: 'secret_retired',
      })
      assert.equal(hits.length, before5)
      r2.teardown()

      // Retired at Round 2's end: a later proof call (rotating) never sees that account again.
      const r3 = h.openRound(1, new Set())
      const before6 = hits.length
      await r3.api.loginAs(flow(`${oracle}-6`, r3.api.disposable()), r3.state.signal)
      const [fresh] = signupEmails(before6)
      assert.ok(fresh !== undefined && fresh !== r1Emails[0], 'a new proof call leases afresh')
      r3.teardown()
    })
  }

  it('rotating control: a non-rate-limit round excludes a 429 lease and Round 2 signs up anew', async () => {
    const h = harness()
    const proof = new Set<string>()
    const from = hits.length
    const r1 = h.openRound(1, proof, 'tenancy_canary')
    const a1 = r1.api.disposable()
    await r1.api.loginAs(flow('rot-1', a1), r1.state.signal)
    await assert.rejects(r1.api.loginAs(flow('rot-2', a1), r1.state.signal))
    assert.ok(h.counters.includes(DISPOSABLE_RATE_LIMITED_COUNTER))
    assert.notEqual(r1.api.disposable().email, a1.email, 'excluded: the pool leases the next one')
    const [r1Email] = signupEmails(from)
    r1.teardown()
    const r2 = h.openRound(2, proof, 'tenancy_canary')
    const before = hits.length
    await r2.api.loginAs(flow('rot-3', r2.api.disposable()), r2.state.signal)
    const [r2Email] = signupEmails(before)
    assert.ok(r2Email !== undefined && r2Email !== r1Email, 'Round 2 signs up a NEW account')
    r2.teardown()
  })
})

describe('RSR-W0 kovo.http refuses unsubstituted secret placeholders (zero hops)', () => {
  it('a raw kovo.http hop carrying a disposable placeholder fails closed; a clean hop still sends', async () => {
    const counters: string[] = []
    const host = createCodingProveHost(wireOptions(counters))
    const from = hits.length
    const out = await host.runExploreScript({
      script: `
        const acct = kovo.users.disposable()
        let refused = 'sent'
        try {
          await kovo.http('alice', { method: 'POST', url: '/signup', json: { email: acct.email, password: acct.password } })
        } catch (e) { refused = String(e && e.message) }
        console.log('REFUSED ' + refused)
        try {
          await kovo.http('alice', { method: 'GET', url: '/profile', headers: { 'x-email': acct.email } })
        } catch (e) { console.log('HEADER ' + String(e && e.message)) }
        const ok = await kovo.http('alice', { method: 'GET', url: '/public' })
        console.log('PUBLIC ' + ok.status)
      `,
      timeoutMs: 10_000,
    })
    const lines = out.consoleLines.join('\n')
    assert.match(
      lines,
      /REFUSED kovo\.http: the request carries a user\.secret\(\) \/ kovo\.users\.disposable\(\)/,
    )
    assert.match(lines, /HEADER kovo\.http: the request carries/)
    assert.match(lines, /PUBLIC 200/, lines)
    const sent = hits.slice(from)
    assert.deepEqual(
      sent.map(h => h.path),
      ['/public'],
      'only the clean hop reached the wire',
    )
    assert.ok(!sent.some(h => h.body.includes('kovo-secret-')), 'no placeholder token on the wire')
    assert.equal(counters.filter(c => c === UNSUBSTITUTED_PLACEHOLDER_COUNTER).length, 2)
  })
})
