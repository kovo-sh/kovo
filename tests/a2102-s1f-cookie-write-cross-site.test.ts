/**
 * A write that a cookie alone signed in asks `cross_site` whatever it answered, for a browser attaches that cookie to
 * another site's request too (Rung 1, hermetic, `$0`). What signed a request in is read off the broker's own record of the
 * hop. Real loopback app, accounts, broker, egress, fact log, seam send, hop tap, surface ledger and open list; no internal
 * mock. Each case that asks has its clean twin.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { requestAuthCarrierOf } from '../src/server/engine/coding-swarm/prove-probed-input.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RealPersona } from './helpers/real-grant.ts'
import { realSeamRun } from './helpers/real-seam-run.ts'
import { watchedRun } from './helpers/watched-run.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SAVE = 'POST /preferences'
const CHECKED = 'POST /profile'
const REFUTED: ProofSettlementState = { kind: 'kernel_judged', outcome: 'enforced_control' }

/** SYNTHETIC accounts, one per way of signing in. */
const COOKIE = { handle: 'cora', authKind: 'cookie', secret: 'sid=synthetic-cora-1' } as const
const BEARER = { handle: 'bea', authKind: 'bearer', secret: 'synthetic-bearer-bea-1' } as const
const login = (handle: string, headers: Readonly<Record<string, string>>): RealPersona => ({
  ...{ handle, authKind: 'login' },
  signedIn: {
    cookies: [{ name: 'sid', value: `synthetic-${handle}-1`, domain: '127.0.0.1', path: '/' }],
    headers,
  },
})
const WITH_CSRF_HEADER = login('cleo', { 'x-csrf-token': 'synthetic-anti-forgery-1' })
const WITH_BEARER = login('max', { authorization: 'Bearer synthetic-bearer-max-1' })
const ACCOUNTS = [COOKIE, BEARER, WITH_CSRF_HEADER, WITH_BEARER]

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => {
    const { cookie, authorization } = req.headers
    if (cookie === undefined && authorization === undefined) {
      res.writeHead(302, { location: '/login' })
    } else if (req.url === '/profile' && req.headers['x-csrf-token'] === undefined) {
      res.writeHead(403)
    } else if (req.method === 'POST' && req.url !== '/api/items') {
      res.writeHead(302, { location: '/preferences' })
    } else {
      res.writeHead(200, { 'content-type': 'application/json' })
      return void res.end('{"ok":true}')
    }
    res.end()
  })
})
let origin = ''
before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

function run(t: TestContext) {
  const { transport, st } = realSeamRun(
    watchedRun(t, { origins: [origin], personas: ACCOUNTS, maxRpsPerOrigin: 200 }),
  )
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: origin, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      ...ACCOUNTS.map(({ handle }) => ({ id: handle, authenticated: true })),
      { id: 'anonymous', authenticated: false },
    ],
  })
  const { send } = createSeamSend(
    st,
    new Set(ACCOUNTS.map(({ handle }) => handle)),
    hop => adapter.recordHop(hop),
    transport,
  )
  const familiesOf = (op: string) => {
    const row = adapter.tally().open.find(r => openOpOf(r) === op)
    assert.ok(row, `${op} is open`)
    return row.outstandingProofFamilies
  }
  return {
    ledger,
    send: async (persona: string, op: string, status: number) => {
      const [method = '', path = ''] = op.split(' ')
      const round = { kind: 'no_round', reason: 'test' } as const
      // One hop per exchange, as a prove-host hop goes out: the redirect itself is the recorded answer.
      const hop = { method, url: `${origin}${path}`, round, followRedirects: false }
      const res = await send(persona, { ...hop, ...(method === 'POST' ? { body: 'a=1' } : {}) })
      assert.equal(res.status, status, op)
    },
    settle: (op: string, reasonCode: string) => {
      const [method = '', path = ''] = op.split(' ')
      const by = { persona: COOKIE.handle, attestedOwners: [], wireObservedServedIdParams: [] }
      ledger.recordProve({
        ...{ origin, method, path, ...by, oracle: 'browser_csrf', verdict: REFUTED, reasonCode },
      })
    },
    carriers: () => ledger.snapshot().operations.flatMap(o => o.answers.map(a => a.requestAuth)),
    asks: (op: string) => familiesOf(op).includes('cross_site'),
    familiesOf,
    openCount: () => adapter.tally().openWork.unprovedCrossSiteCount,
  }
}

describe('a write that a cookie alone signed in', () => {
  it('TP twin: a 302 that sets no cookie asks cross_site and no protocol_state', async t => {
    const s = run(t)
    await s.send(COOKIE.handle, SAVE, 302)
    assert.deepEqual(s.carriers(), ['cookie_only'])
    const asked = ['authz', 'input_execution', 'header_contract', 'cross_site']
    assert.deepEqual(s.familiesOf(SAVE), asked)
    assert.equal(s.openCount(), 1)
  })

  it('asks for a 2xx, and where the session sends an anti-forgery header beside its cookie', async t => {
    const s = run(t)
    await s.send(COOKIE.handle, 'POST /api/items', 200)
    await s.send(WITH_CSRF_HEADER.handle, CHECKED, 302)
    assert.deepEqual(s.carriers(), ['cookie_only', 'cookie_only'])
    assert.ok(s.asks('POST /api/items'))
    assert.ok(s.asks(CHECKED))
  })

  it('a later cookie-signed write is not hidden by the same answer to another carrier', async t => {
    const s = run(t)
    await s.send(BEARER.handle, SAVE, 302)
    assert.ok(!s.asks(SAVE))
    await s.send(COOKIE.handle, SAVE, 302)
    assert.ok(s.asks(SAVE))
  })

  it('the carrier outlives a resume, and a row saved before the field reads as no record', async t => {
    const s = run(t)
    await s.send(COOKIE.handle, SAVE, 302)
    const saved = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    const carriersOf = (from: unknown) => {
      const read = parseSurfaceCheckpoint(from)
      assert.equal(read.kind, 'loaded')
      const resumed = new RunSurfaceLedger()
      if (read.kind === 'loaded') resumed.restore(read.surface)
      return resumed.snapshot().operations.flatMap(o => o.answers.map(a => a.requestAuth))
    }
    assert.deepEqual(carriersOf(saved), ['cookie_only'])
    for (const { answers } of saved.operations) for (const a of answers) delete a.requestAuth
    assert.deepEqual(carriersOf(saved), [undefined])
  })

  it('a kernel refutation settles it; a round that fell short does not', async t => {
    const s = run(t)
    await s.send(COOKIE.handle, SAVE, 302)
    s.settle(SAVE, 'browser_csrf_no_state_change')
    assert.ok(s.asks(SAVE))
    s.settle(SAVE, 'browser_csrf_unauth_twin_changed_state')
    assert.ok(!s.asks(SAVE))
  })
})

describe('clean twin: what another site cannot send, or the app did not act on', () => {
  it('a bearer, a cookie beside a bearer and a signed-out bounce ask nothing', async t => {
    const s = run(t)
    await s.send(BEARER.handle, SAVE, 302)
    await s.send(WITH_BEARER.handle, SAVE, 302)
    await s.send('anonymous', SAVE, 302)
    assert.deepEqual(s.carriers(), ['non_cookie', 'mixed', 'anonymous'])
    assert.ok(!s.asks(SAVE))
    assert.equal(s.openCount(), 0)
  })

  it('a cookie-signed read, and a write refused for want of its token, ask nothing', async t => {
    const s = run(t)
    await s.send(COOKIE.handle, 'GET /preferences', 200)
    await s.send(COOKIE.handle, CHECKED, 403)
    assert.deepEqual(s.carriers(), ['cookie_only', 'cookie_only'])
    assert.ok(!s.asks('GET /preferences'))
    assert.ok(!s.asks(CHECKED))
  })

  it('an exchange nobody recorded the custody of is unattested, never signed out', () => {
    const factLog = new HostFactLog()
    const fact = factLog.recordExchange({
      ...{ exchangeId: 'ex-1', origin: 'http://app-a.test', method: 'POST', pathAndQuery: '/a' },
      ...{
        requestHeaders: { cookie: 'sid=x' },
        status: 200,
        responseHeaders: {},
        responseBody: '',
      },
    } as Parameters<HostFactLog['recordExchange']>[0])
    assert.equal(requestAuthCarrierOf(fact), 'unattested')
    assert.equal(requestAuthCarrierOf(null), 'unattested')
  })
})
