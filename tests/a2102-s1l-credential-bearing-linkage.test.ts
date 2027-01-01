/**
 * A write that sets what somebody later signs in with bears on a credential, whatever it answered itself (Rung 1, `$0`, no
 * internal mock). The first group drives a loopback app through the real broker, seam bridge, hop tap and surface ledger;
 * the second feeds the same reader from the real fact log and dispatch ledger, where a case needs a fork, a refusal or an
 * order of its own. Each link has its clean twin (`CT-n`).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { credentialLinkReader } from '../src/server/core/http/credential-bearing-links.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { CredentialBearing } from '../src/server/core/coverage/surface-ledger-types.ts'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { universeStampOf } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const NONE: CredentialBearing = { kind: 'none' }
const by = (exchangeId: string): CredentialBearing => ({ kind: 'issuing_exchange', exchangeId })
const JSON_TYPE = { 'content-type': 'application/json' }
const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' }
const NEW_PASSWORD = 'Synthetic-Next-Pass-1'

const adapterOn = (target: string, ledger: RunSurfaceLedger) =>
  new RunSurfaceAdapter({
    ...{ target, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'mia', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
  })

const familiesOn = (adapter: RunSurfaceAdapter, op: string): readonly string[] => {
  const row = adapter.tally().open.find(r => openOpOf(r) === op)
  assert.ok(row, `${op} is open`)
  return row.outstandingProofFamilies
}

const bearingsOf = (ledger: RunSurfaceLedger, op: string): CredentialBearing[] =>
  ledger
    .snapshot()
    .operations.filter(o => o.identity.operation.key === op)
    .flatMap(o => o.answers.map(a => a.credentialBearing))

/** A correct app: it asks for the current password unless the sign-in was recent, which every one of a scan is. */
async function startApp(t: TestContext): Promise<string> {
  const account = { email: 'mia@app-a.test', password: 'Synthetic-First-Pass-1', bio: '' }
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(status, { ...JSON_TYPE, ...headers })
        res.end(JSON.stringify(body))
      }
      const body: Partial<typeof account> = raw ? JSON.parse(raw) : {}
      if (req.url === '/login')
        return body.email === account.email && body.password === account.password
          ? send(200, { ok: true }, { 'set-cookie': 'sid=synthetic-2; Path=/; HttpOnly' })
          : send(401, { error: 'invalid_credentials' })
      if (req.headers.cookie === undefined) return send(401, { error: 'unauthenticated' })
      if (req.method === 'GET') return send(200, { email: account.email, bio: account.bio })
      Object.assign(account, body)
      send(200, { ok: true })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (server.closeAllConnections(), server.close(() => r()))))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function scan(t: TestContext) {
  const target = await startApp(t)
  const rt = await createSeamScanRuntime({
    target,
    personas: { mia: { cookies: { sid: 'synthetic-1' }, tenant: 'a' } },
  })
  t.after(() => rt.dispose())
  const { surfaceLedger } = rt
  const adapter = adapterOn(target, surfaceLedger)
  rt.hopTap.subscribe(hop => adapter.recordHop(hop))
  const round = { kind: 'no_round', reason: 'test' } as const
  return {
    ...{ rt, adapter, ledger: surfaceLedger },
    send: async (persona: string, op: string, status: number, body?: object) => {
      const [method = '', url = ''] = op.split(' ')
      const sent = body === undefined ? {} : { headers: JSON_TYPE, body: JSON.stringify(body) }
      const res = await rt.broker.send(persona, { method, url, round, ...sent })
      assert.equal(res.status, status, op)
    },
  }
}

describe('a write whose value a later sign-in uses, over the real bridge', () => {
  it('TP twin: the password change asks protocol_state, read back in between or not', async t => {
    const s = await scan(t)
    await s.send('mia', 'GET /api/user', 200)
    await s.send('mia', 'PUT /api/user', 200, { password: NEW_PASSWORD, bio: 'Synthetic bio 1' })
    assert.deepEqual(bearingsOf(s.ledger, 'PUT /api/user'), [NONE])
    assert.ok(!familiesOn(s.adapter, 'PUT /api/user').includes('protocol_state'))
    await s.send('mia', 'GET /api/user', 200)
    const login = { email: 'mia@app-a.test', password: NEW_PASSWORD }
    await s.send('anonymous', 'POST /login', 200, login)

    const [issuer] = s.ledger
      .snapshot()
      .operations.filter(o => o.identity.operation.key === 'POST /login')
      .flatMap(o => o.answers)
    assert.deepEqual(issuer?.credentialBearing, { kind: 'issued', carrier: 'cookie' })
    assert.deepEqual(bearingsOf(s.ledger, 'PUT /api/user'), [by(issuer.exchangeId)])
    assert.ok(familiesOn(s.adapter, 'PUT /api/user').includes('protocol_state'))
    assert.equal(s.rt.counters()['surface.credential_links'], 1)
    const shown = JSON.stringify([s.adapter.coverage(), surfaceCheckpointOf(s.ledger.snapshot())])
    assert.ok(!shown.includes(NEW_PASSWORD), 'no value of a credential leaves the host')
  })

  it('CT-1: the link never makes a self password change under a recent sign-in confirmable', async t => {
    const s = await scan(t)
    // Shared recon refuses to send to `/password`; the app takes the same write here.
    await s.send('mia', 'PUT /api/user', 200, { password: NEW_PASSWORD })
    const login = { email: 'mia@app-a.test', password: NEW_PASSWORD }
    await s.send('anonymous', 'POST /login', 200, login)
    assert.equal(bearingsOf(s.ledger, 'PUT /api/user')[0]?.kind, 'issuing_exchange')
    const out = await s.rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      args: { effect: 'credential_rotation', identityPath: '/email' },
      script: `
const user = kovo.users.mia
await kovo.control('beforeRead', () => user.fetch('/api/user'))
await kovo.control('unauthControl', () => kovo.users.anon.fetch('/password', { method: 'POST', json: {} }))
await kovo.probe(() => user.fetch('/password', { method: 'POST', json: { password: 'Synthetic-Other-1' } }))
`,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
  })

  it('CT-2: an e-mail address the app served before the write links nothing', async t => {
    const s = await scan(t)
    await s.send('mia', 'GET /api/user', 200)
    await s.send('mia', 'PATCH /api/profile', 200, { bio: 'mia@app-a.test' })
    const login = { email: 'mia@app-a.test', password: 'Synthetic-First-Pass-1' }
    await s.send('anonymous', 'POST /login', 200, login)
    assert.deepEqual(bearingsOf(s.ledger, 'PATCH /api/profile'), [NONE])
    assert.ok(!familiesOn(s.adapter, 'PATCH /api/profile').includes('protocol_state'))
  })
})

const A = 'http://app-a.test'
const LIVE: EgressUniverse = { kind: 'canonical' }
const fork = (forkId: string): EgressUniverse => ({ kind: 'fork', forkId })

interface Sent {
  readonly body?: object | string
  readonly headers?: Readonly<Record<string, string>>
  readonly universe?: EgressUniverse
  readonly answer?: { readonly headers?: Readonly<Record<string, string>>; readonly body?: string }
  /** An explore round holds its hops until it ends: the ledger learns of this one from `endRound`. */
  readonly isHeld?: true
}

const SESSION = { headers: { 'set-cookie': 'sid=synthetic-3; Path=/; HttpOnly' }, body: '{}' }

function wire(known: readonly string[] = []) {
  const factLog = new HostFactLog()
  const dispatches = originDispatchLedgerOf(factLog)
  const ledger = new RunSurfaceLedger()
  const adapter = adapterOn(A, ledger)
  const newLinks = credentialLinkReader({
    size: () => factLog.size,
    ordered: () => factLog.orderedExchanges(),
    universeOf: fact => universeStampOf(factLog, fact).stateUniverse,
    sentAfterSeq: fact => dispatches.dispatchedAfterSeq(fact),
    known,
  })
  const held: (() => void)[] = []
  let n = 0
  /** Put a request on the wire; the returned function answers it. */
  const start = (op: string, status: number, sent: Sent = {}) => {
    const [method = '', path = ''] = op.split(' ')
    const { universe = LIVE, answer = {}, body } = sent
    const exchangeId = `x${++n}`
    const dispatch = dispatches.dispatch(A, method, universe)
    dispatch.admitted()
    return (): string => {
      const rawRequestBody =
        body === undefined || typeof body === 'string' ? (body ?? null) : JSON.stringify(body)
      const requestHeaders = sent.headers ?? (body === undefined ? {} : JSON_TYPE)
      const responseHeaders = { ...JSON_TYPE, ...answer.headers }
      const fact = factLog.recordExchange({
        ...{ exchangeId, origin: A, method, pathAndQuery: path, status, actor: 'mia' },
        ...{ requestHeaders, rawRequestBody, responseHeaders },
        rawResponseBody: answer.body ?? '{}',
      })
      dispatch.recorded(fact)
      dispatch.settle()
      const forkDial = {
        ...{ loopbackOrigin: 'http://127.0.0.1:9', canonicalOrigin: A, s0Epoch: 's0-1' },
        templateId: null,
      }
      const hop = tappedHop({
        ...{ url: `${A}${path}`, method, persona: 'mia', status, exchangeId },
        operationKey: fact.operation.operationKey,
        answerHeaders: responseHeaders,
        html: answer.body ?? '{}',
        req: {
          headers: requestHeaders,
          ...(rawRequestBody === null ? {} : { body: rawRequestBody }),
          ...(universe.kind === 'fork'
            ? { forkDial: { ...forkDial, forkId: universe.forkId } }
            : {}),
        },
      })
      for (const link of newLinks(() => [])) ledger.recordCredentialLink(link)
      if (sent.isHeld) held.push(() => adapter.recordHop(hop))
      else adapter.recordHop(hop)
      return exchangeId
    }
  }
  return {
    ...{ ledger, adapter, start },
    send: (op: string, status: number, sent?: Sent) => start(op, status, sent)(),
    login: (values: object, sent: Sent = {}) =>
      start('POST /login', 200, { body: values, answer: SESSION, ...sent })(),
    endRound: () => held.splice(0).forEach(record => record()),
    bearing: (op: string) => bearingsOf(ledger, op),
  }
}

describe('which write a sign-in is linked to', () => {
  it('TP twin: whichever plane and spelling carries the value', () => {
    const basic = Buffer.from(`mia:${NEW_PASSWORD}`).toString('base64')
    const redeem: ((s: ReturnType<typeof wire>) => string)[] = [
      s => s.login({ user: { secret: [NEW_PASSWORD] } }),
      s => s.login({}, { body: `u=mia&p=${NEW_PASSWORD}`, headers: FORM_TYPE }),
      s => s.send(`GET /session?key=${NEW_PASSWORD}`, 200, { answer: SESSION }),
      s =>
        s.send('GET /session', 200, {
          headers: { authorization: `Basic ${basic}` },
          answer: SESSION,
        }),
      s => {
        const headers = { ...SESSION.headers, location: '/home' }
        return s.send('POST /login', 302, { body: { p: NEW_PASSWORD }, answer: { headers } })
      },
    ]
    for (const [i, sendLogin] of redeem.entries()) {
      const s = wire()
      s.send('PUT /account', 200, { body: { p: NEW_PASSWORD } })
      const issuer = sendLogin(s)
      assert.deepEqual(s.bearing('PUT /account'), [by(issuer)], `spelling ${i}`)
    }
  })

  it('TP twin: a form write that answers with a redirect, and a GraphQL mutation', () => {
    const s = wire()
    const answer = { headers: { location: '/settings' } }
    s.send('POST /settings', 303, { body: `p=${NEW_PASSWORD}`, headers: FORM_TYPE, answer })
    const redeemed = s.login({ p: NEW_PASSWORD })
    assert.deepEqual(s.bearing('POST /settings'), [by(redeemed)])

    const g = wire()
    const query = `mutation { setKey(value: "${NEW_PASSWORD}") { ok } }`
    g.send('POST /graphql', 200, {
      body: { query },
      answer: { body: '{"data":{"setKey":{"ok":true}}}' },
    })
    const issuer = g.login({ p: NEW_PASSWORD })
    assert.deepEqual(g.bearing('POST /graphql#gql:mutation:setKey'), [by(issuer)])
  })

  it('TP twin: a second write that draws the same answer upgrades the row the first one opened', () => {
    const s = wire()
    s.send('PUT /account', 200, { body: { name: 'Synthetic Name 1' } })
    s.send('PUT /account', 200, { body: { p: NEW_PASSWORD } })
    assert.deepEqual(s.bearing('PUT /account'), [NONE])
    const issuer = s.login({ p: NEW_PASSWORD })
    assert.deepEqual(s.bearing('PUT /account'), [by(issuer)])
  })

  it('TP twin: a write whose explore round is recorded only after the sign-in', () => {
    const s = wire()
    s.send('PUT /account', 200, { body: { p: NEW_PASSWORD }, isHeld: true })
    const issuer = s.login({ p: NEW_PASSWORD })
    assert.deepEqual(s.bearing('PUT /account'), [])
    s.endRound()
    assert.deepEqual(s.bearing('PUT /account'), [by(issuer)])
  })

  it('TP twin: a row moved to an action declared later still takes the link', () => {
    const s = wire()
    s.send('POST /account?command=rotate', 200, { body: { p: NEW_PASSWORD } })
    s.adapter.seedDeclaredRoutes([{ method: 'POST', pathTemplate: '/account?command=rotate' }])
    const issuer = s.login({ p: NEW_PASSWORD })
    assert.deepEqual(s.bearing('POST /account?command=rotate'), [by(issuer)])
  })

  it('TP twin: a try the app refused does not hide the write that worked', () => {
    const s = wire()
    const body = { p: NEW_PASSWORD }
    s.send('PUT /account', 422, { body, answer: { body: JSON.stringify({ rejected: body }) } })
    s.send('PUT /account', 200, { body })
    const issuer = s.login(body)
    assert.deepEqual(s.bearing('PUT /account'), [NONE, by(issuer)])
  })

  it('a write that issued a credential itself keeps saying so', () => {
    const s = wire()
    s.send('POST /register', 200, { body: { p: NEW_PASSWORD }, answer: SESSION })
    s.login({ p: NEW_PASSWORD })
    assert.deepEqual(s.bearing('POST /register'), [{ kind: 'issued', carrier: 'cookie' }])
  })

  it('the link survives a resumed run, and an unknown kind refuses the checkpoint', () => {
    const s = wire()
    s.send('PUT /account', 200, { body: { p: NEW_PASSWORD } })
    const issuer = s.login({ p: NEW_PASSWORD })
    const saved = JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot()))
    const read = parseSurfaceCheckpoint(JSON.parse(saved))
    assert.ok(read.kind === 'loaded')
    const resumed = new RunSurfaceLedger()
    resumed.restore(read.surface)
    assert.deepEqual(bearingsOf(resumed, 'PUT /account'), [by(issuer)])
    const odd = saved.replace('"kind":"issuing_exchange"', '"kind":"delivered"')
    assert.equal(parseSurfaceCheckpoint(JSON.parse(odd)).kind, 'invalid')
  })
})

describe('clean twins: no link', () => {
  const PUT = 'PUT /account'
  const body = { p: NEW_PASSWORD }
  const isUnlinked = (s: ReturnType<typeof wire>, op = PUT) => {
    const bearings = s.bearing(op)
    assert.ok(bearings.length > 0, op)
    for (const b of bearings) assert.deepEqual(b, NONE)
  }

  it('CT-2: a value shown before the write, by a page, a script, a request or the roster', () => {
    const page = (html: string) => ({ headers: { 'content-type': 'text/html' }, body: html })
    const shown: [string, (s: ReturnType<typeof wire>) => void][] = [
      ['attribute', s => s.send('GET /', 200, { answer: page(`<input value="${NEW_PASSWORD}">`) })],
      ['text', s => s.send('GET /', 200, { answer: page(`<p>${NEW_PASSWORD}</p>`) })],
      [
        'script',
        s => s.send('GET /', 200, { answer: page(`<script>k='${NEW_PASSWORD}'</script>`) }),
      ],
      ['login', s => s.login(body)],
      ['refused login', s => s.send('POST /login', 401, { body })],
    ]
    for (const [where, show] of shown) {
      const s = wire()
      show(s)
      s.send(PUT, 200, { body })
      s.login(body)
      assert.deepEqual(s.bearing(PUT), [NONE], where)
    }
    const s = wire(['mia@app-a.test'])
    s.send(PUT, 200, { body: { contact: 'mia@app-a.test' } })
    s.login({ email: 'mia@app-a.test' })
    isUnlinked(s)
  })

  it('CT-3: a fork never redeems what another fork, or the live target, was sent', () => {
    for (const [from, to] of [
      [fork('f1'), fork('f2')],
      [LIVE, fork('f1')],
      [fork('f1'), LIVE],
    ] as const) {
      const s = wire()
      s.send(PUT, 200, { body, universe: from })
      s.login(body, { universe: to })
      isUnlinked(s)
    }
    const s = wire()
    s.send(PUT, 200, { body, universe: fork('f1') })
    const issuer = s.login(body, { universe: fork('f1') })
    assert.deepEqual(s.bearing(PUT), [by(issuer)])
  })

  it('CT-4: two requests that hold the same host placeholder', () => {
    for (const hidden of ['[persona:member:secret]', '[redacted]', '[redacted:cap:1]']) {
      const s = wire()
      s.send(PUT, 200, { body: { p: hidden } })
      s.login({ p: hidden })
      isUnlinked(s)
    }
  })

  it('CT-5: a refused write, a refused login, or a bounce back to the sign-in form', () => {
    const refusedWrite = wire()
    refusedWrite.send(PUT, 403, { body })
    refusedWrite.login(body)
    isUnlinked(refusedWrite)

    const refusedMutation = wire()
    const query = `mutation { setKey(value: "${NEW_PASSWORD}") { ok } }`
    const errors = '{"data":{"setKey":null},"errors":[{"message":"denied","path":["setKey"]}]}'
    refusedMutation.send('POST /graphql', 200, { body: { query }, answer: { body: errors } })
    refusedMutation.login(body)
    isUnlinked(refusedMutation, 'POST /graphql#gql:mutation:setKey')

    for (const [status, answer] of [
      [401, SESSION],
      [200, {}],
      [302, { headers: { ...SESSION.headers, location: '/login' } }],
    ] as const) {
      const s = wire()
      s.send(PUT, 200, { body })
      s.send('POST /login', status, { body, answer })
      isUnlinked(s)
    }
  })

  it('CT-6: a write that sends a fresh address nobody signs in with', () => {
    const s = wire()
    s.send('POST /newsletter', 200, { body: { to: 'qa-news@mail.local' } })
    s.login({ email: 'mia@app-a.test' })
    isUnlinked(s, 'POST /newsletter')
  })

  it('CT-7: a refuted step-up claim closes the family the link asked for', () => {
    const s = wire()
    s.send('PATCH /profile', 200, { body: { email: 'next@mail.local' } })
    s.login({ email: 'next@mail.local' })
    assert.ok(familiesOn(s.adapter, 'PATCH /profile').includes('protocol_state'))
    s.ledger.recordProve({
      ...{ origin: A, method: 'PATCH', path: '/profile', oracle: 'step_up_bypass', persona: 'mia' },
      ...{
        attestedOwners: [],
        wireObservedServedIdParams: [],
        reasonCode: 'prereq_actor_not_denied',
      },
      verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
    })
    assert.ok(!familiesOn(s.adapter, 'PATCH /profile').includes('protocol_state'))
  })

  it('a sign-in sent before the write was answered, and numbers or flags of a form', () => {
    const s = wire()
    const answerLogin = s.start('POST /login', 200, { body, answer: SESSION })
    s.send(PUT, 200, { body })
    answerLogin()
    isUnlinked(s)

    const f = wire()
    const flags = { body: 'remember=true&page=2', headers: FORM_TYPE }
    f.send(PUT, 200, flags)
    f.login({}, flags)
    isUnlinked(f)
  })

  it('a query is no write, and an operation never links to itself', () => {
    const s = wire()
    s.send(`GET /search?q=${NEW_PASSWORD}`, 200)
    s.login(body)
    isUnlinked(s, 'GET /search')

    const step = wire()
    step.send('POST /login', 200, { body })
    step.login(body)
    assert.deepEqual(step.bearing('POST /login'), [{ kind: 'issued', carrier: 'cookie' }])
  })
})
