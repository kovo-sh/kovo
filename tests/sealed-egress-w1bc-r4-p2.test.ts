/**
 * Rounds of two prove hosts on one broker and one run, and the last ways past the live egress judge and the plaintext
 * WebSocket gate. Real prove hosts, a real broker, the real self-principal ledger and real byte streams; what reached a
 * target is read off the target.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { duplexPair } from 'node:stream'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { openPlaintextWsTunnelGate } from '../src/server/boundary/egress/plaintext-ws-tunnel-gate.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  brokerDialOf,
  LiveEgressJudges,
} from '../src/server/boundary/transport/live-egress-judge.ts'
import { PersonaSelfPrincipalLedger } from '../src/server/boundary/transport/persona-self-principal.ts'
import { STATE_CHANGE_APPROVED } from '../src/server/boundary/transport/request-admission.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { sealRunEgress } from '../src/server/orchestration/run-egress-seal.ts'
import {
  isProvenReadOnlyClientMessage,
  selectedSubprotocolOf,
} from '../src/server/protocol/ws-client-message-proof.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { PersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { serveWriteLedger } from './helpers/chatty-login-app.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const RUN = 'run-r4b'
const IDS: Readonly<Record<string, string>> = {
  admin: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01',
  bob: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02',
}
const BOB = `/users/${IDS.bob}`

// ---- two prove hosts, one broker, one run ----------------------------------------------------------

/** A sealed run on a forkable app whose `/hold` answers only once the test lets it. */
async function openRun(t: TestContext) {
  const cookies: string[] = []
  const held = Promise.withResolvers<void>()
  const letGo = Promise.withResolvers<void>()
  const app = await serveWriteLedger(t, async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    const handle = String(req.headers.authorization ?? '').slice('Bearer '.length)
    if (url.pathname === '/hold') {
      held.resolve()
      await letGo.promise
    }
    if (url.pathname === '/echo') cookies.push(req.headers.cookie ?? '')
    const jar = url.searchParams.get('jar')
    res.writeHead(200, {
      'content-type': 'application/json',
      ...(jar === null ? {} : { 'set-cookie': `round=${jar}; Path=/` }),
    })
    res.end(JSON.stringify(url.pathname === '/me' ? { id: IDS[handle] } : { ok: true }))
  })
  const personas = new Map(
    Object.keys(IDS).map(handle => [
      handle,
      {
        ...{ id: `persona-${handle}`, handle, roleLabel: handle, authKind: 'header' },
        ...{ headerName: 'Authorization', secret: `Bearer ${handle}`, canaryMarkers: [] },
        originAllowlist: [app.origin],
      } as unknown as ResolvedPersona,
    ]),
  )
  const grant: Grant = {
    ...{ tier: 3, maxRpsPerOrigin: 1_000, personas, audit: () => undefined },
    canRead: origin => origin === app.origin,
    isStateChangeApproved: () => STATE_CHANGE_APPROVED,
  }
  const broker = new RequestBroker({})
  t.after(() => broker.closeTransport())
  sealRunEgress(broker, RUN, {
    ...{ authority: 'run_session', approvedOrigins: [app.origin], personas },
    forkUniverse: () => ({
      ...{ kind: 'no_lab', reason: 'test_forkable', forkability: forkableAtS0 },
    }),
  })
  for (const persona of Object.keys(IDS))
    await broker.executeHttp(
      {
        ...{ origin: app.origin, method: 'GET', pathAndQuery: '/me', runId: RUN, persona },
        ...{ hopCustody: 'isolated_prove', egress: { plane: 'script_http', roundId: null } },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  /** A prove host wired to the shared broker as a Gate-6 retest is; `rounds` are the session keys its hops named. */
  const openHost = () => {
    const rounds = new Set<string>()
    const deps = gate6ProveRetestDeps({
      ...{ runId: RUN, broker, grant, sanitizedRepoDir: null },
      artifact: { targetOrigin: app.origin } as PersistedProveArtifact,
    })
    const host = createCodingProveHost({
      ...proveHostTestPorts(deps.evidence),
      ...{ runId: RUN, targetOrigin: app.origin, endSession: deps.endSession },
      personas: attestedPersonas(deps.personas),
      originQuiesce: { kind: 'unavailable', reason: 'gate6_retest_per_hop_broker_quiesce' },
      send: (persona, req, signal, custody) => {
        if (req.round.kind === 'round') rounds.add(req.round.session)
        return deps.send(persona, req, signal, custody)
      },
    })
    const prove = (script: string) => host.runProofScript({ oracle: 'cross_tenant_read', script })
    return { rounds, prove }
  }
  const latch = (session: string) =>
    broker.openRoundEgressJudge(RUN, roundSessionBrokerHandle(session))?.firstRefusal() ?? null
  return { app, cookies, held: held.promise, letGo: letGo.resolve, openHost, latch }
}

const step = (method: string, path: string) =>
  `await kovo.http('admin', { method: '${method}', url: '${path}' })\n`

test('a second host on the same broker and run neither reads nor ends the first host live round', async t => {
  const run = await openRun(t)
  t.after(() => run.letGo())
  const [control, patched] = [run.openHost(), run.openHost()]
  const controlDone = control.prove(
    step('GET', '/start?jar=control') +
      `try { ${step('PATCH', BOB)} } catch {}\n` +
      step('GET', '/hold') +
      step('GET', '/echo'),
  )
  await Promise.race([run.held, controlDone.then(out => assert.fail(JSON.stringify(out)))])
  const [controlRound] = control.rounds
  assert.match(controlRound!, /^r1:1@[0-9a-f]{12}$/)
  assert.equal(run.latch(controlRound!)?.code, 'live_principal_write')

  // The whole second host runs, and ends its rounds, while the first host's round is still open.
  await patched.prove(
    step('GET', '/start?jar=patched') + step('PATCH', '/notes/1') + step('GET', '/echo'),
  )
  const [patchedRound] = patched.rounds
  assert.match(patchedRound!, /^r1:1@[0-9a-f]{12}$/)
  assert.notEqual(patchedRound, controlRound)
  assert.equal(run.latch(patchedRound!), null, 'the control refusal is not inherited')
  assert.ok(
    run.app.writes.every(write => write === 'PATCH /notes/1'),
    String(run.app.writes),
  )
  assert.ok(run.app.writes.length > 0)
  assert.match(run.cookies[0]!, /round=patched/)

  const seen = run.cookies.length
  run.letGo()
  await controlDone
  assert.match(
    run.cookies[seen]!,
    /round=control/,
    'its judge still sends, and its jar still rides',
  )
  assert.equal(run.latch(controlRound!)?.code, 'live_principal_write')
})

// ---- the judge -------------------------------------------------------------------------------------

/** The judges of one run over a real ledger; `attest` teaches it whose account {@link BOB} is. */
function sealedJudges(approvedOrigin: string) {
  const ledger = new PersonaSelfPrincipalLedger()
  const judges = new LiveEgressJudges(ledger)
  judges.bindRun(RUN, {
    ...{ authority: 'run_session', approvedOrigins: [approvedOrigin] },
    ...{ sharedPersonas: new Set(Object.keys(IDS)), forkability: forkableAtS0 },
  })
  const attest = () => {
    for (const [handle, id] of Object.entries(IDS))
      ledger.observe(
        {
          ...{ runKey: RUN, handle, origin: approvedOrigin, pathAndQuery: '/me' },
          ...{ method: 'GET', status: 200 },
        },
        { body: JSON.stringify({ id }), mediaType: 'application/json' },
        { event: () => undefined },
      )
  }
  const send = async (roundId: string, method: string, target: string, runKey = RUN) => {
    const url = new URL(target)
    const address = { address: '203.0.113.7', family: 4 } as const
    const dial = brokerDialOf({ url, address, forkDial: null, originRemap: null })
    const hop = { kind: 'http_request', plane: 'script_http', method, url, dial } as const
    return (await judges.judgeOf(runKey, roundId).judge(hop, AbortSignal.timeout(5_000))).kind
  }
  return { judges, attest, send }
}

describe('live egress judge', () => {
  const APP = 'https://app.test'

  test('reading a latch mints nothing; a released round and an unsealed run send nothing', async () => {
    const { judges, attest, send } = sealedJudges(APP)
    attest()
    assert.equal(judges.latchOf(RUN, 'r1'), null)
    assert.equal(judges.latchOf(RUN, 'r1'), null, 'the first read left nothing behind')
    assert.equal(await send('r1', 'PATCH', `${APP}${BOB}`), 'refuse')
    assert.equal(await send('r1', 'GET', `${APP}/me`), 'admit')
    judges.releaseRound(RUN, 'r1')
    assert.equal(await send('r1', 'GET', `${APP}/me`), 'refuse')
    assert.equal(judges.latchOf(RUN, 'r1')?.firstRefusal()?.code, 'live_principal_write')
    // Released before its first hop, or with nothing latched: closed all the same.
    judges.releaseRound(RUN, 'r2')
    assert.equal(await send('r2', 'GET', `${APP}/me`), 'refuse')
    assert.equal(await send('r3', 'GET', `${APP}/me`), 'admit')
    judges.releaseRound(RUN, 'r3')
    assert.equal(await send('r3', 'GET', `${APP}/me`), 'refuse')
    assert.equal(await send('r1', 'GET', `${APP}/me`, 'run-unsealed'), 'refuse')
    judges.disposeRun(RUN)
    assert.equal(judges.latchOf(RUN, 'r1'), null)
    assert.equal(await send('r4', 'GET', `${APP}/me`), 'refuse')
    assert.equal(judges.latchOf(RUN, 'r4'), null)
  })

  test('a wss: URL dials 443, a ws: URL 80', () => {
    const address = { address: '203.0.113.7', family: 4 } as const
    const portOf = (raw: string) => {
      const dial = brokerDialOf({ url: new URL(raw), address, forkDial: null, originRemap: null })
      return dial.kind === 'pinned' ? dial.port : null
    }
    assert.deepEqual(
      ['wss://app.test', 'https://app.test', 'ws://app.test', 'http://app.test'].map(portOf),
      [443, 443, 80, 80],
    )
    assert.equal(portOf('wss://app.test:8443'), 8443)
  })

  test('a trailing dot names the same host, on either side', async () => {
    for (const [sealed, dialed] of [
      ['https://app.test', 'https://app.test.'],
      ['https://app.test.', 'https://app.test'],
      ['http://localhost:4000', 'http://localhost.:4000'],
    ] as const) {
      const { attest, send } = sealedJudges(sealed)
      attest()
      assert.equal(await send('r1', 'PATCH', `${dialed}${BOB}`), 'refuse', dialed)
    }
    const { attest, send } = sealedJudges(APP)
    attest()
    assert.equal(await send('r1', 'PATCH', `https://cdn.test.${BOB}`), 'admit')
  })

  test('an admitted write exempts its own method and query alone', async () => {
    const { attest, send } = sealedJudges(APP)
    const at = (id: string) => `${APP}${BOB}?id=${id}`
    // Nothing attested yet whose account the path names, so this write goes out and may be reverted.
    assert.equal(await send('r1', 'POST', at('disposable')), 'admit')
    attest()
    assert.equal(await send('r1', 'POST', at('disposable')), 'admit')
    assert.equal(await send('r1', 'POST', at(IDS.bob!)), 'refuse')
    assert.equal(await send('r1', 'DELETE', at('disposable')), 'refuse')
  })

  test('a judge handed out for a disposed run stays closed once the run is bound again', async () => {
    const { judges } = sealedJudges(APP)
    judges.disposeRun(RUN)
    const late = judges.judgeOf(RUN, 'r1')
    judges.bindRun(RUN, {
      ...{ authority: 'run_session', approvedOrigins: [APP] },
      ...{ sharedPersonas: new Set(Object.keys(IDS)), forkability: forkableAtS0 },
    })
    const dial = { kind: 'pinned', origin: APP, address: '203.0.113.7', port: 443 } as const
    const url = new URL('/me', APP)
    const hop = { kind: 'http_request', plane: 'script_http', method: 'GET', url, dial } as const
    const signal = AbortSignal.timeout(5_000)
    assert.equal((await late.judge(hop, signal)).kind, 'refuse')
    assert.equal((await judges.judgeOf(RUN, 'r1').judge(hop, signal)).kind, 'admit')
  })
})

// ---- the plaintext WebSocket gate ------------------------------------------------------------------

const GRAPHQL = 'graphql-transport-ws'

/** One tunnel whose target answers `101` with `lines`; the client then sends a `ping` message. */
async function answeredWith(t: TestContext, ...lines: string[]) {
  const [client, clientLeg] = duplexPair()
  const [target, targetLeg] = duplexPair()
  t.after(() => [client, clientLeg, target, targetLeg].forEach(leg => leg.destroy()))
  client.resume()
  const settled = Promise.withResolvers<string>()
  const admitted: string[] = []
  openPlaintextWsTunnelGate({
    ...{ client: clientLeg, target: targetLeg, head: Buffer.alloc(0), authority: 'app-a.test' },
    tap: null,
    admit: async hop => void admitted.push(hop.kind),
    onRefused: reason => settled.resolve(reason),
  })
  const key = randomBytes(16).toString('base64')
  let received = Buffer.alloc(0)
  let upgraded = false
  target.on('data', (chunk: Buffer) => {
    received = Buffer.concat([received, chunk])
    const end = received.indexOf('\r\n\r\n')
    if (end < 0) return
    if (upgraded) return settled.resolve('forwarded')
    upgraded = true
    assert.doesNotMatch(received.toString('latin1', 0, end), /sec-websocket-extensions/i)
    const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
    target.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        ...['Upgrade: websocket', 'Connection: Upgrade'],
        `Sec-WebSocket-Accept: ${accept.digest('base64')}`,
        ...lines,
        '\r\n',
      ].join('\r\n'),
    )
    client.write(Buffer.concat([Buffer.from([0x81, 0x84, 0, 0, 0, 0]), Buffer.from('ping')]))
  })
  client.write(
    [
      ...['GET /socket HTTP/1.1', 'Host: app-a.test', 'Connection: Upgrade', 'Upgrade: websocket'],
      ...['Sec-WebSocket-Version: 13', `Sec-WebSocket-Key: ${key}`],
      ...['Sec-WebSocket-Extensions: permessage-deflate', `Sec-WebSocket-Protocol: ${GRAPHQL}`],
      '\r\n',
    ].join('\r\n'),
  )
  return { outcome: await settled.promise, admitted }
}

describe('plaintext tunnel gate', () => {
  test('a 101 that names an extension or an unoffered subprotocol gets no client message', async t => {
    for (const [line, reason] of [
      ['Sec-WebSocket-Extensions: permessage-deflate', /an extension nobody offered/],
      ['Sec-WebSocket-Protocol: app.v1', /a subprotocol nobody offered/],
      [`Sec-WebSocket-Protocol: ${GRAPHQL}, app.v1`, /a subprotocol nobody offered/],
    ] as const) {
      const { outcome, admitted } = await answeredWith(t, line)
      assert.match(outcome, reason)
      assert.doesNotMatch(outcome, /app\.v1/, 'the answer itself is not logged')
      assert.deepEqual(admitted, ['ws_upgrade'], line)
    }
  })

  test('a 101 that selects the offered subprotocol, or none, carries the message', async t => {
    for (const lines of [[], [`Sec-WebSocket-Protocol: ${GRAPHQL}`]])
      assert.deepEqual(await answeredWith(t, ...lines), {
        outcome: 'forwarded',
        admitted: ['ws_upgrade', 'ws_c2s_frame'],
      })
  })

  test('no answer is told apart from an unoffered one', () => {
    assert.deepEqual(selectedSubprotocolOf([GRAPHQL], []), { kind: 'none' })
    assert.deepEqual(selectedSubprotocolOf([GRAPHQL], [GRAPHQL]), {
      ...{ kind: 'selected', protocol: GRAPHQL },
    })
    for (const answered of [['app.v1'], [GRAPHQL, GRAPHQL], ['']])
      assert.deepEqual(selectedSubprotocolOf([GRAPHQL], answered), {
        ...{ kind: 'unoffered', raw: answered.join(', ') },
      })
  })
})

test('a GraphQL operation with any protocol extension is not proven read-only', () => {
  const proven = (query: string, extensions: unknown) =>
    isProvenReadOnlyClientMessage({
      ...{ upgradeUrl: new URL('http://app-a.test/graphql'), negotiatedSubprotocol: GRAPHQL },
      opcode: 'text',
      payload: Buffer.from(
        JSON.stringify({ id: '1', type: 'subscribe', payload: { query, extensions } }),
      ),
    })
  const read = 'query { me { id } }'
  assert.equal(proven(read, {}), true)
  assert.equal(proven(read, undefined), true)
  assert.equal(proven('mutation { promote }', {}), false)
  for (const extensions of [{ customPersistedId: 'abc' }, { persistedQuery: null }, [], ['abc']])
    assert.equal(proven(read, extensions), false, JSON.stringify(extensions))
})
