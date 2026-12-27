/**
 * A persona's WebSocket upgrade presents the session its round's HTTP hops present:
 *
 * - a cookie the server rotated on an earlier hop of the round (the vault value is dead) rides the upgrade, and the
 *   recorded provenance names the jar;
 * - a round with its own upstream login opens its socket on that login, whichever transport the round used first;
 * - clean twins: another round's or worker's rotation, and any cookie at all on an anonymous upgrade, never ride.
 *
 * Defensive QA verification only: a loopback server and host-minted fixture values.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const OPTS = { timeout: 15_000 }
const RUN = 'run-ws-jar'
const ROUND = 'r1:1'
const V1 = 'fixture-session-v1-0a1b2c3d'
const ISOLATED = 'fixture-session-own-login-7f'

/** `GET /me` rotates the presented session; only a live `sid` answers `200` / `101`. */
async function startApp(t: TestContext, name: string) {
  const live = new Set([V1, ISOLATED])
  const seen: { readonly path: string; readonly cookie: string | undefined }[] = []
  let version = 1
  const sidOf = (cookie: string | undefined) => /(?:^|; )sid=([^;]+)/.exec(cookie ?? '')?.[1] ?? ''
  const server = createServer((req, res) => {
    seen.push({ path: req.url ?? '', cookie: req.headers.cookie })
    const sid = sidOf(req.headers.cookie)
    if (!live.has(sid)) return void res.writeHead(401).end()
    if (req.url !== '/me') return void res.writeHead(200).end('{}')
    live.delete(sid)
    const next = `fixture-session-v${++version}-rotated-${name}`
    live.add(next)
    res.writeHead(200, { 'set-cookie': `sid=${next}; Path=/; HttpOnly` }).end('{}')
  })
  server.on('upgrade', (req, socket: Socket) => {
    seen.push({ path: req.url ?? '', cookie: req.headers.cookie })
    socket.on('error', () => socket.destroy())
    if (!live.has(sidOf(req.headers.cookie)))
      return void socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n')
    const key = `${String(req.headers['sec-websocket-key'])}${WS_GUID}`
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${createHash('sha1').update(key).digest('base64')}\r\n\r\n`,
    )
    socket.end(Buffer.from([0x88, 0x02, 0x03, 0xe8]))
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  return { origin, seen }
}

async function openRun(t: TestContext) {
  const app = await startApp(t, 'live')
  const fork = await startApp(t, 'fork')
  const { origin } = app
  const forkDial = {
    forkId: 'fork-a',
    loopbackOrigin: fork.origin,
    canonicalOrigin: origin,
    s0Epoch: null,
    templateId: null,
  }
  let logins = 0
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    mintIsolatedSession: async () => {
      logins += 1
      return mintedLogin({ headers: { Cookie: `sid=${ISOLATED}` } })
    },
  })
  t.after(() => broker.closeTransport())
  broker.bindRunEgressSeal(RUN, {
    ...{ authority: 'run_session', approvedOrigins: [origin], sharedPersonas: new Set() },
    forkability: forkableAtS0,
  })
  const alice: ResolvedPersona = {
    ...{ id: 'p-alice', handle: 'alice', roleLabel: 'member', originAllowlist: [origin] },
    ...{ authKind: 'cookie', headerName: null, secret: `sid=${V1}`, canaryMarkers: [] },
  }
  const grant: Grant = {
    ...{ origin, tier: 2, allowLocalLab: true, maxRpsPerOrigin: 100 },
    canRead: o => o === origin,
    audit: () => {},
    personas: new Map([['alice', alice]]),
  }
  const lab = <T>(send: () => Promise<T>) => withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, send)
  const http = (path: string, round = ROUND, assignmentId = 'w1', inFork = false) =>
    lab(() =>
      broker.executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery: path, persona: 'alice' },
          ...{ runId: RUN, assignmentId, session: roundSessionBrokerHandle(round) },
          ...(inFork ? { forkDial } : {}),
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: roundSessionBrokerHandle(round) },
        },
        grant,
        AbortSignal.timeout(5_000),
      ),
    )
  const ws = (persona: string | null, round = ROUND, assignmentId = 'w1', inFork = false) =>
    lab(() =>
      broker.probeWebsocket(
        {
          ...{ origin, pathAndQuery: '/socket', timeoutMs: 1_500 },
          ...(persona ? { persona } : {}),
          custody: {
            ...{
              kind: 'run',
              runId: RUN,
              assignmentId,
              lane: null,
              forkDial: inFork ? forkDial : null,
            },
            ...{ roundId: roundSessionBrokerHandle(round), allowSessionDestructive: false },
          },
        },
        grant,
        AbortSignal.timeout(5_000),
      ),
    )
  return { ...app, fork, http, ws, logins: () => logins, last: () => app.seen.at(-1)?.cookie }
}

test('an upgrade presents the cookie the server rotated on the round', OPTS, async t => {
  const run = await openRun(t)
  assert.equal((await run.http('/me')).status, 200)
  const res = await run.ws('alice')
  const upgradeCookie = run.last()
  assert.equal(res.upgradeStatus, 101)
  assert.equal((await run.http('/api/items')).status, 200)
  assert.equal(upgradeCookie, run.last(), 'the next HTTP hop presents the same session')
  assert.notEqual(upgradeCookie, `sid=${V1}`)

  const custody = res.credentialCustody
  assert.equal(custody?.attestation.kind, 'attested')
  assert.deepEqual(custody?.wireCredentialProvenance.jarCookieNames, ['sid'])
  assert.deepEqual(custody?.wireCredentialProvenance.vaultCookieNames, [])
  assert.deepEqual(custody?.wireCredentialProvenance.sources, ['session_jar'])
  assert.ok(!JSON.stringify(res).includes(upgradeCookie!.slice('sid='.length)), 'redacted')
})

test('clean twin: an upgrade with no rotation presents the vault cookie', OPTS, async t => {
  const run = await openRun(t)
  const res = await run.ws('alice')
  assert.equal(res.upgradeStatus, 101)
  assert.equal(run.last(), `sid=${V1}`)
  assert.deepEqual(res.credentialCustody?.wireCredentialProvenance.vaultCookieNames, ['sid'])
  assert.deepEqual(res.credentialCustody?.wireCredentialProvenance.jarCookieNames, [])
})

test('clean twin: a rotation stays in its own round and worker', OPTS, async t => {
  const run = await openRun(t)
  await run.http('/me')
  await run.ws('alice', 'r1:2')
  assert.equal(run.last(), `sid=${V1}`, 'a sibling round')
  await run.ws('alice', ROUND, 'w2')
  assert.equal(run.last(), `sid=${V1}`, 'a sibling worker')
})

test('a rotation inside a lab fork rides that fork and never the live target', OPTS, async t => {
  const run = await openRun(t)
  await run.http('/me', ROUND, 'w1', true)
  const forked = await run.ws('alice', ROUND, 'w1', true)
  assert.equal(forked.upgradeStatus, 101)
  assert.match(run.fork.seen.at(-1)?.cookie ?? '', /-rotated-fork$/)
  assert.equal(run.seen.length, 0, 'no fork hop reached the live target')
  assert.equal((await run.ws('alice')).upgradeStatus, 101)
  assert.equal(run.last(), `sid=${V1}`)
})

test('clean twin: an anonymous upgrade of the round carries no cookie', OPTS, async t => {
  const run = await openRun(t)
  await run.http('/me')
  const res = await run.ws(null)
  assert.equal(run.last(), undefined)
  assert.equal(res.upgradeStatus, 401)
  assert.equal(res.credentialCustody?.attestation.kind, 'anonymous')
})

for (const first of ['http', 'ws'] as const) {
  test(
    `an upstream-login round opens its socket on its own login (${first} first)`,
    OPTS,
    async t => {
      const run = await openRun(t)
      const round = upstreamLoginSessionKey(ROUND)
      if (first === 'http') await run.http('/api/items', round)
      const res = await run.ws('alice', round)
      assert.equal(res.upgradeStatus, 101)
      assert.equal(run.last(), `sid=${ISOLATED}`)
      assert.ok(!JSON.stringify(res).includes(ISOLATED), 'redacted')
      await run.http('/api/items', round)
      assert.equal(run.last(), `sid=${ISOLATED}`)
      assert.equal(run.logins(), 1, 'both transports share one login')
    },
  )
}
