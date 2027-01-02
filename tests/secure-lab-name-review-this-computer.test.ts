/**
 * A review of a lab's secure address by somebody who did not write it: never this computer. A name that ends in `.localhost`
 * may lead here once the service it names is stopped, and another program may listen on the port. The name service is the
 * test's own and changes its answer between two requests; counted is what arrived at the program on this computer.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http'
import { createServer as createSecureServer } from 'node:https'
import { type AddressInfo, Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'
import { CredentialTransport } from '../src/server/boundary/auth/credential-transport.ts'
import {
  defaultResolveHost,
  resolveAndValidateHost,
} from '../src/server/boundary/egress/gateway-address.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { awaitOriginRecovery } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { isErr, isOk, ok } from '../src/server/core/fx/result.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import type { SeedApplyState } from '../src/server/runtime/lab/seed-apply.ts'
import { sendSeedRequest } from '../src/server/runtime/lab/seed-apply-http.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { fakeLabCopyGate, plainAnswer } from './helpers/fake-lab-copy-gate.ts'
import { trustedLoopbackCert } from './helpers/loopback-tls-cert.ts'
import {
  API,
  brokerOf,
  grantFor,
  LAB_ADDRESS,
  nameService,
  OTHER,
  receiver,
  sendAs,
  WEB,
} from './helpers/secure-lab-name-review-lab.ts'
import { seedDriftOf, seedOk } from './helpers/seed-results.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const HERE = ['127.0.0.1']
/** Every way a name service can say "this computer", alone and beside the lab's own address. */
const THIS_COMPUTER = [
  ...[['127.0.0.1'], ['127.255.255.254'], ['::1'], ['0:0:0:0:0:0:0:1'], ['::1%lo']],
  ...[['::ffff:127.0.0.1'], ['::ffff:7f00:1'], ['::FFFF:127.9.9.9']],
  ...[
    [LAB_ADDRESS, '127.0.0.1'],
    ['::1', LAB_ADDRESS],
    [LAB_ADDRESS, '::ffff:7f00:1'],
  ],
]
const NOT_RUNNING = /the lab is not running/

/** Kovo's own lookup, but for the first `requests` of `host`, which reach the server of the test as if it were the lab. */
function labFor(requests: number, host = WEB) {
  let left = requests
  return async (asked: string) =>
    asked === host && left-- > 0 ? HERE : await defaultResolveHost(asked)
}

describe('a scan, a proof and a retest', () => {
  test('stop at the next request once the name leads here, though the connection to the lab was kept open', async t => {
    const app = await receiver(t)
    const names = nameService(t)
    const grant = grantFor([app.at(WEB)])
    const ws = {
      ...{ origin: app.at(WEB), pathAndQuery: '/ws', persona: 'owner', timeoutMs: 5_000 },
      custody: { kind: 'grant' },
    } as const
    for (const answer of THIS_COMPUTER) {
      names.says(WEB, answer)
      const broker = brokerOf(t, labFor(1))
      await sendAs(broker, grant, app.at(WEB), '/first')
      assert.deepEqual(app.asked(), [`GET ${WEB}/first`])
      app.came.length = 0
      for (const over of [
        {},
        { method: 'POST', body: 'a=1' },
        { egress: { plane: 'retest_replay', roundId: null } },
        { egress: { plane: 'script_http', roundId: 'round-1' } },
      ] as const)
        await assert.rejects(
          sendAs(broker, grant, app.at(WEB), '/next', over),
          NOT_RUNNING,
          answer.join(),
        )
      await assert.rejects(
        broker.probeWebsocket(ws, grant, AbortSignal.timeout(10_000)),
        NOT_RUNNING,
        answer.join(),
      )
      assert.deepEqual(app.came, [], answer.join())
    }
  })

  test('follow no redirect of a running service to one that is stopped, nor back to one that stopped meanwhile', async t => {
    const names = nameService(t)
    for (const host of [WEB, API, OTHER]) names.says(host, HERE)
    for (const to of [API, OTHER, WEB]) {
      const app = await receiver(t, (req, res) => {
        if (req.url === '/hop') res.writeHead(302, { location: `${app.at(to)}/landed` })
        res.end('ok')
      })
      const grant = grantFor([WEB, API, OTHER].map(app.at))
      await sendAs(brokerOf(t, labFor(1)), grant, app.at(WEB), '/hop').catch(() => undefined)
      assert.deepEqual(app.asked(), [`GET ${WEB}/hop`], to)
      // Both running, the redirect is followed.
      await sendAs(
        brokerOf(t, async () => HERE),
        grant,
        app.at(WEB),
        '/hop',
      )
      assert.deepEqual(app.asked().slice(1), [`GET ${WEB}/hop`, `GET ${to}/landed`])
    }
  })

  test("send to the addresses Kovo's own lookup gave, and ask no second one", async t => {
    const names = nameService(t)
    names.says(WEB, [LAB_ADDRESS], HERE)
    const policy = { allowLocalLab: true, allowedOrigins: [`http://${WEB}:3000`] }
    const found = await resolveAndValidateHost(`http://${WEB}:3000/`, policy)
    assert.ok(isOk(found))
    assert.deepEqual(found.value.addresses, [{ address: LAB_ADDRESS, family: 4 }])
    // No loopback address by its class, and yet this computer.
    for (const answer of ['0.0.0.0', '::', '::ffff:0.0.0.0']) {
      names.says(WEB, [answer])
      assert.ok(isErr(await resolveAndValidateHost(`http://${WEB}:3000/`, policy)), answer)
    }
  })
})

test('a name of a lab, of either form, leads to a private address or nowhere; any other name as before', async t => {
  const names = nameService(t)
  // The last can be read as the name of one lab or of another.
  for (const lab of [WEB, 'shop-0123abcd-web', 'shop-0123abcd-89abcdef-web']) {
    for (const answer of [
      ...THIS_COMPUTER,
      ...[['0.0.0.0'], ['::'], ['93.184.216.34'], ['2606:4700::1111'], ['169.254.169.254']],
      ...[[LAB_ADDRESS, '93.184.216.34']],
    ]) {
      names.says(lab, answer)
      await assert.rejects(defaultResolveHost(lab), NOT_RUNNING, `${lab}: ${answer.join()}`)
    }
    for (const answer of [[LAB_ADDRESS], ['10.0.0.9', 'fd12:3456::9'], []]) {
      names.says(lab, answer)
      assert.deepEqual(await defaultResolveHost(lab), answer, lab)
    }
  }
  for (const other of ['web', 'shop-web', 'xn--shp-0123abcd-web-9zb', 'web.shop.localhost'])
    for (const answer of [HERE, ['93.184.216.34'], [LAB_ADDRESS]]) {
      names.says(other, answer)
      assert.deepEqual(await defaultResolveHost(other), answer, other)
    }
})

/** The production transport of a password, with every lookup as in production. */
const passwords = () =>
  new CredentialTransport({
    ...{ fetchImpl: undefined, resolveHost: defaultResolveHost, resolveHostInjected: false },
    ...{ egress: defaultEgressBoundary, killSwitch: new GlobalKillSwitch(), timeoutMs: 10_000 },
  })

describe('a password', () => {
  test('is sent to no name that leads here', async t => {
    const app = await receiver(t)
    const names = nameService(t)
    const scope = { allowlist: [app.at(WEB)], plaintext: 'local_lab' } as const
    for (const answer of THIS_COMPUTER) {
      names.says(WEB, answer)
      const target = await passwords().assertCredentialTarget(app.at(WEB), scope, 'Login URL')
      assert.ok(isErr(target), answer.join())
      assert.equal(target.error.kind, 'not_connected')
      assert.match(target.error.message, NOT_RUNNING, answer.join())
    }
    assert.deepEqual(app.came, [])
  })

  test('is sent over plain HTTP to no address of the internet', async t => {
    // What some providers answer for a name nobody has. TEST-NET-3 is not used: it is no public address.
    nameService(t).says(WEB, ['93.184.216.34'])
    const origin = `http://${WEB}:3000`
    const scope = { allowlist: [origin], plaintext: 'local_lab' } as const
    const target = await passwords().assertCredentialTarget(origin, scope, 'Login URL')
    assert.ok(isErr(target))
    assert.equal(target.error.kind, 'not_connected')
    assert.match(target.error.message, NOT_RUNNING)
  })
})

/** The state of a seed step of `ann`, who is signed in at `baseOrigin` with a cookie. */
const seedStateAt = (baseOrigin: string) =>
  ({
    recipe: { personas: [{ handle: 'ann' }] },
    ...{ minted: new Map(), captures: new Map(), extCaptures: new Map(), smtpLinks: new Map() },
    jars: new Map([['ann', new Map([['sid', 'session-of-ann']])]]),
    ...{ headerJars: new Map(), origins: new Map(), baseOrigin },
    // Nothing answers at the lab's address, so a step lasts until this ends; a program here would be reached at once.
    ...{ allowedOrigins: new Set([baseOrigin]), signal: AbortSignal.timeout(1_000) },
  }) as unknown as SeedApplyState
const seedStep = (origin: string, over: Partial<SeedApplyState> = {}) =>
  sendSeedRequest({ ...seedStateAt(origin), ...over }, {
    ...{ identity: { kind: 'persona', handle: 'ann', headers: 'strict' }, method: 'POST' },
    ...{ target: '/users', headers: {}, path: '$.steps[0]', stage: 'step' },
    body: { json: { password: 'password-of-ann' } },
  } as Parameters<typeof sendSeedRequest>[1])

/**
 * A clock that only the test moves, for Kovo's timers and for the time limit of a socket, which Node counts on a clock of its
 * own: it starts anew whenever the socket sends or receives (`_unrefTimer`).
 */
function clockOf(t: TestContext) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const limits = new Map<Socket, { ms: number; timer: NodeJS.Timeout }>()
  const arm = (socket: Socket, ms: number) => {
    clearTimeout(limits.get(socket)?.timer)
    limits.delete(socket)
    if (ms > 0) limits.set(socket, { ms, timer: setTimeout(() => socket.emit('timeout'), ms) })
  }
  t.mock.method(
    Socket.prototype,
    'setTimeout',
    function (this: Socket, ms: number, done?: () => void) {
      arm(this, ms)
      if (done) this.once('timeout', done)
      return this
    },
  )
  t.mock.method(
    Socket.prototype as never,
    '_unrefTimer' as never,
    function (this: Socket) {
      const limit = limits.get(this)
      if (limit) arm(this, limit.ms)
    } as never,
  )
  return {
    /** Moves the clock, then lets what ended come out. */
    async passes(seconds: number) {
      t.mock.timers.tick(seconds * 1_000)
      for (let i = 0; i < 5; i += 1) await turn()
    },
    /** Writes a piece of the answer, and waits until Kovo's side of the connection has read it. */
    async send(res: ServerResponse, piece: string) {
      await new Promise<unknown>(done => res.write(piece, done))
      const app = res.socket!
      const reader = [...limits.keys()].find(socket => socket.localPort === app.remotePort)!
      while (reader.bytesRead < app.bytesWritten) await turn()
    },
  }
}

describe("a seed step waits as long as Node's own `fetch` did", () => {
  const signal = new AbortController().signal
  /** Sends one step, and says whether it is over. */
  function sent(origin: string) {
    const step = { over: false, result: seedStep(origin, { signal }) }
    const end = () => void (step.over = true)
    step.result.then(end, end)
    return step
  }
  async function secureApp(t: TestContext, answer: RequestListener): Promise<{ port: number }> {
    const app = createSecureServer(trustedLoopbackCert(t, 'IP:127.0.0.1'), answer)
    t.after(() => {
      app.close()
      app.closeAllConnections()
    })
    await once(app.listen(0, '127.0.0.1'), 'listening')
    return app.address() as AddressInfo
  }
  /** An app whose answers the test writes, and one step that arrived there. */
  async function arrived(t: TestContext, scheme = 'http') {
    const asked = Promise.withResolvers<ServerResponse>()
    const answer: RequestListener = (_req, res) => asked.resolve(res)
    const { port } = await (scheme === 'https' ? secureApp : listenDisposable)(t, answer)
    const clock = clockOf(t)
    const step = sent(`${scheme}://127.0.0.1:${port}`)
    // A step that fails before it arrives says why.
    const failed = step.result.then(read =>
      assert.fail(read.ok ? 'nothing was answered yet' : read.error.detail),
    )
    return { clock, step, res: await Promise.race([asked.promise, failed]) }
  }

  test('10 seconds for a connection that nobody answers', async t => {
    const clock = clockOf(t)
    const dialed = Promise.withResolvers<void>()
    const { mock } = t.mock.method(
      Socket.prototype,
      'connect',
      function (this: Socket & { connecting: boolean }) {
        this.connecting = true
        dialed.resolve()
        return this
      },
    )
    const step = sent('http://127.0.0.1:9')
    await dialed.promise
    mock.restore()
    await clock.passes(9.999)
    assert.equal(step.over, false)
    await clock.passes(0.001)
    assert.equal(step.over, true)
    assert.match(
      seedDriftOf(await step.result).detail,
      /TRANSPORT_FAILED.*connection timed out after 10000ms/s,
    )
  })

  test('10 seconds for a connection whose TLS handshake nobody answers', async t => {
    const reached = Promise.withResolvers<void>()
    const { port, server } = await listenDisposable(t, () => {})
    // It takes the connection and says nothing: its first listener is the one that reads HTTP and answers.
    server.off('connection', server.listeners('connection')[0] as () => void)
    server.on('connection', (socket: Socket) => {
      socket.on('error', () => {}).once('data', () => reached.resolve())
    })
    const clock = clockOf(t)
    const step = sent(`https://127.0.0.1:${port}`)
    await reached.promise
    await clock.passes(9.999)
    assert.equal(step.over, false)
    await clock.passes(0.001)
    assert.match(seedDriftOf(await step.result).detail, /connection timed out after 10000ms/)
  })

  for (const scheme of ['http', 'https'])
    test(`300 seconds for the first answer: one after 200 is read, over ${scheme}`, async t => {
      const { clock, step, res } = await arrived(t, scheme)
      await clock.passes(200)
      assert.equal(step.over, false)
      res.end('compiled')
      assert.equal(seedOk(await step.result).text, 'compiled')
    })

  test('300 seconds and no more, before the first answer and between two pieces', async t => {
    for (const pieces of [0, 1]) {
      await t.test(`after ${pieces} pieces`, async t => {
        const { clock, step, res } = await arrived(t)
        if (pieces > 0) await clock.send(res, 'piece')
        await clock.passes(299.999)
        assert.equal(step.over, false)
        await clock.passes(0.001)
        assert.match(seedDriftOf(await step.result).detail, /timed out after 300000ms/)
      })
    }
  })

  test('for ten minutes, when the app sends a piece every minute', async t => {
    const { clock, step, res } = await arrived(t)
    for (let minute = 0; minute < 10; minute += 1) {
      await clock.send(res, `${minute}`)
      await clock.passes(60)
      assert.equal(step.over, false, `minute ${minute}`)
    }
    res.end()
    assert.equal(seedOk(await step.result).text, '0123456789')
  })
})

describe('a seed step, the question whether the lab is up again, and a private copy', () => {
  test('are not sent when the name leads here at both lookups', async t => {
    const app = await receiver(t)
    const names = nameService(t)
    for (const answer of THIS_COMPUTER) {
      names.says(WEB, answer)
      const { detail } = seedDriftOf(await seedStep(app.at(WEB)))
      assert.match(detail, NOT_RUNNING, answer.join())
    }
    const recovery = await awaitOriginRecovery(app.at(WEB), 1)
    assert.equal(recovery.kind, 'unrecovered')
    assert.deepEqual(app.came, [])
  })

  for (const [what, kovo, system] of [
    ['the lab stops between the two lookups', [LAB_ADDRESS], HERE],
    ['the answer is 0.0.0.0', ['0.0.0.0'], ['0.0.0.0']],
  ] as const) {
    test(`a seed step sends no password and no session here: ${what}`, async t => {
      const app = await receiver(t)
      nameService(t).says(WEB, kovo, system)
      await seedStep(app.at(WEB)).catch(() => undefined)
      assert.deepEqual(app.came, [])
    })
    test(`a program here is not taken for the lab that is up again: ${what}`, async t => {
      const app = await receiver(t)
      nameService(t).says(WEB, kovo, system)
      const { kind } = await awaitOriginRecovery(app.at(WEB), 1_000)
      assert.deepEqual([kind, app.asked()], ['unrecovered', []])
    })
  }

  test("a seed step arrives as Node's own `fetch` would send it, and takes no body over the ceiling", async t => {
    const heard: IncomingMessage['headers'][] = []
    const app = await receiver(t, (req, res) => {
      heard.push(req.headers)
      res.end(heard.length === 1 ? 'ok' : Buffer.alloc(CAPTURED_WIRE_VAULT_MAX_BYTES + 1))
    })
    const { text, sent } = seedOk(await seedStep(app.at('127.0.0.1')))
    assert.deepEqual([text, sent], ['ok', { cookies: ['sid'], headers: ['content-type'] }])
    const [{ 'user-agent': agent, accept, 'content-type': type } = {}] = heard
    assert.deepEqual([agent, accept, type], ['node', '*/*', 'application/json'])
    const [{ cookie, body } = {}] = app.came
    assert.deepEqual([cookie, body], ['sid=session-of-ann', '{"password":"password-of-ann"}'])
    const tooLong = seedDriftOf(await seedStep(app.at('127.0.0.1')))
    assert.equal(tooLong.reason, 'RESPONSE_BODY_OVER_CEILING')
  })

  /** What the run of a private copy asked of the program that answers under the name of the stopped lab. */
  async function askedForCopy(t: TestContext, host: string) {
    const asked: string[] = []
    const gate = await fakeLabCopyGate(t, (req, res, data, copy) => {
      if (copy === null) asked.push(`${req.headers.host?.replace(/:\d+$/, '')}${req.url}`)
      plainAnswer(req, res, data, copy)
    })
    nameService(t).says(host, HERE)
    const stateDir = mkdtempSync(join(tmpdir(), 'secure-lab-name-review-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const runner = new LabRunner({
      ...{ stateDir, env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' } },
      listSqliteFiles: async () => ok([]),
      docker: () => Promise.reject(new Error('no engine')),
    })
    const { port } = new URL(gate.at.origin)
    const at = { kind: 'installed_lab', ...gate.at, origin: `http://${host}:${port}` } as const
    const never = new AbortController().signal
    const got = await runner
      .forkPortFor('run-a', { ...at, reads: ['/orders?token=of-the-run'] })
      .fork(never, { kind: 'fresh_state' })
    await runner.disposeAttachForks('run-a')
    return { asked, kind: got.kind, why: 'detail' in got ? got.detail : undefined }
  }
  test('a private copy is compared with the lab, never with a program here', async t => {
    for (const host of ['web.app-a-0123abcd.localhost', 'app-a-0123abcd-web']) {
      const { asked, kind, why } = await askedForCopy(t, host)
      assert.deepEqual([asked, kind], [[], 'unavailable'])
      assert.match(String(why), NOT_RUNNING)
    }
  })
})
