/**
 * A review of a lab's secure address by somebody who did not write it: never this computer. A name that ends in `.localhost`
 * may lead here once the service it names is stopped, and another program may listen on the port. The name service is the
 * test's own and changes its answer between two requests; counted is what arrived at the program on this computer. A test
 * marked `expectFailure` shows a point that does not hold today; it fails by itself once the point holds, and the mark goes then.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { CredentialTransport } from '../src/server/boundary/auth/credential-transport.ts'
import {
  defaultResolveHost,
  resolveAndValidateHost,
} from '../src/server/boundary/egress/gateway-address.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { awaitOriginRecovery } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { SeedApplyState } from '../src/server/runtime/lab/seed-apply.ts'
import { sendSeedRequest } from '../src/server/runtime/lab/seed-apply-http.ts'
import { fakeLabCopyGate, plainAnswer } from './helpers/fake-lab-copy-gate.ts'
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
    const { addresses } = await resolveAndValidateHost(`http://${WEB}:3000/`, policy)
    assert.deepEqual(addresses, [{ address: LAB_ADDRESS, family: 4 }])
    // No loopback address by its class, and yet this computer.
    for (const answer of ['0.0.0.0', '::', '::ffff:0.0.0.0']) {
      names.says(WEB, [answer])
      await assert.rejects(resolveAndValidateHost(`http://${WEB}:3000/`, policy), answer)
    }
  })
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
      await assert.rejects(
        passwords().assertCredentialTarget(app.at(WEB), scope, 'Login URL'),
        NOT_RUNNING,
        answer.join(),
      )
    }
    assert.deepEqual(app.came, [])
  })

  test(
    'is sent over plain HTTP to no address of the internet',
    {
      expectFailure:
        'a public address is admitted for every name (src/server/boundary/auth/auth-origin-policy.ts, ' +
        '`isCredentialAddressAdmitted`), and `defaultResolveHost` refuses loopback answers alone. The old names are the same',
    },
    async t => {
      // What some providers answer for a name nobody has. TEST-NET-3 is not used: it is no public address.
      nameService(t).says(WEB, ['93.184.216.34'])
      const origin = `http://${WEB}:3000`
      const scope = { allowlist: [origin], plaintext: 'local_lab' } as const
      await assert.rejects(passwords().assertCredentialTarget(origin, scope, 'Login URL'))
    },
  )
})

/** The state of a seed step of `ann`, who is signed in at `baseOrigin` with a cookie. */
const seedStateAt = (baseOrigin: string) =>
  ({
    recipe: { personas: [{ handle: 'ann' }] },
    ...{ minted: new Map(), captures: new Map(), extCaptures: new Map(), smtpLinks: new Map() },
    jars: new Map([['ann', new Map([['sid', 'session-of-ann']])]]),
    ...{ headerJars: new Map(), origins: new Map(), baseOrigin },
    ...{ allowedOrigins: new Set([baseOrigin]), signal: AbortSignal.timeout(10_000) },
  }) as unknown as SeedApplyState
const seedStep = (origin: string) =>
  sendSeedRequest(seedStateAt(origin), {
    ...{ identity: { kind: 'persona', handle: 'ann', headers: 'strict' }, method: 'POST' },
    ...{ target: '/users', headers: {}, path: '$.steps[0]', stage: 'step' },
    body: { json: { password: 'password-of-ann' } },
  } as Parameters<typeof sendSeedRequest>[1])

const TWO_LOOKUPS =
  "Kovo's lookup is asked, and then Node's own `fetch` asks again and takes any answer " +
  '(src/server/boundary/egress/gateway-address.ts, `refuseStoppedLab`)'

describe("the requests that go through Node's own lookup", () => {
  test('are not sent when the name leads here at both lookups', async t => {
    const app = await receiver(t)
    const names = nameService(t)
    for (const answer of THIS_COMPUTER) {
      names.says(WEB, answer)
      await assert.rejects(seedStep(app.at(WEB)), NOT_RUNNING, answer.join())
    }
    const recovery = await awaitOriginRecovery(app.at(WEB), 1)
    assert.equal(recovery.kind, 'unrecovered')
    assert.deepEqual(app.came, [])
  })

  for (const [what, kovo, system] of [
    ['the lab stops between the two lookups', [LAB_ADDRESS], HERE],
    ['the answer is 0.0.0.0', ['0.0.0.0'], ['0.0.0.0']],
  ] as const) {
    test(
      `a seed step sends no password and no session here: ${what}`,
      { expectFailure: `${TWO_LOOKUPS}. Caller: src/server/runtime/lab/seed-apply-http.ts` },
      async t => {
        const app = await receiver(t)
        nameService(t).says(WEB, kovo, system)
        await seedStep(app.at(WEB)).catch(() => undefined)
        assert.deepEqual(app.came, [])
      },
    )
    test(
      `a program here is not taken for the lab that is up again: ${what}`,
      { expectFailure: `${TWO_LOOKUPS}. Caller: boundary/transport/origin-recovery-probe.ts` },
      async t => {
        const app = await receiver(t)
        nameService(t).says(WEB, kovo, system)
        const { kind } = await awaitOriginRecovery(app.at(WEB), 1_000)
        assert.deepEqual([kind, app.asked()], ['unrecovered', []])
      },
    )
  }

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
      listSqliteFiles: async () => [],
      docker: () => Promise.reject(new Error('no engine')),
    })
    const { port } = new URL(gate.at.origin)
    const at = { kind: 'installed_lab', ...gate.at, origin: `http://${host}:${port}` } as const
    const never = new AbortController().signal
    const { kind } = await runner
      .forkPortFor('run-a', { ...at, reads: ['/orders?token=of-the-run'] })
      .fork(never, { kind: 'fresh_state' })
    await runner.disposeAttachForks('run-a')
    return { asked, kind }
  }
  test(
    'a private copy is compared with the lab, never with a program here',
    {
      expectFailure:
        "the original is read with Node's `http.request` by its name, and Kovo's lookup is not asked at all " +
        '(src/server/runtime/lab/lab-fork-adapter-installed.ts, `#readOriginal`; lab-copy-answers.ts, `readAnswer`)',
    },
    async t => {
      const { asked, kind } = await askedForCopy(t, 'web.app-a-0123abcd.localhost')
      assert.deepEqual([asked, kind], [[], 'unavailable'])
    },
  )
})
