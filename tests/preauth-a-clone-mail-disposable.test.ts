/**
 * Mail and webhooks a VM clone of the target sends, read by the proof round that runs on it (rung 1, `$0`, SYNTHETIC app).
 * The proofs run over the production in-process seam. The planes are real end to end: an app copy writes to its clone's own
 * sockets, `LabRunner.extPlaneCapturesFor` -> `LabRunExtServices.planeCapturesForClone` -> `bindRunLabSensors` serve them,
 * and `kovo.delivery` reads them. The app answers first and sends 300 ms later.
 *   1. TP / clean twin: a token only the clone's inbox holds confirms the flaw, and never on the app that ignores it;
 *   2. an inbox the run shares is never read for a clone, and a clone nobody observes hands the round to another boot;
 *   3. `kovo.users.disposable().email` names a mailbox; its password, a vault secret and a privileged sender do not.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { connect, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { createRunScopePort, createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { bindRunLabSensors } from '../src/server/orchestration/run-lab-sensors.ts'
import { labExtServicesBinding } from '../src/server/runtime/lab/lab-ext-binding.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import type { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import {
  openCloneRelays,
  VM_GUEST_RELAY_PORTS,
} from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import type { ProvePlaneCapturePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { realRunStore } from './helpers/real-run-store.ts'

useAuthzLoopbackHost()
// Only what never arrives waits this long; every delivery below lands well inside it.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(2_000)

const RUN_ID = 'run-preauth-a'
const SEND_DELAY_MS = 300

interface Sockets {
  readonly smtp: string
  readonly http: string
}

/** Writes `payload` to a service of the lab and resolves once it hung up. */
const write = (path: string, payload: string): Promise<void> =>
  new Promise((resolve, reject) => {
    const socket = connect({ path }, () => socket.write(payload))
    socket.resume()
    socket.on('error', reject)
    socket.on('close', () => resolve())
  })

const mailTo = (to: string, token: string): string =>
  ['EHLO app', 'MAIL FROM:<app@lab.test>', `RCPT TO:<${to}>`, 'DATA', 'Subject: reset', `To: ${to}`]
    .concat(['', `http://app.test/reset?token=${token}`, '.', 'QUIT', ''])
    .join('\r\n')

const hookTo = (path: string, token: string): string => {
  const body = JSON.stringify({ token })
  return (
    `POST ${path} HTTP/1.1\r\nHost: hooks.example.test\r\nContent-Type: application/json\r\n` +
    `Content-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`
  )
}

/** A lab's real external services, and the sockets of the run and of each clone. */
async function openLab(t: TestContext) {
  const scope = new RunScope()
  t.after(() => scope.dispose())
  const scratch = (base: string): string => {
    const dir = mkdtempSync(join(base, 'kpa-'))
    scope.defer(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const dir = scratch(tmpdir())
  const socketBaseDir = scratch('/var/tmp') // short: `sun_path` holds 107 bytes
  const socketDir = join(socketBaseDir, 'ext')
  mkdirSync(socketDir, { mode: 0o700 })
  const extHost = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 600, captureBudgetBytes: 1 << 20 },
    {
      ...{ statePath: join(dir, 'ext.json'), socketDir },
      ...{ loopback: 'enabled', nowMs: () => Date.now() },
    },
  )
  const endpoints = await extHost.start()
  const runner = new LabRunner({
    listSqliteFiles: async () => assert.fail('no database here'),
    docker: async () => '',
    stateDir: join(dir, 'state'),
  })
  scope.defer(() => runner.stopAll())
  const signal = AbortSignal.timeout(60_000)
  await runner.bindExternalServices(
    RUN_ID,
    labExtServicesBinding({ host: extHost, endpoints, signal, close: () => extHost.close() }),
    { kind: 'lab' },
    signal,
  )
  // The services the runner's own VM forks are bound to.
  const services = Reflect.get(runner, 'extServices') as LabRunExtServices
  const openClone = async (forkId: string): Promise<Sockets> => {
    const overlayDir = join(dir, forkId)
    mkdirSync(overlayDir)
    const relays = await openCloneRelays({
      ...{ runId: RUN_ID, vm: { kind: 'copy', forkId: labForkIds.of(forkId) } },
      ...{ socketBaseDir, overlayDir, sinkholeIp: null },
      ...{ ext: { host: extHost, services }, peers: [], peerTransports: new Map() },
      ...{ env: {}, emit: () => undefined },
    })
    scope.defer(() => relays.close())
    const at = (port: number): string =>
      relays.guestForwards.find(f => f.guestPort === port)?.socketPath ?? assert.fail(`${port}`)
    return { smtp: at(VM_GUEST_RELAY_PORTS.smtp), http: at(VM_GUEST_RELAY_PORTS.http) }
  }
  const trace = createSeamTrace()
  const { planeCaptures } = bindRunLabSensors(
    {
      trace,
      storage: realRunStore(fn => t.after(fn), { runs: [RUN_ID] }).store,
      scope: createRunScopePort(scope, trace),
    },
    runner,
    { runId: RUN_ID, labBooted: true, primaryOrigin: 'http://127.0.0.1:1' },
  )
  const run: Sockets = { smtp: endpoints.smtp.socketPath, http: endpoints.http.socketPath }
  return { run, openClone, planeCaptures, extHost }
}
type Lab = Awaited<ReturnType<typeof openLab>>

/**
 * `gated`: another workspace's statement opens to whoever holds an issued token (the flaw). `open`: to every member,
 * whatever the token.
 */
type Build = 'gated' | 'open'

/** The app; each copy sends to the sockets `socketsOf` gives the `n`-th one (`0`: the live target). */
const appOf = (build: Build, socketsOf: (n: number) => Promise<Sockets>) => {
  let copies = 0
  return async (): Promise<AppCopy> => {
    const sockets = await socketsOf(copies++)
    const issued = new Set<string>()
    const sends: Promise<void>[] = []
    const later = (path: string, payload: (token: string) => string): void => {
      const token = randomBytes(16).toString('hex')
      issued.add(token)
      sends.push(
        new Promise<void>(r => setTimeout(r, SEND_DELAY_MS)).then(() =>
          write(path, payload(token)),
        ),
      )
    }
    const server = createServer((req, res) => {
      req.resume()
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const { pathname, searchParams: q } = new URL(req.url ?? '/', 'http://app')
      const email = q.get('email') ?? String(req.headers['x-account-email'] ?? '')
      if (pathname === '/api/forgot' || pathname === '/api/invite') {
        later(sockets.smtp, token => mailTo(email, token))
        return send(200, { ok: true })
      }
      if (pathname === '/api/hook') {
        later(sockets.http, token => hookTo(q.get('url') ?? '/', token))
        return send(200, { ok: true })
      }
      if (pathname !== '/api/export') return send(404, { error: 'not_found' })
      if (!USERS.has(req.headers.authorization ?? '')) return send(401, { error: 'sign in' })
      return build === 'open' || issued.has(q.get('token') ?? '')
        ? send(200, { tenant_id: 'org-b', statement: 'st_9f31', balance: 48210 })
        : send(403, { error: 'no' })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const close = async (): Promise<void> => {
      await Promise.allSettled(sends)
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    }
    return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
  }
}

/** The fork id the lab of `proveOnForks` gives its `n`-th copy. */
const forkIdOf = (n: number): string => `kovo_fork_${String(n).padStart(16, '0')}`

interface Round {
  readonly script: string
  readonly build?: Build
  /** The sockets of the `n`-th copy. Unless given, every fork's are a clone's own: what one sends reaches the run nowhere. */
  readonly socketsOf?: (n: number) => Promise<Sockets>
  readonly planes?: (port: ProvePlaneCapturePort) => ProvePlaneCapturePort
}

const prove = (lab: Lab, { script, build = 'gated', planes = p => p, ...round }: Round) =>
  proveOnForks({
    ...{ oracle: 'bfla', script, guard: 'none', tenants: ONE_WORKSPACE, universe: 'clones' },
    serve: appOf(
      build,
      round.socketsOf ?? (async n => (n === 0 ? lab.run : lab.openClone(forkIdOf(n)))),
    ),
    planeCaptures: planes(lab.planeCaptures),
  })

const EXPORT = `await kovo.probe(() => kovo.user('mia').fetch('/api/export?token=' + token))`
const SCRIPTS = {
  smtp: `
const to = kovo.mint('mutationCanary', { format: 'email' })
await kovo.users.anon.fetch('/api/forgot?email=' + encodeURIComponent(to))
const mail = await kovo.delivery('smtp', { to })
const token = new URL(mail.links[0]).searchParams.get('token')
${EXPORT}`,
  webhook: `
const to = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.users.anon.fetch('/api/hook?url=' + encodeURIComponent('/sink/' + to))
const { token } = (await kovo.delivery('webhook', { to })).json
${EXPORT}`,
  disposable: `
const { email } = kovo.users.disposable()
await kovo.jar().fetch('/api/forgot', { headers: { 'x-account-email': email } })
const mail = await kovo.delivery('smtp', { to: email })
const token = new URL(mail.links[0]).searchParams.get('token')
${EXPORT}`,
} as const

describe('1. a delivery of the clone the round runs on', () => {
  for (const [name, script] of Object.entries(SCRIPTS))
    test(`${name}: a token sent after the answer confirms, and never on the clean twin`, async t => {
      const lab = await openLab(t)
      const { out, counters, why } = await prove(lab, { script })
      assert.equal(out.confirmed, true, why)
      assert.equal(out.reasonCode, 'chain_composite_confirmed', why)
      assert.ok((counters['coding_prove.fork.r1_snapshot_clone'] ?? 0) > 0, why)
      assert.ok((counters['coding_prove.chain_plane_drain.satisfied'] ?? 0) > 0, why)

      const twin = await prove(await openLab(t), { script, build: 'open' })
      assert.equal(twin.out.confirmed, false, twin.why)
      assert.ok((twin.counters['coding_prove.chain_plane_drain.satisfied'] ?? 0) > 0, twin.why)
    })
})

describe('2. no plane answers for another universe', () => {
  test("a clone's round never reads the inbox the run shares", async t => {
    const lab = await openLab(t)
    // The clone is observed, and its app's mail lands in the run's inbox instead.
    const { out, why } = await prove(lab, {
      script: SCRIPTS.smtp,
      socketsOf: async n => {
        if (n === 1) await lab.openClone(forkIdOf(n))
        return lab.run
      },
    })
    assert.ok(lab.extHost.smtp.list({}).length > 0, 'the mail was sent')
    assert.equal(out.confirmed, false, why)
    assert.match(out.hint ?? '', /chain_plane_unbound/, why)
  })

  test('a clone nobody observes is replayed on an independent boot, whose mail the run observes', async t => {
    const lab = await openLab(t)
    const { out, counters, why } = await prove(lab, {
      script: SCRIPTS.smtp,
      socketsOf: async () => lab.run,
    })
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.fork.r1_snapshot_clone'] ?? 0) > 0, why)
  })
})

describe('3. whose mailbox a round may read', () => {
  const refuses = async (t: TestContext, script: string): Promise<void> => {
    const { out, why } = await prove(await openLab(t), { script })
    assert.equal(out.confirmed, false, why)
    assert.match(out.hint ?? '', /chain_plane_custody_refused/, why)
  }

  test('an invitation a privileged user sent to a minted address', t =>
    refuses(
      t,
      `
const to = kovo.mint('mutationCanary', { format: 'email' })
await kovo.user('olga').fetch('/api/invite?email=' + encodeURIComponent(to))
await kovo.delivery('smtp', { to })`,
    ))

  test("an invitation a privileged user sent to the disposable account's address", t =>
    refuses(
      t,
      `
const { email } = kovo.users.disposable()
await kovo.jar().fetch('/api/forgot', { headers: { 'x-account-email': email } })
const { headers } = await kovo.delivery('smtp', { to: email })
console.log('READ')
await kovo.user('olga').fetch('/api/invite?email=' + encodeURIComponent(headers.to))
await kovo.delivery('smtp', { to: email })`,
    ))

  test("the account's password and a vault secret name no mailbox", async t => {
    for (const to of ['kovo.users.disposable().password', "kovo.user('mia').secret('secret')"])
      await refuses(t, `await kovo.delivery('smtp', { to: ${to} })`)
  })
})
