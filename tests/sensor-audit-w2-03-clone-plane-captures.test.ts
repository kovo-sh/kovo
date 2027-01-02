/**
 * The mail and webhook planes of the VM clone a proof round runs on (rung 1, `$0`, SYNTHETIC app). Real end to end: each app
 * copy writes to its own clone's sockets, `bindRunLabSensors` serves that clone's planes, and the production seam reads them.
 *   1. what a clone sent seals one delivery there and binds on Round 1, and no other clone nor the run's planes hold it;
 *   2. a secret minted before the clone was checked out is stamped on what the clone sent; a later clone watches it too;
 *   3. a clone no plane observes is counted, and its round never reads the run's planes instead.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { connect, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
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
import {
  newRoundForkLedger,
  type CopyDial,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { watchRunSecret } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import type { ProvePlaneCapturePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { On } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import {
  countUnreadClonePlane,
  roundPlaneCapturesOf,
} from '../src/server/verify/coding-prove/prove-send-order-ports.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { realRunStore } from './helpers/real-run-store.ts'

useAuthzLoopbackHost()

const RUN_ID = 'run-w2-03'
const UNREAD = 'coding_prove.host_gap.clone_plane_unread'
const SENSOR = { smtp: 'smtp_delivery', webhook: 'webhook_delivery' } as const
type Plane = keyof typeof SENSOR
type Sockets = Readonly<Record<Plane, string>>

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')
/** The fork id the lab of `proveOnForks` gives its `n`-th copy. */
const forkIdOf = (n: number): string => `kovo_fork_${String(n).padStart(16, '0')}`

/** Writes `payload` to a service of the lab and resolves once it hung up. */
const write = (path: string, payload: string): Promise<void> =>
  new Promise((resolve, reject) => {
    const socket = connect({ path }, () => socket.write(payload))
    socket.resume()
    socket.on('error', reject)
    socket.on('close', () => resolve())
  })

const send = (sockets: Sockets, plane: Plane, to: string, text: string): Promise<void> =>
  plane === 'smtp'
    ? write(
        sockets.smtp,
        ['EHLO app', 'MAIL FROM:<app@lab.test>', `RCPT TO:<${to}>`, 'DATA', `To: ${to}`, '', text]
          .concat(['.', 'QUIT', ''])
          .join('\r\n'),
      )
    : write(
        sockets.webhook,
        `POST /sink/${to} HTTP/1.1\r\nHost: hooks.example.test\r\n` +
          `Content-Length: ${text.length}\r\nConnection: close\r\n\r\n${text}`,
      )

/** A lab's real external services, and the sockets of the run and of each clone. */
async function openLab(t: TestContext) {
  const scope = new RunScope()
  t.after(() => scope.dispose())
  const scratch = (base: string): string => {
    const dir = mkdtempSync(join(base, 'kw3-'))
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
    return { smtp: at(VM_GUEST_RELAY_PORTS.smtp), webhook: at(VM_GUEST_RELAY_PORTS.http) }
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
  const run: Sockets = { smtp: endpoints.smtp.socketPath, webhook: endpoints.http.socketPath }
  return { run, openClone, planeCaptures }
}

const recordsOf = (captures: ProvePlaneCapturePort, plane: Plane) => {
  assert.ok(captures.kind === 'bound', JSON.stringify(captures))
  return captures.port.sensors.envelopeFor(SENSOR[plane]).records
}

/** An app that sends a reset token, and every note it holds, to whoever asks; its export opens to an issued token. */
const appOf = (plane: Plane, socketsOf: (n: number) => Promise<Sockets>) => {
  let copies = 0
  return async (): Promise<AppCopy> => {
    const sockets = await socketsOf(copies++)
    const issued = new Set<string>()
    const notes: string[] = []
    const server = createServer((req, res) => {
      req.resume()
      const answer = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const { pathname, searchParams: q } = new URL(req.url ?? '/', 'http://app')
      if (pathname === '/api/forgot') {
        const token = randomBytes(16).toString('hex')
        issued.add(token)
        const text = `token=${token};notes=${notes.join()};`
        void send(sockets, plane, q.get('to') ?? '', text).then(() => answer(200, { ok: true }))
        return
      }
      if (!USERS.has(req.headers.authorization ?? '')) return answer(401, { error: 'sign in' })
      if (pathname === '/api/notes') {
        notes.push(q.get('note') ?? '')
        return answer(200, { ok: true })
      }
      return issued.has(q.get('token') ?? '')
        ? answer(200, { tenant_id: 'org-b', statement: 'st_9f31', balance: 48210 })
        : answer(403, { error: 'no' })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const close = async (): Promise<void> => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    }
    return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
  }
}

/** The owner's canary is minted and planted first, so no clone exists yet when the host starts to watch it. */
const scriptOf = (plane: Plane): string => `
const v = kovo.mint('victimCanary')
const to = kovo.mint('mutationCanary', { format: '${plane === 'smtp' ? 'email' : 'slug'}' })
await kovo.user('olga').fetch('/api/notes?note=' + v)
await kovo.users.anon.fetch('/api/forgot?to=' + encodeURIComponent(to))
const { body } = await kovo.delivery('${plane}', { to })
const token = body.split('token=')[1].split(';')[0]
await kovo.probe(() => kovo.user('mia').fetch('/api/export?token=' + token))`

for (const plane of ['smtp', 'webhook'] as const)
  test(`${plane}: a clone's delivery binds on Round 1, stamped with the watched secret, in that clone alone`, async t => {
    const lab = await openLab(t)
    await lab.openClone('kovo_fork_sibling')
    const { out, counters, why } = await proveOnForks({
      ...{ oracle: 'bfla', script: scriptOf(plane), guard: 'none', tenants: ONE_WORKSPACE },
      ...{ universe: 'clones', planeCaptures: lab.planeCaptures },
      serve: appOf(plane, async n => (n === 0 ? lab.run : lab.openClone(forkIdOf(n)))),
    })
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.fork.r1_snapshot_clone'] ?? 0) > 0, why)
    assert.equal(counters[UNREAD] ?? 0, 0, why)

    const planes = lab.planeCaptures
    assert.ok('ofClone' in planes)
    const own = planes.ofClone(forkIdOf(1))
    const [record, ...more] = recordsOf(own, plane)
    assert.ok(record !== undefined && more.length === 0, 'one delivery, in the clone of Round 1')
    assert.ok(own.kind === 'bound')
    const text =
      plane === 'smtp'
        ? own.port.smtp.get(1).raw
        : Buffer.from(own.port.http.exchange(1).bodyBase64, 'base64').toString('utf8')
    const planted = text.split('notes=')[1]?.split(';')[0] ?? ''
    assert.ok(planted.length > 0)
    assert.ok(record.watchedSecretDigests.includes(sha256(planted)), 'stamped on the clone')
    assert.equal(recordsOf(planes.ofClone('kovo_fork_sibling'), plane).length, 0)
    assert.equal(recordsOf(planes, plane).length, 0, "nothing in the run's own planes")
  })

test('an unobserved clone is counted and refused, and the round moves to an independent boot', async t => {
  const lab = await openLab(t)
  const { counters, why } = await proveOnForks({
    ...{ oracle: 'bfla', script: scriptOf('smtp'), guard: 'none', tenants: ONE_WORKSPACE },
    ...{ universe: 'clones', planeCaptures: lab.planeCaptures },
    serve: appOf('smtp', async () => lab.run),
  })
  assert.ok((counters['coding_prove.fork.r1_snapshot_clone'] ?? 0) > 0, why)
  assert.ok((counters[UNREAD] ?? 0) > 0, why)
})

const NO_PEERS = { kind: 'unattributed', reason: 'no_egress_sink' } as const
const dialOf = (forkId: string): CopyDial => ({
  fsSentinel: { kind: 'template_clone' },
  ...{ kind: 'fork', role: 'twin_sibling' },
  fork: {
    ...{ forkId, loopbackOrigin: 'http://127.0.0.1:2', canonicalOrigin: 'http://127.0.0.1:1' },
    ...{ s0Epoch: null, templateId: 'template-a' },
  },
})

test('a secret follows the round from clone to clone, and each dial reads its own planes only', async t => {
  const lab = await openLab(t)
  const sockets = { a: await lab.openClone('a'), b: await lab.openClone('b') }
  const counters: string[] = []
  const core = {
    ...{ runId: RUN_ID, planeCaptures: lab.planeCaptures },
    onCounter: (name: string) => void counters.push(name),
  }
  const state = {
    deferred: new Array<() => unknown>(),
    fork: newRoundForkLedger({ kind: 'fork_on_first_hop' }),
  }
  t.after(() => state.deferred.forEach(release => void release()))
  const watch = (value: string): void =>
    watchRunSecret(core, state, { secretKind: 'principal_b_canary', value })
  const dial = (forkId: string): void =>
    state.fork.send(On.ScopeDialed({ dial: dialOf(forkId), peers: NO_PEERS }))

  watch('secret-before-any-clone')
  state.fork.send(On.ScopeOpened())
  dial('a')
  watch('secret-minted-on-a')
  await send(sockets.a, 'smtp', 'x@lab.test', 'secret-before-any-clone secret-minted-on-a')
  const [onA, ...more] = recordsOf(roundPlaneCapturesOf(core, state).captures, 'smtp')
  assert.ok(onA !== undefined && more.length === 0)
  const both = ['secret-before-any-clone', 'secret-minted-on-a'].map(sha256).sort()
  assert.deepEqual(onA.watchedSecretDigests, both)

  state.fork.send(On.ScopeForkEnded())
  dial('b')
  assert.equal(recordsOf(roundPlaneCapturesOf(core, state).captures, 'smtp').length, 0)
  await send(sockets.b, 'smtp', 'x@lab.test', 'secret-minted-on-a')
  const [onB] = recordsOf(roundPlaneCapturesOf(core, state).captures, 'smtp')
  assert.deepEqual(onB?.watchedSecretDigests, [sha256('secret-minted-on-a')])
  countUnreadClonePlane(core, state)
  assert.deepEqual(counters, [], 'an observed clone is no gap')

  state.fork.send(On.ScopeForkEnded())
  dial('unbound')
  assert.deepEqual(roundPlaneCapturesOf(core, state), {
    of: 'clone',
    captures: { kind: 'unavailable', reason: 'vm_clone_not_bound' },
  })
  countUnreadClonePlane(core, state)
  assert.deepEqual(counters, [UNREAD])
  assert.equal(recordsOf(lab.planeCaptures, 'smtp').length, 0)
})
