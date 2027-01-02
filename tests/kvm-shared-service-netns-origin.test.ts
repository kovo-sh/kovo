/**
 * A compose service on `network_mode: "service:front"` runs in the network of `front`, and an engine may report the
 * published port of `front` for both. The origin then has one owner, `front`, for the attach resolver
 * (`originPublishers`), the explanation of an unresolved origin (`originClaims`) and the frozen `S_0` of the stack.
 * Whatever does not lead to one listed owner of that port stays unresolved.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { attachUnresolvedFinding } from '../src/server/runtime/lab/lab-attach-unresolved.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { resolveAttachContainersByOrigin } from '../src/server/runtime/lab/target-log-reader.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { hostAttachForks } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import type { ShimContainer, ShimTopology } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'
import { withEnv } from './helpers/with-env.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const optIn = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => optIn[Symbol.dispose]())

const ORIGIN = 'http://127.0.0.1:3000'
const FULL = composeTopology({ project: 'app-a', hostPort: 3000, oneOff: 'absent' })
const [web, worker] = FULL.containers as [ShimContainer, ShimContainer]
const FRONT: ShimContainer = { ...web, name: 'app-a-front-1', service: 'front', env: [] }
/** `backend` with `networkMode`, reporting the published port of `front` as its own. */
const backend = (networkMode: string, rest: Partial<ShimContainer> = {}): ShimContainer => ({
  ...{ ...worker, name: 'app-a-backend-1', service: 'backend', env: [] },
  ...{ ports: FRONT.ports, networkMode },
  ...rest,
})
const BACKEND = backend(`container:${FRONT.id}`)
const THIRD_ID = '7'.repeat(64)

const only = (...containers: readonly ShimContainer[]): ShimTopology => ({ ...FULL, containers })

/** What the resolver answers, and which containers may hold the origin when it is asked why not. */
async function readOf(t: TestContext, ...containers: readonly ShimContainer[]) {
  const exec = dockerShim(t, only(...containers))
  const resolved = await resolveAttachContainersByOrigin(exec, ORIGIN, t.signal)
  const { fault, detail } = await attachUnresolvedFinding(exec, ORIGIN, t.signal)
  assert.equal(fault, 'template_retargeting')
  return { resolved, detail }
}
const mayHold = (...names: readonly string[]): string =>
  `${names.map(name => `/${name}`).join(', ')} may hold ${ORIGIN}`

test('a service in the network of front leaves front the one owner of the port, in either order', async t => {
  const third = backend(`container:${BACKEND.id}`, { id: THIRD_ID, name: 'app-a-sidecar-1' })
  for (const containers of [
    [FRONT, BACKEND],
    [BACKEND, FRONT],
    [FRONT, backend(`container:${FRONT.id.slice(0, 12)}`)],
    [FRONT, backend(`container:${FRONT.name}`)],
    [third, BACKEND, FRONT],
  ]) {
    const { resolved, detail } = await readOf(t, ...containers)
    assert.deepEqual(resolved, { kind: 'resolved', server: FRONT.id, project: 'app-a' })
    assert.equal(detail, mayHold(FRONT.name))
  }
})

test('two containers that publish the port from networks of their own stay unresolved', async t => {
  const { resolved, detail } = await readOf(t, FRONT, backend('app-a_default'))
  assert.deepEqual(resolved, {
    kind: 'unresolved',
    detail: '2 running containers publish port 3000',
  })
  assert.equal(detail, mayHold(FRONT.name, BACKEND.name))
  // A service in the network of one of them settles nothing between the two.
  const other = backend('app-a_default', { id: THIRD_ID, name: 'app-b-front-1' })
  const three = await readOf(t, FRONT, BACKEND, other)
  assert.equal(three.resolved.kind, 'unresolved')
  assert.equal(three.detail, mayHold(FRONT.name, other.name))
})

test('a service whose network owner is missing, ambiguous, malformed or silent about the port stays unresolved', async t => {
  const missing = backend(`container:${'9'.repeat(64)}`)
  const twin = { ...FRONT, id: `${FRONT.id.slice(0, 12)}${'0'.repeat(52)}`, name: 'app-a-twin-1' }
  const cases: readonly (readonly [string, readonly ShimContainer[]])[] = [
    ['the owner is missing', [missing]],
    ['the owner is missing beside front', [FRONT, missing]],
    ['the owner has stopped', [{ ...FRONT, state: 'exited' }, BACKEND]],
    ['no owner is named', [backend('container:')]],
    ['no owner is named beside front', [FRONT, backend('container:')]],
    ['less than a short id', [FRONT, backend(`container:${FRONT.id.slice(0, 11)}`)]],
    [
      'two containers have the short id',
      [{ ...twin, ports: [] }, FRONT, backend(`container:${FRONT.id.slice(0, 12)}`)],
    ],
    ['it names itself', [backend(`container:${BACKEND.id}`)]],
    ['the owner publishes nothing', [{ ...FRONT, ports: [] }, BACKEND]],
  ]
  for (const [what, containers] of cases) {
    const { resolved, detail } = await readOf(t, ...containers)
    assert.equal(resolved.kind, 'unresolved', what)
    assert.match(detail, / may hold /, what)
  }
})

/** The `S_0` reading of an attached stack without a database. */
async function forkabilityOf(t: TestContext, ...containers: readonly ShimContainer[]) {
  const shim = dockerShim(t, only(...containers))
  const docker: DockerRunner = (argv, signal) => shim.run(argv, signal ?? t.signal)
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-netns-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: { run: shim.run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    discover: async () => ({ kind: 'discovered', conns: [] }),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    healthTimeoutMs: 1_000,
    relayImage: { kind: 'lab_proxy_default' },
    fsSentinelFor: () => undefined,
    env: {},
  })
  t.after(() => router.disposeAll())
  return router.portFor('run-netns', ORIGIN).forkability(t.signal)
}

test('a service in the network of front settles the origin, and is then a sibling S_0 has to hold', async t => {
  const alone = await forkabilityOf(t, FRONT)
  assert.ok(alone.kind === 'attested', JSON.stringify(alone))
  assert.equal(alone.value.kind, 'forkable')
  // The origin is settled, so the freeze is reached; the shim runs no process a freeze could read. Without a frozen
  // backend the stack is never called forkable: its forks would start without it.
  const reading = await forkabilityOf(t, FRONT, BACKEND)
  assert.ok(reading.kind === 'unsettled' && reading.fault === 's0_freeze_refused')
  assert.match(reading.detail ?? '', new RegExp(BACKEND.name))
  const twin = await forkabilityOf(t, FRONT, backend('app-a_default'))
  assert.ok(twin.kind === 'unsettled' && twin.fault === 'template_retargeting')
})
