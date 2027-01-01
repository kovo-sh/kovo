/**
 * What a lab may be made of, decided before any container starts: the config schema, the refusals of the real
 * `LabRunner`, the gate of a local lab, and the arguments each worker container is created with. Needs no Docker.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { parseCliArgs } from '../scripts/lib/cli-args.ts'
import { labConfigSchema, type LabConfig } from '../src/domain.ts'
import { assertLocalLabAllowed, LabRunner } from '../src/server/lab-runner.ts'
import {
  LinuxWorkerBackend,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { WORKER_IMAGE_TAG } from '../src/server/runtime/sandbox/worker-image-tag.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  makeLabGrant,
  makePublicGrant,
  makeStore,
  makeTempDir,
  makeVirtualPublicBroker,
  repoRoot,
  setupApprovedRun,
  startHttpFixture,
  withEnv,
  writeLabRepoFixture,
} from './v4-tier-helpers.ts'

const APP = { name: 'app', dockerfile: 'Dockerfile', internalPort: 3000 }
const LAB: LabConfig = labConfigSchema.parse({
  ...{ enabled: true, internalPort: 3000, healthPath: '/health' },
  ...{ iastEnabled: true, iastRuntime: 'node', services: [APP] },
})

/** Why the real runner refuses to start `labConfig`; its container CLI fails the test when it is asked for anything. */
async function refusalOf(t: TestContext, labConfig: LabConfig): Promise<string> {
  const asked: string[] = []
  const runner = new LabRunner({
    docker: async args => {
      asked.push(args.join(' '))
      return ''
    },
    listSqliteFiles: noSqliteSearch,
    stateDir: makeTempDir(t, 'kovo-lab-config-state-'),
  })
  const repoDir = makeTempDir(t, 'kovo-lab-config-')
  writeLabRepoFixture(repoDir)
  const refusal = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
    runner
      .startLabTarget({ runId: randomUUID(), environment: 'local-lab', repoDir, labConfig })
      .then(
        () => 'started',
        (error: Error) => error.message,
      ),
  )
  const created = asked.filter(line => /\b(create|run|build)\b/.test(line))
  assert.deepEqual(created, [], 'refused before anything is built or started')
  return refusal
}

test('the lab config keeps its services and the instrumentation switch', () => {
  assert.deepEqual(
    LAB.services?.map(service => service.name),
    ['app'],
  )
  assert.equal(LAB.iastEnabled, true)
  assert.equal(LAB.iastRuntime, 'node')
})

test('a lab has at most six services', () => {
  const lab = (count: number) => {
    const services = Array.from({ length: count }, (_, i) => ({ name: `svc_${i}`, image: 'app:1' }))
    return labConfigSchema.safeParse({ enabled: true, services }).success
  }
  assert.deepEqual([lab(6), lab(7)], [true, false])
})

test('a service that asks for more than its own container is refused', async t => {
  for (const [ask, why] of [
    [{ privileged: true }, /"privileged"/],
    [{ network_mode: 'host' }, /network_mode/],
    [{ ports: ['8080:8080'] }, /ports/],
    [{ volumes: ['/etc:/host-etc'] }, /unsafe volume directive/],
    [{ cap_add: ['SYS_ADMIN'] }, /cap_add/],
  ] as const) {
    const service = { name: 'app', image: 'node:24', ...ask }
    assert.match(await refusalOf(t, { ...LAB, services: [service] }), why)
  }
})

test('an environment variable that changes how programs load, or is no plain name, is refused', async t => {
  const refused: Record<string, string>[] = [
    { LD_PRELOAD: '/tmp/evil.so' },
    { PATH: '/tmp' },
    { 'bad-key': '1' },
  ]
  for (const env of refused) {
    const lab = {
      enabled: true,
      dockerfile: 'Dockerfile',
      internalPort: 3000,
      healthPath: '/health',
    }
    assert.match(await refusalOf(t, { ...lab, env }), /unsafe environment variable key/i)
  }
})

test('a lab needs a local-lab project, and no operator switch', async () => {
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => {
    assert.throws(() => assertLocalLabAllowed('public'), /local-lab/i)
    assert.doesNotThrow(() => assertLocalLabAllowed('local-lab'))
  })
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: undefined }, () => {
    assert.throws(() => assertLocalLabAllowed('public'), /local-lab/i)
    assert.doesNotThrow(() => assertLocalLabAllowed('local-lab'))
  })
})

test('a local-lab project stores its lab config, a public one refuses it', async t => {
  const { storage } = makeStore(t)
  const update = (projectId: string) =>
    withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
      storage.updateProjectLabConfig({ requestId: randomUUID(), projectId, labConfig: LAB }),
    )
  const lab = await setupApprovedRun(storage, { environment: 'local-lab' })
  assert.equal((await update(lab.projectId)).labConfig?.iastEnabled, true)
  const live = await setupApprovedRun(storage, { environment: 'public' })
  await assert.rejects(update(live.projectId), /public|local-lab|forbidden/i)
})

test('a trace id reaches a lab target and never a public one', async t => {
  const { origin, requests } = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
  const ask = {
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    method: 'GET',
    pathAndQuery: '/traced',
    traceId: 'trace-abc-123',
  } as const
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
    new SealedRunBroker({ rejectUnauthorized: false }).executeHttp(
      { ...ask, origin },
      makeLabGrant(origin),
      AbortSignal.timeout(5000),
    ),
  )
  assert.equal(requests[0]?.headers['x-kovo-trace-id'], 'trace-abc-123')

  const live = 'https://pub.example.invalid'
  const names: string[] = []
  const broker = makeVirtualPublicBroker((_url, options) => {
    names.push('sent', ...Object.keys(options?.headers ?? {}).map(name => name.toLowerCase()))
    return { status: 200, headers: {}, body: 'ok' }
  })
  await broker.executeHttp(
    { ...ask, origin: live },
    makePublicGrant(live),
    AbortSignal.timeout(5000),
  )
  assert.ok(names.includes('sent') && !names.includes('x-kovo-trace-id'), names.join())
})

test('kovo scan reads --local-lab, --tier and --sarif', () => {
  const origin = ['--origin', 'http://127.0.0.1:3000']
  const opts = parseCliArgs([
    'scan',
    '--local-lab',
    ...origin,
    '--tier',
    '2',
    '--sarif',
    '/tmp/out.sarif',
  ])
  assert.equal(opts.localLab, true)
  assert.equal(opts.tier, 2)
  assert.equal(opts.sarifPath, '/tmp/out.sarif')
})

test('a worker container has no network, no privileges, a read-only root and bounded resources', () => {
  const name = 'kovo-worker-args'
  const args = workerContainerCreateArgs({
    ...{ image: WORKER_IMAGE_TAG, name, assignmentId: randomUUID(), runLabel: 'run' },
    ownerPid: process.pid,
  })
  const valueOf = (flag: string) => args[args.indexOf(flag) + 1]
  assert.equal(valueOf('--network'), 'none')
  assert.equal(valueOf('--user'), '10001:10001')
  assert.equal(valueOf('--cap-drop'), 'ALL')
  assert.equal(valueOf('--security-opt'), 'no-new-privileges')
  assert.equal(valueOf('--memory'), '1536m')
  assert.equal(valueOf('--pids-limit'), '256')
  assert.ok(args.includes('--read-only') && !args.includes('--privileged'))
})

test('the worker runs the pinned image, and that image is built with its scanner database inside', async () => {
  await withEnv({ KOVO_WORKER_IMAGE: undefined }, () => {
    assert.equal(new LinuxWorkerBackend().workerImage, 'kovo-worker:v4')
  })
  const dockerfile = readFileSync(resolve(repoRoot, 'worker/Dockerfile'), 'utf8')
  assert.match(dockerfile, /^\s*(ENV )?TRIVY_CACHE_DIR="\/opt\/trivy-cache"/m)
})
