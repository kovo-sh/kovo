/**
 * c57 cutover (lab slice) guards, `<5s`, no Docker:
 *   - tombstone: the shell seed path (`runSeedCommand`, `parseSeededPersonasFromStdout`, `LabConfig.seedCommand`,
 *     `--lab-seed` execution) stays deleted from `src/server/**` + `scripts/**`, and `seed-apply.ts` stays `$0`
 *     (no transitive import of the engine or an LLM provider);
 *   - surface isolation: the worker-visible `seed-manifest.json` carries 0 host canary markers and 0 `foreignReadAtSeed`;
 *   - patch rebuild: a volume-backed primary carries its DB volume across the container swap (recorded object ids
 *     survive), a tmpfs-backed primary reports the reset, and a failed swap resumes the previous container.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import ts from 'typescript'
import {
  countHostMarkers,
  publishSeedManifest,
  SeedManifestRefusal,
  type SeedManifest,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { SEED_MANIFEST_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { type DockerRunner, type LabConfig, LabRunner } from '../src/server/lab-runner.ts'
import * as labProxy from '../src/server/lab-proxy.ts'
import * as vault from '../src/server/boundary/custody/vault.ts'
import { parseCliArgs } from '../scripts/lib/cli-args.ts'
import { readSeedManifest } from '../src/server/runtime/lab/lab-seed-orchestrator.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CANARY = 'kovo_tc_a1b2c3d4e5f6a7b8c9d0'

// Compile-time tombstone: the typecheck fails if the lab config regrows a shell seed command.
const labConfigHasNoSeedCommand: 'seedCommand' extends keyof LabConfig ? false : true = true

test('tombstone: the shell seed path stays deleted (runner, proxy, vault, LabConfig, --lab-seed)', () => {
  assert.equal(labConfigHasNoSeedCommand, true)
  for (
    let proto = LabRunner.prototype;
    proto !== Object.prototype;
    proto = Object.getPrototypeOf(proto)
  ) {
    assert.equal(
      Object.hasOwn(proto, 'runSeedCommand'),
      false,
      'runSeedCommand reappeared on the lab runner',
    )
  }
  assert.equal(Object.hasOwn(labProxy, 'parseSeededPersonasFromStdout'), false)
  assert.equal(Object.hasOwn(vault, 'createLabForwarderPersona'), false)
  // `--lab-seed` is only a typed retirement refusal, never an execution path.
  assert.throws(
    () => parseCliArgs(['scan', '--lab-seed', 'node seed.js']),
    /LAB_SEED_COMMAND_RETIRED/,
  )
  const scripts = readdirSync(join(ROOT, 'scripts'), { recursive: true, withFileTypes: true })
    .filter(
      e => e.isFile() && ['.ts', '.mts', '.mjs', '.js', '.sh'].some(ext => e.name.endsWith(ext)),
    )
    .map(e => join(e.parentPath, e.name))
  assert.ok(scripts.length > 50, 'scripts walk found the tree')
  for (const file of scripts) {
    const text = readFileSync(file, 'utf8')
    for (const name of ['runSeedCommand', 'parseSeededPersonasFromStdout', 'seedCommand']) {
      assert.equal(text.includes(name), false, `${name} reappeared in ${relative(ROOT, file)}`)
    }
  }
})

test('seed-apply.ts stays $0: no transitive import of the engine or an LLM provider', () => {
  const forbidden = [
    'src/server/engine/',
    'src/server/runtime/llm/',
    'src/server/provider-runtime-policy.ts',
  ]
  const seen = new Set<string>()
  const queue = [join(ROOT, 'src/server/runtime/lab/seed-apply.ts')]
  while (queue.length > 0) {
    const file = queue.pop()!
    if (seen.has(file)) continue
    seen.add(file)
    const rel = relative(ROOT, file)
    assert.equal(
      forbidden.some(prefix => rel.startsWith(prefix)),
      false,
      `seed-apply.ts reaches ${rel}`,
    )
    for (const { fileName } of ts.preProcessFile(readFileSync(file, 'utf8'), true, true)
      .importedFiles) {
      if (fileName.startsWith('.')) queue.push(resolve(dirname(file), fileName))
      else
        assert.equal(
          ['anthropic', 'openai', 'pi-ai'].some(sdk => fileName.includes(sdk)),
          false,
          `${rel} imports ${fileName}`,
        )
    }
  }
  assert.ok(seen.size > 3, 'import walk followed seed-apply.ts dependencies')
})

/** Host-side manifest: worker-visible fields plus host-only canaries and the `foreignReadAtSeed` answer. */
function hostManifest(objectId: string): SeedManifest {
  return {
    personas: [
      {
        handle: 'owner_a',
        tenantRef: 'tenant-a',
        roleLabel: 'owner',
        privilege: 'admin',
        authKind: 'cookie',
        canaryMarkers: [CANARY],
      },
    ],
    objects: [
      {
        slot: 'doc_a',
        ownerHandle: 'owner_a',
        tenantRef: 'tenant-a',
        visibility: 'private',
        objectId,
        readPath: `/api/docs/${objectId}`,
        uses: ['read'],
        foreignReadAtSeed: { member_b: 200 },
        canary: CANARY,
      },
    ],
    featureFlags: [],
    mockServices: [],
    recipePinDigest: 'sha256:0f1e2d3c',
  } as unknown as SeedManifest
}

test('surface isolation: the published seed manifest holds 0 host markers and 0 foreignReadAtSeed', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cutover-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const clean = join(dir, 'clean')
  publishSeedManifest(clean, hostManifest('obj-1001'))
  const published = readFileSync(join(clean, SEED_MANIFEST_FILE), 'utf8')
  assert.equal(countHostMarkers(published), 0)
  assert.equal(published.includes('foreignReadAtSeed'), false)
  assert.match(published, /obj-1001/)

  const leaky = join(dir, 'leaky')
  assert.throws(
    () => publishSeedManifest(leaky, hostManifest(CANARY)),
    (err: unknown) =>
      err instanceof SeedManifestRefusal && err.code === 'SEED_MANIFEST_CANARY_LEAK',
  )
  assert.equal(
    existsSync(join(leaky, SEED_MANIFEST_FILE)),
    false,
    'a refused publish writes nothing',
  )
})

test('the generation manifest schema rejects host-only foreignReadAtSeed telemetry', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cutover-gen-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const manifest = {
    version: 1,
    bootGenerationId: 'boot-1',
    recipeSha256: 'a'.repeat(64),
    pin: {},
    personas: [],
    objects: [],
    counters: {},
  }
  writeFileSync(join(dir, 'seed-manifest.json'), JSON.stringify(manifest))
  assert.equal((await readSeedManifest(dir, 'boot-1')).bootGenerationId, 'boot-1')
  writeFileSync(
    join(dir, 'seed-manifest.json'),
    JSON.stringify({ ...manifest, foreignReadAtSeed: [] }),
  )
  await assert.rejects(readSeedManifest(dir, 'boot-1'), /foreignReadAtSeed|Unrecognized key/)
})

/** Fake Docker with a volume model: a container sees the files of the named volume it mounts. */
function fakeLabDocker(t: TestContext, failSecondPrimaryRun = false) {
  const calls: string[][] = []
  const volumes = new Map<string, Map<string, string>>()
  const containerVolume = new Map<string, string>()
  const live = new Map<string, string>()
  const servers: Server[] = []
  t.after(() =>
    Promise.all(
      servers.map(server => {
        server.closeAllConnections()
        return new Promise<void>(r => server.close(() => r()))
      }),
    ),
  )
  let seq = 0
  let primaryRuns = 0
  const docker: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'volume' && args[1] === 'create') {
      const name = args[args.length - 1]
      assert.equal(volumes.has(name), false, `volume ${name} created twice`)
      volumes.set(name, new Map())
      return name
    }
    if (args[0] === 'volume' && args[1] === 'rm') {
      for (const name of args.slice(2)) volumes.delete(name)
      return ''
    }
    if (args[0] === 'run') {
      const name = args[args.indexOf('--name') + 1] ?? ''
      if (name.includes('-proxy-')) {
        const mount = args.find(arg => arg.startsWith('type=bind,source=')) ?? ''
        const sockDir = mount.slice('type=bind,source='.length, mount.indexOf(',target='))
        const server = createServer((_req, res) => res.end('ok'))
        await new Promise<void>(r => server.listen(join(sockDir, 'proxy.sock'), r))
        servers.push(server)
      } else {
        primaryRuns += 1
        if (failSecondPrimaryRun && primaryRuns === 2)
          throw new Error('patched image failed to start')
        const volumeMount = args.find(arg => arg.startsWith('type=volume,source='))
        if (volumeMount) {
          const volume = volumeMount.slice(
            'type=volume,source='.length,
            volumeMount.indexOf(',target='),
          )
          assert.ok(volumes.has(volume), `container mounts missing volume ${volume}`)
          containerVolume.set(name, volume)
        }
      }
      seq += 1
      live.set(name, `c${String(seq).padStart(11, '0')}`)
      return ''
    }
    if (args[0] === 'inspect') {
      const name = args[args.length - 1] ?? ''
      const id = live.get(name)
      if (!id) throw new Error(`Error: No such container: ${name}`)
      if (args[2] === '{{.Id}}') return id
      if ((args[2] ?? '').includes('NetworkSettings')) return '172.18.0.10'
      return 'running exit=0'
    }
    if (args[0] === 'container' && args[1] === 'rm') {
      for (const target of args.slice(3)) live.delete(target)
    }
    return ''
  }
  /** The files a container sees in its data volume (the app's seeded rows). */
  const dataOf = (container: string) => volumes.get(containerVolume.get(container) ?? '')
  return { docker, calls, dataOf }
}

async function bootSqliteLab(t: TestContext, docker: DockerRunner, env: NodeJS.ProcessEnv) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cutover-lab-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoDir = join(dir, 'repo')
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), 'module.exports = "v1"\n')
  const storage = new Store(join(dir, 'data'))
  const runner = new LabRunner({ docker, stateDir: join(dir, 'state'), env })
  t.after(async () => {
    await runner.stopAll()
    storage.close()
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Cutover lab',
    seeds: ['http://127.0.0.1:8080'],
    environment: 'local-lab',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Patch rebuild keeps seeded state',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [],
    budgetUsd: 1,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  const handle = await runner.startLabTarget({
    runId,
    environment: 'local-lab',
    repoDir,
    storage,
    labConfig: {
      healthTimeoutMs: 3_000,
      services: [
        {
          name: 'app',
          image: 'node:24-bookworm-slim',
          command: 'node /app/server.js',
          internalPort: 8080,
          healthPath: '/health',
          env: { DATABASE_URL: 'sqlite:./app.db' },
        },
      ],
    },
    signal: AbortSignal.timeout(4_000),
  })
  const events = () => storage.eventsAfter(runId, 0)
  return { runner, runId, handle, storage, events }
}

const PATCH = [
  '--- a/server.js',
  '+++ b/server.js',
  '@@ -1 +1 @@',
  '-module.exports = "v1"',
  '+module.exports = "v2"',
  '',
].join('\n')

test('rebuildWithPatch carries the primary DB volume: recorded object ids survive the container swap', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', DOCKER_HOST: undefined })
  const fake = fakeLabDocker(t)
  const lab = await bootSqliteLab(t, fake.docker, { KOVO_LAB_DB_VOLUMES: '1' })
  const seededRows = fake.dataOf(lab.handle.containerName)
  assert.ok(seededRows, 'primary mounts a per-run data volume')
  seededRows.set('objects/doc_a', 'obj-7f3a') // the seed recipe recorded this object id

  const rebuilt = await lab.runner.rebuildWithPatch(lab.runId, PATCH, AbortSignal.timeout(4_000))
  assert.notEqual(rebuilt.containerName, lab.handle.containerName)
  assert.equal(
    fake.dataOf(rebuilt.containerName),
    seededRows,
    'patched container mounts the same volume',
  )
  assert.equal(fake.dataOf(rebuilt.containerName)?.get('objects/doc_a'), 'obj-7f3a')
  const stopAt = fake.calls.findIndex(c => c[0] === 'stop' && c[1] === lab.handle.containerName)
  const runAt = fake.calls.findIndex(c => c[0] === 'run' && c.includes(rebuilt.containerName))
  assert.ok(
    stopAt >= 0 && stopAt < runAt,
    'old writer is quiesced before the patched container starts',
  )
  assert.equal(
    fake.calls.filter(c => c[0] === 'volume' && c[1] === 'create').length,
    1,
    'no fresh volume on swap',
  )
})

test('a failed patch swap resumes the previous container on the untouched volume', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', DOCKER_HOST: undefined })
  const fake = fakeLabDocker(t, true)
  const lab = await bootSqliteLab(t, fake.docker, { KOVO_LAB_DB_VOLUMES: '1' })
  fake.dataOf(lab.handle.containerName)?.set('objects/doc_a', 'obj-7f3a')
  await assert.rejects(
    lab.runner.rebuildWithPatch(lab.runId, PATCH, AbortSignal.timeout(4_000)),
    /failed to start/,
  )
  assert.ok(
    fake.calls.some(c => c[0] === 'start' && c[1] === lab.handle.containerName),
    'previous container resumed',
  )
  assert.equal(fake.dataOf(lab.handle.containerName)?.get('objects/doc_a'), 'obj-7f3a')
  assert.equal(
    fake.calls.some(c => c[0] === 'volume' && c[1] === 'rm'),
    false,
    'carried volume never removed',
  )
})

test('a tmpfs-backed primary reports the seeded-state reset on patch swap (typed re-apply fallback)', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', DOCKER_HOST: undefined })
  const fake = fakeLabDocker(t)
  const lab = await bootSqliteLab(t, fake.docker, {})
  assert.equal(fake.dataOf(lab.handle.containerName), undefined, 'tmpfs data dir, no volume')
  await lab.runner.rebuildWithPatch(lab.runId, PATCH, AbortSignal.timeout(4_000))
  assert.equal(
    fake.calls.some(c => c[0] === 'stop'),
    false,
    'tmpfs primary keeps serving until the swap',
  )
  const reset = lab.events().find(e => e.kind === 'lab.patch_rebuild.state_reset')
  assert.ok(reset, 'state reset is surfaced on the run event stream')
})
