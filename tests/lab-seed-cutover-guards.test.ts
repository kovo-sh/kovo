/**
 * c57 cutover (lab slice) guards, `<5s`, no Docker:
 *   - tombstone: the shell seed path (`runSeedCommand`, `parseSeededPersonasFromStdout`, `LabConfig.seedCommand`,
 *     `--lab-seed` execution) stays deleted from `src/server/**` + `scripts/**`, and `seed-apply.ts` stays `$0`
 *     (no transitive import of the engine or an LLM provider);
 *   - surface isolation: the worker-visible `seed-manifest.json` carries 0 host canary markers and 0 `foreignReadAtSeed`;
 *   - patch rebuild (one `rebuildLabWithPatch` path): a volume-backed primary boots each patched container on a fresh
 *     clone of the frozen pre-patch baseline volume (recorded object ids survive, Gate-6 trial writes never leak into
 *     a rollback), a tmpfs-backed primary reports the reset, and a failed / aborted swap resumes the previous container;
 *   - project hygiene: `seedRecipe` rejects `..` / `\` paths and client projections never echo a legacy `seedCommand`.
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
import ts from 'typescript-v6'
import {
  countHostMarkers,
  publishSeedManifest,
  SeedManifestRefusal,
  type SeedManifest,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { SEED_MANIFEST_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  LAB_SEED_COMMAND_RETIRED,
  labConfigSchema,
  legacyLabSeedCommandMigration,
} from '../src/domain/project-inputs.ts'
import type { LabConfig as ProjectLabConfig } from '../src/domain.ts'
import { type DockerRunner, type LabConfig, LabRunner } from '../src/server/lab-runner.ts'
import * as labProxy from '../src/server/lab-proxy.ts'
import * as vault from '../src/server/boundary/custody/vault.ts'
import { parseCliArgs } from '../scripts/lib/cli-args.ts'
import {
  type LabPatchRebuildPlan,
  readSeedManifest,
} from '../src/server/runtime/lab/lab-seed-orchestrator.ts'
import { toClientProject } from '../src/server/storage/store-projects-core.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CANARY = 'kovo_tc_a1b2c3d4e5f6a7b8c9d0'

// Compile-time tombstone: the patch-rebuild plan regrows no snapshot / recipe re-apply arm.
type PatchRebuildPlanKind = LabPatchRebuildPlan['kind']
const patchRebuildPlanKindsAreLive: [PatchRebuildPlanKind] extends [
  'volume_clone' | 'container_swap',
]
  ? ['volume_clone' | 'container_swap'] extends [PatchRebuildPlanKind]
    ? true
    : false
  : false = true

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
  // Retired symbols stay out of every production + script source; the only `--lab-seed` text is the typed refusal.
  const retired = [
    'runSeedCommand',
    'parseSeededPersonasFromStdout',
    'createLabForwarderPersona',
    'host_lab_forwarder',
    '--lab-seed',
  ]
  const allowed = new Map([['--lab-seed', new Set(['scripts/lib/cli-args.ts'])]])
  const sources = (dir: string) =>
    readdirSync(join(ROOT, dir), { recursive: true, withFileTypes: true })
      .filter(
        e => e.isFile() && ['.ts', '.mts', '.mjs', '.js', '.sh'].some(ext => e.name.endsWith(ext)),
      )
      .map(e => relative(ROOT, join(e.parentPath, e.name)))
  const server = sources('src/server')
  const scripts = sources('scripts')
  assert.ok(server.length > 200, 'src/server walk found the tree')
  assert.ok(scripts.length > 50, 'scripts walk found the tree')
  for (const file of [...server, ...scripts]) {
    const text = readFileSync(join(ROOT, file), 'utf8')
    for (const name of retired) {
      if (allowed.get(name)?.has(file)) continue
      assert.equal(text.includes(name), false, `${name} reappeared in ${file}`)
    }
  }
  // The legacy `seedCommand` key is only read back from persisted rows in src/server; scripts never name it.
  for (const file of scripts)
    assert.equal(
      readFileSync(join(ROOT, file), 'utf8').includes('seedCommand'),
      false,
      `seedCommand reappeared in ${file}`,
    )
})

test('seedRecipe paths reject `..` traversal and `\\` separators', () => {
  for (const seedRecipe of [
    '../seed-recipe.json',
    'seeds/../../seed-recipe.json',
    'seeds/..',
    'seeds\\seed-recipe.json',
    '..\\seed-recipe.json',
  ])
    assert.equal(labConfigSchema.safeParse({ seedRecipe }).success, false, seedRecipe)
  for (const seedRecipe of ['seed-recipe.json', 'seeds/v2.json', 'seeds/..v2/recipe.json'])
    assert.equal(labConfigSchema.safeParse({ seedRecipe }).success, true, seedRecipe)
})

test('client projections mask a legacy seedCommand row: never echoed, migration guidance reachable', () => {
  const legacy = {
    id: 'p1',
    labConfig: {
      enabled: true,
      healthPath: '/',
      seedRecipe: 'seed-recipe.json',
      seedCommand: 'node seed.mjs',
    } as ProjectLabConfig,
  }
  const client = toClientProject(legacy)
  // Masked, not dropped: LabPanel / ProjectGuardrailsTab read this projection and must still surface guidance.
  assert.equal(client.labConfig?.seedCommand, LAB_SEED_COMMAND_RETIRED)
  assert.equal(legacyLabSeedCommandMigration(client.labConfig)?.code, LAB_SEED_COMMAND_RETIRED)
  assert.equal(JSON.stringify(client).includes('node seed.mjs'), false)
  assert.equal(client.labConfig?.seedRecipe, 'seed-recipe.json')
  assert.equal(legacy.labConfig.seedCommand, 'node seed.mjs', 'the stored row is not mutated')
  // Clean twin: a recipe-only row projects no seedCommand key and no migration guidance.
  const clean = toClientProject({
    id: 'p2',
    labConfig: { ...legacy.labConfig, seedCommand: undefined },
  })
  assert.equal(Object.hasOwn(clean.labConfig ?? {}, 'seedCommand'), false)
  assert.equal(legacyLabSeedCommandMigration(clean.labConfig), null)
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

interface FakeDockerFaults {
  /** 1-based primary `run` that fails to start (the patched image). */
  readonly failPrimaryRun?: number
  /** `docker stop` rejects (e.g. the caller's signal aborted mid-quiesce). */
  readonly failStop?: boolean
}

/**
 * Fake Docker with a volume model: a container sees the files of the named volume it mounts, a `--entrypoint cp`
 * helper copies its readonly source volume into its target volume, and a volume mounted by a live or stopped
 * container cannot be removed.
 */
function fakeLabDocker(t: TestContext, faults: FakeDockerFaults = {}) {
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
  const mountedVolume = (args: string[], readonly: boolean) => {
    const mount = args.find(
      arg => arg.startsWith('type=volume,source=') && arg.endsWith(',readonly') === readonly,
    )
    return mount?.slice('type=volume,source='.length, mount.indexOf(',target='))
  }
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
      for (const name of args.slice(2).filter(a => !a.startsWith('-'))) {
        if ([...containerVolume.values()].includes(name))
          throw new Error(`Error response from daemon: remove ${name}: volume is in use`)
        volumes.delete(name)
      }
      return ''
    }
    if (args[0] === 'stop') {
      if (faults.failStop) throw new Error('docker stop aborted')
      return ''
    }
    if (args[0] === 'run' && args.includes('--rm')) {
      const from = mountedVolume(args, true)
      const to = mountedVolume(args, false)
      assert.ok(
        from && to && volumes.has(from) && volumes.has(to),
        'clone helper mounts both volumes',
      )
      volumes.set(to, new Map(volumes.get(from)))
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
        if (faults.failPrimaryRun === primaryRuns) throw new Error('patched image failed to start')
        const volume = mountedVolume(args, false)
        if (volume) {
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
      for (const target of args.slice(3)) {
        live.delete(target)
        containerVolume.delete(target)
      }
    }
    return ''
  }
  /** The files a container sees in its data volume (the app's seeded rows). */
  const dataOf = (container: string) => volumes.get(containerVolume.get(container) ?? '')
  const volumeOf = (container: string) => containerVolume.get(container)
  return { docker, calls, dataOf, volumeOf, volumes }
}

/** Lab data binding: a bound seed recipe (the default volume path) or an unseeded lab under `env`. */
type LabSeedBinding = { readonly seedRecipe: string } | { readonly env: NodeJS.ProcessEnv }

const SEEDED: LabSeedBinding = { seedRecipe: 'seed-recipe.json' }

async function bootSqliteLab(t: TestContext, docker: DockerRunner, binding: LabSeedBinding) {
  const env = 'env' in binding ? binding.env : {}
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
      ...('seedRecipe' in binding ? { seedRecipe: binding.seedRecipe } : {}),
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

test('rebuildWithPatch boots the patched primary on a baseline clone: recorded object ids survive the swap', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', DOCKER_HOST: undefined })
  const fake = fakeLabDocker(t)
  const lab = await bootSqliteLab(t, fake.docker, SEEDED)
  const baseline = fake.volumeOf(lab.handle.containerName)
  assert.ok(baseline, 'primary mounts a per-run data volume')
  fake.dataOf(lab.handle.containerName)?.set('objects/doc_a', 'obj-7f3a') // the seed recipe recorded this id

  const rebuilt = await lab.runner.rebuildWithPatch(lab.runId, PATCH, AbortSignal.timeout(4_000))
  assert.notEqual(rebuilt.containerName, lab.handle.containerName)
  const trialVolume = fake.volumeOf(rebuilt.containerName)
  assert.ok(trialVolume && trialVolume !== baseline, 'patched container mounts a fresh clone')
  assert.equal(fake.dataOf(rebuilt.containerName)?.get('objects/doc_a'), 'obj-7f3a')
  assert.ok(fake.volumes.has(baseline), 'the pre-patch baseline volume is kept frozen')
  const stopAt = fake.calls.findIndex(c => c[0] === 'stop' && c[1] === lab.handle.containerName)
  const cloneAt = fake.calls.findIndex(c => c[0] === 'run' && c.includes('--rm'))
  const runAt = fake.calls.findIndex(c => c[0] === 'run' && c.includes(rebuilt.containerName))
  assert.ok(stopAt >= 0 && stopAt < cloneAt && cloneAt < runAt, 'quiesce -> clone -> patched start')
  const clone = fake.calls[cloneAt] ?? []
  for (const flag of ['--pull=never', '--read-only', 'no-new-privileges', '--cap-drop'])
    assert.ok(clone.includes(flag), `clone helper keeps ${flag}`)
  assert.equal(clone[clone.indexOf('--network') + 1], 'none', 'clone helper has no network')
  assert.notEqual(
    clone[clone.indexOf('--user') + 1]?.split(':')[0],
    '0',
    'clone helper is non-root',
  )
  const event = lab.events().find(e => e.kind === 'lab.patch_rebuild.volume_cloned')
  assert.ok(event, 'clone swap is surfaced on the run event stream')
})

test("a Gate-6 rollback boots on the baseline clone, never on the trial's dirty writes", async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', DOCKER_HOST: undefined })
  const fake = fakeLabDocker(t)
  const lab = await bootSqliteLab(t, fake.docker, SEEDED)
  const baseline = fake.volumeOf(lab.handle.containerName) ?? ''
  fake.dataOf(lab.handle.containerName)?.set('objects/doc_a', 'obj-7f3a')

  const trial = await lab.runner.rebuildWithPatch(lab.runId, PATCH, AbortSignal.timeout(4_000))
  const trialVolume = fake.volumeOf(trial.containerName) ?? ''
  fake.dataOf(trial.containerName)?.set('objects/doc_a', 'deleted-by-trial') // retest mutated the DB
  fake.dataOf(trial.containerName)?.set('objects/trial_row', 'obj-dirty')

  const inverse = PATCH.replace(
    '-module.exports = "v1"\n+module.exports = "v2"',
    '-module.exports = "v2"\n+module.exports = "v1"',
  )
  const rolledBack = await lab.runner.rebuildWithPatch(
    lab.runId,
    inverse,
    AbortSignal.timeout(4_000),
  )
  const rollbackRows = fake.dataOf(rolledBack.containerName)
  assert.equal(
    rollbackRows?.get('objects/doc_a'),
    'obj-7f3a',
    'seeded row restored from the baseline',
  )
  assert.equal(
    rollbackRows?.has('objects/trial_row'),
    false,
    'trial writes never leak into the rollback',
  )
  assert.equal(fake.volumes.has(trialVolume), false, 'the dirty trial volume is discarded')
  assert.equal(
    fake.volumes.get(baseline)?.get('objects/doc_a'),
    'obj-7f3a',
    'baseline stays frozen',
  )
})

test('a failed patch swap discards the clone and resumes the previous container on its own volume', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', DOCKER_HOST: undefined })
  const fake = fakeLabDocker(t, { failPrimaryRun: 2 })
  const lab = await bootSqliteLab(t, fake.docker, SEEDED)
  const baseline = fake.volumeOf(lab.handle.containerName) ?? ''
  fake.dataOf(lab.handle.containerName)?.set('objects/doc_a', 'obj-7f3a')
  await assert.rejects(
    lab.runner.rebuildWithPatch(lab.runId, PATCH, AbortSignal.timeout(4_000)),
    /failed to start/,
  )
  assert.ok(
    fake.calls.some(c => c[0] === 'start' && c[1] === lab.handle.containerName),
    'previous container resumed',
  )
  assert.equal(fake.volumeOf(lab.handle.containerName), baseline)
  assert.equal(fake.dataOf(lab.handle.containerName)?.get('objects/doc_a'), 'obj-7f3a')
  assert.deepEqual(
    [...fake.volumes.keys()],
    [baseline],
    'the clone is discarded, the live volume kept',
  )
})

test('a rejected quiesce (docker stop) still resumes the previous container', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', DOCKER_HOST: undefined })
  const fake = fakeLabDocker(t, { failStop: true })
  const lab = await bootSqliteLab(t, fake.docker, SEEDED)
  await assert.rejects(
    lab.runner.rebuildWithPatch(lab.runId, PATCH, AbortSignal.timeout(4_000)),
    /docker stop aborted/,
  )
  const start = fake.calls.find(c => c[0] === 'start' && c[1] === lab.handle.containerName)
  assert.ok(start, 'previous container resumed after a failed stop')
  assert.equal(
    fake.calls.some(c => c[0] === 'run' && c.includes('--rm')),
    false,
    'no clone after a failed quiesce',
  )
})

test('an unseeded tmpfs-backed primary reports the state reset on patch swap', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', DOCKER_HOST: undefined })
  const fake = fakeLabDocker(t)
  const lab = await bootSqliteLab(t, fake.docker, { env: {} })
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

test('a seed-bound lab puts its primary DB on a volume by default; KOVO_LAB_DB_VOLUMES=1 still opts an unseeded lab in', async t => {
  using _env = withEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    DOCKER_HOST: undefined,
    KOVO_LAB_DB_VOLUMES: undefined,
  })
  const seeded = fakeLabDocker(t)
  const lab = await bootSqliteLab(t, seeded.docker, SEEDED)
  assert.ok(
    seeded.volumeOf(lab.handle.containerName),
    'seeded primary mounts a data volume with no env opt-in',
  )
  const optedIn = fakeLabDocker(t)
  const unseeded = await bootSqliteLab(t, optedIn.docker, { env: { KOVO_LAB_DB_VOLUMES: '1' } })
  assert.ok(
    optedIn.volumeOf(unseeded.handle.containerName),
    'operator opt-in keeps the volume path',
  )
})

test('rebuildLabWithPatch has exactly one volume arm: the dead snapshot / recipe re-apply plans stay deleted', () => {
  assert.equal(patchRebuildPlanKindsAreLive, true)
  assert.equal(existsSync(join(ROOT, 'src/server/runtime/lab/lab-seed-reset.ts')), false)
})
