/**
 * c57 W3 cutover of `scripts/cli.ts` onto the `kovo seed` primitives:
 *   - `kovo seed ...` routes to `runSeedCli` over the REAL host ports (real process): the pin is observed from a real git
 *     work tree + compose file, the ext host opens (in a `foreign_uid_peer` socket dir) and closes, and a fresh boot
 *     refuses `--compose-network` with a typed usage error (no stub port, no `SEED_LAB_EXT_BRIDGE_UNAVAILABLE`).
 *   - `attach --compose-network` bridges a REAL ext host onto the operator network: the hardened `kovo-ext` sidecar is
 *     started under the supervisor's owner labels, the ext host's `0666` sockets are hard-linked into the sidecar's
 *     `0711` dir (the linked path reaches the in-process listener), and dispose detaches it and removes its dir.
 *   - the retired `--lab-seed` scan flag fails closed with typed `LAB_SEED_COMMAND_RETIRED` guidance (real process);
 *     a non-`0600` `--persona-bundle` and a `--seed-manifest` on a lab the scan boots itself are refused (real process).
 *   - `--seed-manifest` / `--seed-recipe` / `--persona-bundle` parse, and a published generation admits 100% of its
 *     verified personas into the vault, the run scope, and `readLabProvisioning(run.id)` under one run id; a manifest
 *     whose boot generation differs from the LIVE lab's (independent observer), a foreign recipe, or an out-of-scope
 *     origin fails closed.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { admitCliSeedPersonas, loadCliSeedGeneration, parseCliArgs } from '../scripts/cli.ts'
import {
  createSeedLabPort,
  observeSeedOriginBootGeneration,
  type SeedDockerCli,
  type SeedLabRunner,
  type SeedSidecarSupervisor,
} from '../src/server/app/cli/seed-cli-ports.ts'
import type { SeedComposeTarget } from '../src/server/app/cli/seed-cli-args.ts'
import {
  type LabExternalEndpoints,
  LabExternalServicesHost,
} from '../src/server/runtime/lab/lab-external-host.ts'
import {
  type LabExternalSidecarRecord,
  removeLabExternalSocketDir,
} from '../src/server/runtime/lab/lab-external-sidecar.ts'
import {
  createLabSocketDir,
  type LabSocketDirAccess,
} from '../src/server/runtime/lab/lab-socket-dir.ts'
import type {
  LabTargetHandle,
  StartLabTargetParams,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import {
  provisionLabPersonasAndCustody,
  readLabProvisioning,
  forgetLabProvisioning,
} from '../src/server/runtime/lab/lab-persona-provisioner.ts'
import { Store } from '../src/server/store.ts'
import { HOST_MARKER_RE } from '../src/domain/seed-recipe.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  readSeedManifestIntake,
  stampSeedManifestIntake,
} from '../src/server/engine/coding-swarm/seed-manifest-intake.ts'
import { countHostMarkers } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'kovo-seed-cutover-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
interface CliRun {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}
/**
 * Spawns the real `scripts/cli.ts` (group-killed on teardown); every spawn starts at load so they overlap.
 * `TMPDIR=/tmp`: the CLI's ext host roots its `kl-*` socket dir at `tmpdir()`, and a gate runner's long `TMPDIR`
 * would trip the 63B sun_path budget. Only that tiny socket dir lands there; test artifacts go via explicit paths.
 */
function runCliProcess(...args: string[]): Promise<CliRun> {
  const { child } = spawnDisposable(
    { defer: fn => after(() => fn()) },
    process.execPath,
    [...CLI_NODE_FLAGS, 'scripts/cli.ts', ...args],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, NODE_TEST_CONTEXT: '', KOVO_ALLOW_LOCAL_LAB: '1', TMPDIR: '/tmp' },
    },
  )
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => (stdout += chunk.toString('utf8')))
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')))
  return new Promise((resolveRun, reject) => {
    child.once('error', reject)
    child.once('close', status => resolveRun({ status, stdout, stderr }))
  })
}

const ORIGIN = 'https://app.example.test'
const RECIPE = '{"recipe":"fixture"}\n'
const RECIPE_SHA = createHash('sha256').update(RECIPE).digest('hex')

const PERSONAS = [
  { handle: 'alice', tenantRef: 'acme', principalId: 'u1' },
  { handle: 'bob', tenantRef: 'globex', principalId: 'u2' },
  { handle: 'carol', tenantRef: 'acme', principalId: 'u3' },
] as const

/** Boot generation each published generation dir was seeded on. */
const bootOf = new Map<string, string>()
/** Origins the independent live-boot observer was asked about. */
const observed: string[] = []
const liveBoot =
  (boot: string) =>
  async (origin: string): Promise<string> => {
    observed.push(origin)
    return boot
  }

/** A generation as `kovo seed apply` publishes it (custody `personas.json` 0600 + canary-free manifest). */
function publishGeneration(
  name: string,
  bootGenerationId: string,
  origin = ORIGIN,
  notePath = '/notes/n-1001',
): string {
  const gen = join(dir, name)
  bootOf.set(gen, bootGenerationId)
  mkdirSync(gen, { mode: 0o700 })
  const manifest = {
    version: 1,
    bootGenerationId,
    recipeSha256: RECIPE_SHA,
    pin: { baseTreeSha256: 'a'.repeat(64) },
    personas: PERSONAS.map(p => ({
      handle: p.handle,
      roleLabel: 'member',
      authKind: 'cookie',
      tenantRef: p.tenantRef,
      privilege: 'member',
      principalId: p.principalId,
    })),
    objects: [
      {
        slug: 'n1',
        visibility: 'private',
        ownerHandle: 'alice',
        audience: [],
        uses: 2,
        readback: { as: 'alice', method: 'GET', path: notePath },
      },
    ],
    counters: {},
  }
  const custody = {
    version: 1,
    bootGenerationId,
    recipeSha256: RECIPE_SHA,
    personas: PERSONAS.map((p, i) => ({
      handle: p.handle,
      origin,
      cookies: p.handle === 'bob' ? [] : [{ name: 'sid', value: `s${i}` }],
      headers: p.handle === 'bob' ? { 'x-api-key': 'k-bob', 'x-tenant': 'globex' } : {},
    })),
    canaries: [
      { tenant: 'acme', slug: 'n1', ownerHandle: 'alice', canary: 'kovo-canary-alice-n1' },
    ],
  }
  writeFileSync(join(gen, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  writeFileSync(join(gen, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
  chmodSync(join(gen, 'personas.json'), 0o600)
  return gen
}

const recipePath = join(dir, 'seed-recipe.json')
writeFileSync(recipePath, RECIPE)
const keyFile = join(dir, 'apply.key')
writeFileSync(keyFile, 'k'.repeat(64), { mode: 0o600 })

/** A real git work tree with a build-only compose file (no registry image: the pin needs no Docker). */
const labRepo = join(dir, 'lab-repo')
mkdirSync(labRepo)
writeFileSync(
  join(labRepo, 'compose.yml'),
  'services:\n  web:\n    build: .\n    ports:\n      - "3000"\n',
)
writeFileSync(join(labRepo, 'server.js'), 'console.log("lab")\n')
execFileSync('git', ['init', '-q', labRepo])

const helpRun = runCliProcess('seed', '--help')
const applyRun = runCliProcess(
  'seed',
  'apply',
  '--replay',
  '--repo',
  labRepo,
  '--compose-file',
  join(labRepo, 'compose.yml'),
  '--compose-network',
  'labnet',
  '--recipe',
  recipePath,
  '--out-dir',
  join(dir, 'gen-apply'),
  '--apply-key-file',
  keyFile,
  '--json',
)
const notGitRepo = join(dir, 'not-git')
mkdirSync(notGitRepo)
writeFileSync(join(notGitRepo, 'compose.yml'), 'services:\n  web:\n    build: .\n')
const unpinnedRun = runCliProcess(
  'seed',
  'apply',
  '--replay',
  '--repo',
  notGitRepo,
  '--compose-file',
  join(notGitRepo, 'compose.yml'),
  '--recipe',
  recipePath,
  '--out-dir',
  join(dir, 'gen-unpinned'),
  '--apply-key-file',
  keyFile,
  '--json',
)
const looseBundle = join(dir, 'loose-bundle.json')
writeFileSync(looseBundle, '{"personas":[]}', { mode: 0o644 })
chmodSync(looseBundle, 0o644)
const looseBundleRun = runCliProcess(
  'scan',
  '--origin',
  ORIGIN,
  '--persona-bundle',
  looseBundle,
  '--output-dir',
  join(dir, 'never-bundle'),
)
const freshBootSeedRun = runCliProcess(
  'scan',
  '--local-lab',
  '--repo',
  labRepo,
  '--seed-manifest',
  join(dir, 'any-gen'),
  '--output-dir',
  join(dir, 'never-fresh'),
)
const labSeedRun = runCliProcess(
  'scan',
  '--origin',
  ORIGIN,
  '--lab-seed',
  'node seed.mjs',
  '--output-dir',
  join(dir, 'never'),
)

describe('kovo seed CLI cutover', () => {
  it('routes `kovo seed` to runSeedCli over the real host ports; a fresh boot refuses --compose-network', async () => {
    const help = await helpRun
    assert.equal(help.status, 0, help.stderr)
    assert.match(help.stdout, /kovo seed synthesize/)
    assert.match(help.stdout, /--compose-network <name>/)
    assert.match(help.stdout, /KOVO_ALLOW_LOCAL_LAB=1/)

    type Out = {
      ok: boolean
      command: string
      error: { code: string; message: string }
      lifecycle: Record<string, number> & { lingering: { stacks: number; extHosts: number } }
    }
    const lastJson = (r: CliRun): Out =>
      JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Out
    const apply = await applyRun
    assert.equal(apply.status, 1, apply.stderr)
    const out = lastJson(apply)
    assert.equal(out.ok, false)
    assert.equal(out.command, 'apply')
    assert.equal(out.error.code, 'SEED_CLI_USAGE', out.error.message)
    // Past the real pin + a real (foreign-uid-peer) ext host, the fresh boot refuses the operator network.
    assert.match(out.error.message, /^SEED_COMPOSE_NETWORK_FRESH_BOOT: --compose-network labnet/)
    assert.doesNotMatch(
      apply.stdout + apply.stderr,
      /SEED_LAB_PORT_UNAVAILABLE|SEED_LAB_EXT_BRIDGE_UNAVAILABLE/,
    )
    assert.equal(out.lifecycle['seed.cli.ext_hosts_opened'], 1)
    assert.equal(out.lifecycle['seed.cli.ext_hosts_closed'], 1)
    assert.deepEqual(out.lifecycle.lingering, { stacks: 0, extHosts: 0 })

    const unpinned = lastJson(await unpinnedRun)
    assert.equal(unpinned.error.code, 'SEED_CLI_ERROR')
    assert.match(unpinned.error.message, /seed pin: --repo .* is not a git work tree/)
    assert.equal(unpinned.lifecycle['seed.cli.ext_hosts_opened'], 0)
  })

  it('refuses a non-0600 --persona-bundle and a --seed-manifest on a lab the scan boots (real process)', async () => {
    const bundle = await looseBundleRun
    assert.equal(bundle.status, 1)
    assert.match(bundle.stderr, /unsafe permissions \(644\); must be owner-only \(0600\)/)
    const fresh = await freshBootSeedRun
    assert.equal(fresh.status, 1)
    assert.match(
      fresh.stderr,
      /SEED_MANIFEST_FRESH_LAB_BOOT: --seed-manifest needs the running lab/,
    )
  })

  it('fails closed on the retired --lab-seed scan flag with typed migration guidance', async () => {
    const r = await labSeedRun
    assert.equal(r.status, 1)
    assert.match(r.stderr, /LAB_SEED_COMMAND_RETIRED: --lab-seed was retired/)
    assert.match(r.stderr, /--seed-manifest <generation-dir>/)
    assert.throws(
      () => parseCliArgs(['scan', '--lab-seed', 'x']),
      (err: Error & { code?: string }) =>
        err.code === 'LAB_SEED_COMMAND_RETIRED' && /kovo seed apply/.test(err.message),
    )
  })

  it('parses --seed-manifest / --seed-recipe / --persona-bundle', () => {
    const opts = parseCliArgs([
      'scan',
      '--origin',
      ORIGIN,
      '--seed-manifest',
      'gen',
      '--seed-recipe',
      'r.json',
      '--persona-bundle',
      'b.json',
    ])
    assert.equal(opts.seedManifestDir, resolve('gen'))
    assert.equal(opts.seedRecipePath, resolve('r.json'))
    assert.deepEqual(opts.personas, [`@${resolve('b.json')}`])
    assert.throws(
      () => parseCliArgs(['scan', '--seed-recipe', 'r.json']),
      /--seed-recipe requires --seed-manifest/,
    )
    assert.throws(
      () => parseCliArgs(['scan', '--seed-manifest']),
      /Missing value for --seed-manifest/,
    )
  })

  it('admits every verified seeded persona into the vault, scope, and lab provisioning under one run id', async () => {
    const gen = publishGeneration('gen-ok', randomUUID())
    const generation = await loadCliSeedGeneration({
      dir: gen,
      recipePath,
      observeBoot: liveBoot(bootOf.get(gen) ?? ''),
      origins: [ORIGIN],
      localLab: false,
    })
    assert.deepEqual(
      generation.personas.map(p => p.config.authKind),
      ['cookie', 'header', 'cookie'],
    )
    assert.equal(generation.personas[1]?.config.headerName, 'x-api-key')
    assert.equal(observed.at(-1), ORIGIN) // the boot is read from the seeded origin's live lab
    assert.deepEqual(generation.personas[0]?.config.canaryMarkers, ['kovo-canary-alice-n1'])

    const storage = new Store(join(dir, 'data'), { autoRecover: false })
    after(() => storage.close())
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'seed cutover',
      seeds: [ORIGIN],
      environment: 'public',
    })
    const seeded = admitCliSeedPersonas(storage, projectId, generation)
    const personaIds = seeded.map(p => p.personaId ?? '')
    assert.equal(new Set(personaIds).size, PERSONAS.length)
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'seed cutover',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds: personaIds,
      budgetUsd: 1,
      budgetRequests: 10,
      maxRpsPerOrigin: 1,
      workerConcurrency: 1,
      workerMaxTurns: 1,
    })
    assert.deepEqual([...storage.run(runId).approvedPersonaIds].sort(), [...personaIds].sort())
    provisionLabPersonasAndCustody({ runId, seeded })
    after(() => forgetLabProvisioning(runId))
    const lab = readLabProvisioning(runId)
    assert.equal(lab?.personas, 3)
    assert.equal(lab?.tenants, 2)
    assert.equal(lab?.crossTenantPairs, 2)
    assert.equal(lab?.unattributedPersonas, 0)

    // The verified manifest rides the run as a durable stamp and lands on /kovo-shared/seed-manifest.json.
    assert.equal(readSeedManifestIntake(storage, runId), null, 'no stamp before the scan writes it')
    stampSeedManifestIntake(storage, runId, generation.manifest)
    const stamped = readSeedManifestIntake(storage, runId)
    assert.deepEqual(stamped, generation.manifest)
    assert.deepEqual(stamped?.objects, [
      {
        slot: 'n1',
        ownerHandle: 'alice',
        tenantRef: 'acme',
        visibility: 'private',
        objectId: '/notes/n-1001',
        readPath: '/notes/n-1001',
        uses: ['GET x2'],
      },
    ])
    const counters = new Map<string, number>()
    const surface = createSeamSurface({
      repoRoot: null,
      listTemplates: () => [],
      rolePairs: () => [],
      bump: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
      externalReport: null,
      seedManifest: stamped,
    })
    const shared = join(dir, 'kovo-shared')
    mkdirSync(shared)
    surface.seedSharedPlane(shared)
    const published = readFileSync(join(shared, 'seed-manifest.json'), 'utf8')
    assert.equal(countHostMarkers(published), 0)
    assert.equal(published.includes('foreignReadAtSeed'), false)
    assert.equal(
      published.includes('kovo-canary-alice-n1'),
      false,
      'custody canaries never reach the plane',
    )
    assert.equal(published.includes('principalId'), false)
    assert.equal(counters.get('seam.shared_plane.seed_manifest_published'), 1)
  })

  it('refuses a canary-shaped manifest before any run row and a malformed stamp at read', async () => {
    const marker = `kovo_tc_${'a1b2c3d4'.repeat(3)}`
    assert.match(marker, HOST_MARKER_RE)
    const gen = publishGeneration('gen-leak', randomUUID(), ORIGIN, `/notes/${marker}`)
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        observeBoot: liveBoot(bootOf.get(gen) ?? ''),
        origins: [ORIGIN],
        localLab: false,
      }),
      /SEED_MANIFEST_CANARY_LEAK/,
    )
    const storage = new Store(join(dir, 'data-stamp'), { autoRecover: false })
    after(() => storage.close())
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'seed stamp',
      seeds: [ORIGIN],
      environment: 'public',
    })
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'seed stamp',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds: [],
      budgetUsd: 1,
      budgetRequests: 10,
      maxRpsPerOrigin: 1,
      workerConcurrency: 1,
      workerMaxTurns: 1,
    })
    storage.event(runId, 'run.seed_manifest_intake', 'tampered', { manifest: { personas: [] } })
    assert.throws(() => readSeedManifestIntake(storage, runId), /malformed seed manifest stamp/)
  })

  it('fails closed on a stale lab boot, a foreign recipe, and an out-of-scope seed origin', async () => {
    const gen = publishGeneration('gen-stale', randomUUID())
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        observeBoot: liveBoot(randomUUID()), // the live lab restarted since the seed apply
        origins: [ORIGIN],
        localLab: false,
      }),
      /GENERATION_MISMATCH .*different lab boot/,
    )
    const otherRecipe = join(dir, 'other-recipe.json')
    writeFileSync(otherRecipe, '{"recipe":"other"}\n')
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        recipePath: otherRecipe,
        observeBoot: liveBoot(bootOf.get(gen) ?? ''),
        origins: [ORIGIN],
        localLab: false,
      }),
      /seeded from another recipe/,
    )
    const foreign = publishGeneration('gen-foreign', randomUUID(), 'https://other.example.test')
    await assert.rejects(
      loadCliSeedGeneration({
        dir: foreign,
        observeBoot: liveBoot(bootOf.get(gen) ?? ''),
        origins: [ORIGIN],
        localLab: false,
      }),
      /not a scan --origin/,
    )
    chmodSync(join(gen, 'personas.json'), 0o644)
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        observeBoot: liveBoot(bootOf.get(gen) ?? ''),
        origins: [ORIGIN],
        localLab: false,
      }),
      /mode 0600/,
    )
    chmodSync(join(gen, 'personas.json'), 0o400) // owner-only but not exactly 0600
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        observeBoot: liveBoot(bootOf.get(gen) ?? ''),
        origins: [ORIGIN],
        localLab: false,
      }),
      /mode 0600/,
    )
    chmodSync(join(gen, 'personas.json'), 0o600)
    renameSync(join(gen, 'personas.json'), join(gen, 'custody.json'))
    symlinkSync(join(gen, 'custody.json'), join(gen, 'personas.json'))
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        observeBoot: liveBoot(bootOf.get(gen) ?? ''),
        origins: [ORIGIN],
        localLab: false,
      }),
      /mode 0600 \(ELOOP\)/,
      'a symlinked personas.json is refused (O_NOFOLLOW)',
    )
    assert.ok(existsSync(join(gen, 'custody.json')))
  })
})

// ------------------------------------------------------------------------------------------------ seed lab port

/**
 * The one fake Docker CLI for the seed lab port: `answer` serves `output`, every call is recorded. Production binds
 * `output` to the lab supervisor's `runDocker`, so every `output` argv must pass the default-deny sandbox grammar.
 */
function fakeDocker(answer: (args: readonly string[]) => string, exitCode = 0) {
  const calls: Array<{ kind: 'output' | 'status'; args: readonly string[] }> = []
  const docker: SeedDockerCli = {
    output: async args => {
      assertSandboxRuleArgv(args, 'lab')
      calls.push({ kind: 'output', args })
      return answer(args)
    },
    status: async args => {
      calls.push({ kind: 'status', args })
      return exitCode
    },
  }
  return { docker, calls }
}

/** The one fake container supervisor: records sidecar argv (`failRun` rejects `docker run`), reaps sidecars for real. */
function fakeSupervisor(failRun: string | null = null) {
  const calls: string[][] = []
  const teardowns: Array<{ runId: string; sidecar: LabExternalSidecarRecord }> = []
  const supervisor: SeedSidecarSupervisor = {
    docker: async args => {
      calls.push(args)
      if (failRun !== null && args[0] === 'run') throw new Error(failRun)
      return ''
    },
    ownerExtraLabels: () => ({ 'dev.kovo.owner-pid': '4242' }),
    teardownExternalSidecar: async (runId, sidecar) => {
      teardowns.push({ runId, sidecar })
      const socketDirRemoved = removeLabExternalSocketDir(sidecar)
      return {
        container: 'removed',
        socketDirRemoved,
        socketDirLeft: !socketDirRemoved && existsSync(sidecar.socketDir),
      }
    },
  }
  return { supervisor, calls, teardowns }
}

/** The one fake `LabRunner` for the seed lab port: records boots, counts stops. */
function fakeRunner(origin: string, supervisor = fakeSupervisor().supervisor) {
  const boots: StartLabTargetParams[] = []
  let stops = 0
  const runner: SeedLabRunner = {
    supervisor,
    startLabTarget: async params => {
      boots.push(params)
      const handle: LabTargetHandle = {
        targetId: params.runId,
        runId: params.runId,
        networkName: 'kovo-lab-net',
        containerName: 'kovo-lab-web',
        containerNames: ['kovo-lab-web'],
        containerIp: '10.0.0.2',
        imageName: 'web',
        origin,
        baseUrls: { web: origin, primary: origin, api: 'http://api:4000' },
        hostPort: 0,
        internalPort: 3000,
        healthPath: '/health',
        sanitizedRepoDir: params.repoDir,
        seededPersonas: [],
        startedAt: 0,
        stop: async () => {
          stops += 1
        },
      }
      return handle
    },
  }
  return { runner, boots, stops: () => stops }
}

const EXT: LabExternalEndpoints = {
  oidc: { socketPath: '/kovo-ext/oidc.sock', loopback: null },
  smtp: { socketPath: '/kovo-ext/smtp.sock', loopback: null },
  http: { socketPath: '/kovo-ext/http.sock', loopback: null },
}
const target = (composeNetwork: string | null = null): SeedComposeTarget => ({
  repo: labRepo,
  composeFile: join(labRepo, 'compose.yml'),
  composeNetwork,
})
const LAB_ORIGIN = 'http://127.0.0.1:3000'
const sha = (text: string): string => createHash('sha256').update(text).digest('hex')

/** A running compose lab publishing :3000, started at `startedAt`. */
const composeLab =
  (startedAt: string, publishers = 'cid-web\n') =>
  (args: readonly string[]): string => {
    if (args[0] === 'ps' && args.includes('publish=3000')) return publishers
    if (args[0] === 'inspect')
      return JSON.stringify([
        'cid-web',
        startedAt,
        { 'com.docker.compose.project': 'shop', 'com.docker.compose.service': 'web' },
      ])
    if (args[0] === 'ps' && args.includes('label=com.docker.compose.service=worker'))
      return 'cid-worker\n'
    throw new Error(`unexpected docker ${args.join(' ')}`)
  }

describe('kovo seed lab port', () => {
  it('attaches with the live boot generation and execs into compose services by label', async () => {
    const { docker, calls } = fakeDocker(composeLab('2026-12-11T00:00:00Z'), 3)
    const port = createSeedLabPort({ runner: fakeRunner(LAB_ORIGIN).runner, docker })
    const signal = AbortSignal.timeout(4000)
    const stack = await port.attach({
      target: target(),
      origin: `${LAB_ORIGIN}/app`,
      ext: EXT,
      signal,
    })
    assert.equal(stack.bootGenerationId, `docker-boot:${sha('cid-web\u00002026-12-11T00:00:00Z')}`)
    assert.equal(stack.baseOrigin, LAB_ORIGIN)
    assert.deepEqual([...stack.origins], [['web', LAB_ORIGIN]])
    assert.equal(stack.browser.kind, 'unavailable')
    assert.deepEqual(
      await stack.exec.run({ service: 'worker', argv: ['bin/seed', '--x'], signal }),
      { exitCode: 3 },
    )
    assert.deepEqual(calls.at(-1), {
      kind: 'status',
      args: ['exec', 'cid-worker', 'bin/seed', '--x'],
    })
    await stack.dispose() // attached: the operator's lab keeps running

    // A restarted lab is a new boot generation (a stale seed can never match it).
    const restarted = await observeSeedOriginBootGeneration(
      fakeDocker(composeLab('2026-12-11T01:00:00Z')).docker,
      LAB_ORIGIN,
      signal,
    )
    assert.notEqual(restarted.bootGenerationId, stack.bootGenerationId)
  })

  it('fails closed on unattestable origins and on --compose-network for a fresh boot', async () => {
    const signal = AbortSignal.timeout(4000)
    const { docker } = fakeDocker(composeLab('t0', 'cid-a\ncid-b\n'))
    await assert.rejects(
      observeSeedOriginBootGeneration(docker, ORIGIN, signal),
      /^Error: SEED_LAB_BOOT_UNATTESTED/,
    )
    await assert.rejects(
      observeSeedOriginBootGeneration(docker, LAB_ORIGIN, signal),
      /matches 2 running containers/,
    )
    const lab = fakeRunner(LAB_ORIGIN)
    const port = createSeedLabPort({ runner: lab.runner, docker })
    await assert.rejects(
      port.bootFresh({
        target: target('labnet'),
        recipe: { kind: 'none' },
        ext: EXT,
        discoveryTimeoutMs: 30_000,
        signal,
      }),
      /^SeedCliUsageError: SEED_COMPOSE_NETWORK_FRESH_BOOT: --compose-network labnet/,
    )
    await assert.rejects(
      port.bootFresh({
        target: target(),
        recipe: { kind: 'recipe', recipeText: '{', applyKey: 'k' },
        ext: EXT,
        discoveryTimeoutMs: 30_000,
        signal,
      }),
      /RECIPE_JSON_INVALID/,
    )
    assert.equal(lab.boots.length, 0)
  })

  it('boots a fresh LabRunner stack under its boot generation id and disposes it', async () => {
    const origin = 'http://127.0.0.1:41000'
    const lab = fakeRunner(origin)
    const { docker, calls } = fakeDocker(args => (args[0] === 'ps' ? 'cid-api\n' : ''))
    const port = createSeedLabPort({ runner: lab.runner, docker })
    const signal = AbortSignal.timeout(4000)
    const stack = await port.bootFresh({
      target: target(),
      recipe: { kind: 'none' },
      ext: EXT,
      discoveryTimeoutMs: 180_000,
      signal,
    })
    const [boot] = lab.boots
    assert.equal(boot?.runId, stack.bootGenerationId)
    assert.equal(boot?.environment, 'local-lab')
    assert.deepEqual(boot?.labConfig, {
      enabled: true,
      dockerComposeFile: 'compose.yml',
      env: {},
      healthTimeoutMs: 180_000,
    })
    // Only host-reachable origins (lab-network sidecar URLs are not).
    assert.deepEqual([...stack.origins].sort(), [
      ['primary', origin],
      ['web', origin],
    ])
    assert.deepEqual(await stack.exec.run({ service: 'api', argv: ['true'], signal }), {
      exitCode: 0,
    })
    assert.ok(calls.some(c => c.args.includes(`label=dev.kovo.run=${stack.bootGenerationId}`)))
    await stack.dispose()
    assert.equal(lab.stops(), 1)
  })

  it('observes the pin from the live git tree, compose bytes, and local image digests', async () => {
    const signal = AbortSignal.timeout(4000)
    const repo = join(dir, 'pin-repo')
    mkdirSync(repo)
    writeFileSync(join(repo, 'compose.yml'), 'services:\n  web:\n    image: alpine:3\n')
    writeFileSync(join(repo, 'app.js'), 'v1\n')
    writeFileSync(join(repo, '.gitignore'), 'ignored.log\n')
    execFileSync('git', ['init', '-q', repo])
    const digest = `sha256:${'a'.repeat(64)}`
    const { docker } = fakeDocker(args => {
      assert.deepEqual(args.slice(0, 2), ['image', 'inspect'])
      return JSON.stringify([[`alpine@${digest}`], `sha256:${'b'.repeat(64)}`])
    })
    const port = createSeedLabPort({ runner: fakeRunner(LAB_ORIGIN).runner, docker })
    const t: SeedComposeTarget = {
      repo,
      composeFile: join(repo, 'compose.yml'),
      composeNetwork: null,
    }
    const pin = await port.observePin({ target: t, signal })
    assert.equal(pin.composeSha256, sha('services:\n  web:\n    image: alpine:3\n'))
    assert.deepEqual(pin.registryBaseImageDigests, { 'alpine:3': digest })
    writeFileSync(join(repo, 'ignored.log'), 'noise\n')
    assert.equal((await port.observePin({ target: t, signal })).baseTreeSha256, pin.baseTreeSha256)
    writeFileSync(join(repo, 'app.js'), 'v2\n')
    assert.notEqual(
      (await port.observePin({ target: t, signal })).baseTreeSha256,
      pin.baseTreeSha256,
    )
    await assert.rejects(
      port.observePin({ target: { ...t, composeFile: join(dir, 'outside.yml') }, signal }),
      /--compose-file must live under --repo/,
    )
  })
})

// ------------------------------------------------------------------------------------------------ --compose-network

/**
 * A real ext host in a fresh `access` socket dir under a short (sun_path-safe) base; the base is removed after.
 * The base is pinned to `/tmp` (not `tmpdir()`): gate runners export long `TMPDIR`s that push the `kl-*` socket
 * dir past the 63B budget. Only this tiny socket dir lives there.
 */
async function realExtHost(access: LabSocketDirAccess) {
  const base = mkdtempSync('/tmp/ksb-')
  after(() => rmSync(base, { recursive: true, force: true }))
  const sockets = createLabSocketDir({ baseDir: base, access })
  const host = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080/', tokenLifetimeSec: 300, captureBudgetBytes: 1 << 20 },
    {
      statePath: join(base, 'ext-host-state.json'),
      socketDir: sockets.dir,
      loopback: 'disabled',
      nowMs: () => Date.now(),
    },
  )
  return { base, sockets, host }
}

const getOverSocket = (socketPath: string, path: string) =>
  new Promise<{ status: number; body: string }>((resolveGet, reject) => {
    const req = request({ socketPath, path, agent: false }, res => {
      let body = ''
      res.on('data', (chunk: Buffer) => (body += chunk.toString('utf8')))
      res.on('end', () => resolveGet({ status: res.statusCode ?? 0, body }))
    })
    req.on('error', reject)
    req.end()
  })

/** Entries of `base` named like socket dirs (`kl-*`): the ext host's own plus any leaked sidecar dir. */
const socketDirsIn = (base: string): string[] => readdirSync(base).filter(n => n.startsWith('kl-'))

describe('kovo seed --compose-network ext bridge', () => {
  it('binds sockets per socket-dir access class and fails closed on any other dir mode', async () => {
    const owner = await realExtHost({ kind: 'owner_only' })
    const ownerEp = await owner.host.start()
    for (const ep of [ownerEp.oidc, ownerEp.smtp, ownerEp.http])
      assert.equal(statSync(ep.socketPath).mode & 0o777, 0o600)
    await owner.host.close()

    const peer = await realExtHost({ kind: 'foreign_uid_peer' })
    assert.equal(statSync(peer.sockets.dir).mode & 0o777, 0o711)
    const peerEp = await peer.host.start()
    for (const ep of [peerEp.oidc, peerEp.smtp, peerEp.http])
      assert.equal(statSync(ep.socketPath).mode & 0o777, 0o666)
    await peer.host.close()

    const listable = await realExtHost({ kind: 'owner_only' })
    chmodSync(listable.sockets.dir, 0o755)
    await assert.rejects(listable.host.start(), /mode 0700 \(owner-only\) or 0711 .*mode 755\)/)
    assert.deepEqual(readdirSync(listable.sockets.dir), [], 'nothing bound in a refused dir')
    await listable.host.close()
  })

  it('attach starts the hardened kovo-ext sidecar and links the live ext sockets into its dir', async () => {
    const { base, sockets, host } = await realExtHost({ kind: 'foreign_uid_peer' })
    const ext = await host.start()
    const sup = fakeSupervisor()
    const port = createSeedLabPort({
      runner: fakeRunner(LAB_ORIGIN, sup.supervisor).runner,
      docker: fakeDocker(composeLab('2026-12-11T00:00:00Z')).docker,
    })
    const signal = AbortSignal.timeout(4000)
    const stack = await port.attach({ target: target('opnet'), origin: LAB_ORIGIN, ext, signal })

    const run = sup.calls.find(args => args[0] === 'run') ?? []
    const flag = (name: string): string | undefined => run[run.indexOf(name) + 1]
    assert.equal(flag('--network'), 'opnet')
    assert.equal(flag('--user'), '65534:65534')
    assert.equal(flag('--cap-drop'), 'ALL')
    assert.equal(flag('--security-opt'), 'no-new-privileges:true')
    assert.ok(run.includes('--read-only'))
    assert.ok(run.includes(`dev.kovo.run=${stack.bootGenerationId}`))
    assert.ok(
      run.includes('dev.kovo.owner-pid=4242'),
      'owner labels spare a live owner on recoverAll',
    )
    const mount = /^type=bind,source=(.+),target=\/kovo-ext,readonly$/.exec(flag('--mount') ?? '')
    const sidecarDir = mount?.[1] ?? ''
    assert.equal(
      join(sidecarDir, '..'),
      base,
      'sidecar dir shares the ext host base (same filesystem)',
    )
    assert.equal(statSync(sidecarDir).mode & 0o777, 0o711)
    for (const ep of [ext.oidc, ext.smtp, ext.http]) {
      const linked = statSync(join(sidecarDir, ep.socketPath.slice(sockets.dir.length + 1)))
      assert.equal(linked.ino, statSync(ep.socketPath).ino, `${ep.socketPath} hard-linked`)
      assert.equal(linked.mode & 0o777, 0o666)
    }
    // The sidecar's path reaches the SAME in-process listener (no host relay).
    const discovery = await getOverSocket(
      join(sidecarDir, 'oidc.sock'),
      '/.well-known/openid-configuration',
    )
    assert.equal(discovery.status, 200)
    assert.equal((JSON.parse(discovery.body) as { issuer: string }).issuer, 'http://mock-idp:8080/')

    await stack.dispose()
    assert.deepEqual(
      sup.teardowns.map(t => [t.runId, t.sidecar.socketDir, t.sidecar.networkOwned]),
      [[stack.bootGenerationId, sidecarDir, false]],
    )
    assert.equal(existsSync(sidecarDir), false, 'sidecar dir (and links) removed on dispose')
    assert.ok(existsSync(ext.oidc.socketPath), 'the ext host still owns its own sockets')
    assert.ok(!sup.calls.some(args => args[0] === 'network'), 'operator network is never removed')
    await host.close()
    assert.deepEqual(socketDirsIn(base), [basename(sockets.dir)])
  })

  it('rolls the sidecar back when its start or the socket links fail', async () => {
    const signal = AbortSignal.timeout(4000)
    const docker = fakeDocker(composeLab('2026-12-11T00:00:00Z')).docker
    const { base, sockets, host } = await realExtHost({ kind: 'foreign_uid_peer' })
    const ext = await host.start()

    const refused = fakeSupervisor('network opnet not found')
    const refusedPort = createSeedLabPort({
      runner: fakeRunner(LAB_ORIGIN, refused.supervisor).runner,
      docker,
    })
    await assert.rejects(
      refusedPort.attach({ target: target('opnet'), origin: LAB_ORIGIN, ext, signal }),
      /kovo-ext sidecar start failed: network opnet not found/,
    )
    assert.deepEqual(
      socketDirsIn(base),
      [basename(sockets.dir)],
      'half-started sidecar dir removed',
    )

    const unlinkable = fakeSupervisor()
    const unlinkablePort = createSeedLabPort({
      runner: fakeRunner(LAB_ORIGIN, unlinkable.supervisor).runner,
      docker,
    })
    const gone = { socketPath: join(sockets.dir, 'gone.sock'), loopback: null }
    await assert.rejects(
      unlinkablePort.attach({
        target: target('opnet'),
        origin: LAB_ORIGIN,
        ext: { ...ext, http: gone },
        signal,
      }),
      /ENOENT/,
    )
    assert.equal(unlinkable.teardowns.length, 1, 'a started sidecar is torn down on link failure')
    assert.deepEqual(socketDirsIn(base), [basename(sockets.dir)])
    await host.close()
  })
})
