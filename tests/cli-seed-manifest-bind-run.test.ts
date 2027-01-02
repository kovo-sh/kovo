/**
 * `kovo scan --seed-manifest`: the run binds the generation's rehydrated ext host to its LabRunner
 * (`CliLabSeed.bindRun -> LabRunner.bindExternalServices`), and a refused binding fails the scan closed with the shared
 * idempotent ext-host teardown leaving no listener socket dir or fixture snapshot behind.
 *
 * In-process: `openCliLabSeed` (the CLI's atomic seed open) over a hand-built published generation, observed and bound
 * through a real `LabRunner` whose only fake is the outer Docker exec edge (`docker: async (args) => ...` answering
 * the loopback boot observation `ps --filter publish=<port>` + `inspect`). The refusal is real: a persisted issuer
 * whose host is not an allowlisted lab alias.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import {
  openCliLabSeed,
  type CliLabSeed,
  type CliLabSeedReport,
} from '../scripts/lib/cli-lab-seed.ts'
import {
  createSeedDockerCli,
  observeSeedOriginBootGeneration,
} from '../src/server/app/cli/seed-cli-ports.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { withEnv } from './helpers/with-env.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-seed-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const LAB_PORT = 43_917
const ORIGIN = `http://127.0.0.1:${LAB_PORT}`
const CONTAINER_ID = 'c'.repeat(64)
const STARTED_AT = '2026-01-01T00:00:00.000000000Z'
const BOOT_ID = `docker-boot:${createHash('sha256').update(`${CONTAINER_ID}\0${STARTED_AT}`).digest('hex')}`
const RECIPE_SHA = '9'.repeat(64)

/** The Docker exec edge: one container publishing the lab port; every other argv answers empty. */
async function docker(args: readonly string[]): Promise<string> {
  const argv = args.join(' ')
  if (argv.includes(`ps -q --no-trunc --filter publish=${LAB_PORT}`)) return `${CONTAINER_ID}\n`
  if (argv.includes('inspect --format') && args.includes(CONTAINER_ID))
    return `["${CONTAINER_ID}","${STARTED_AT}",null]\n`
  return ''
}

/** A published generation (custody + manifest + ext-host state) seeded on `ORIGIN`'s observed boot. */
async function publishGeneration(name: string, issuer: string): Promise<string> {
  const gen = join(dir, name, 'gen')
  mkdirSync(gen, { recursive: true })
  const personas = [
    ['principal_a', 'org_a', 'u1'],
    ['principal_b', 'org_b', 'u2'],
  ] as const
  const custody = {
    version: 1,
    bootGenerationId: BOOT_ID,
    recipeSha256: RECIPE_SHA,
    personas: personas.map(([handle]) => ({
      handle,
      origin: ORIGIN,
      cookies: [{ name: 'sid', value: `${handle}-session-cookie-value` }],
      headers: {},
    })),
    canaries: [],
  }
  const manifest = {
    version: 1,
    bootGenerationId: BOOT_ID,
    recipeSha256: RECIPE_SHA,
    pin: { scope: 'lab_inputs', composeSha256: 'b'.repeat(64), registryBaseImageDigests: {} },
    personas: personas.map(([handle, tenantRef, principalId]) => ({
      handle,
      roleLabel: 'member',
      authKind: 'cookie',
      tenantRef,
      privilege: 'member',
      principalId,
    })),
    objects: [],
    counters: {},
  }
  writeFileSync(join(gen, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
  chmodSync(join(gen, 'personas.json'), 0o600)
  writeFileSync(join(gen, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  const statePath = join(gen, 'ext-host-state.json')
  const host = await LabExternalServicesHost.create(
    { issuer, tokenLifetimeSec: 300, captureBudgetBytes: 256 * 1024 },
    { statePath, socketDir: join(dir, name), loopback: 'disabled', nowMs: () => Date.now() },
  )
  await host.persist()
  chmodSync(statePath, 0o600)
  return gen
}

/**
 * The CLI's seed choreography (`scripts/cli.ts`): open the seed under a short `HOME` (its ext-host socket dirs live
 * under `$HOME/.cache/kovo/s` and must fit AF_UNIX `sun_path`), bind it to the attached origin's run, then close.
 */
async function withSeedHome<T>(t: TestContext, body: (home: string) => Promise<T>): Promise<T> {
  const home = mkdtempSync('/tmp/kcs-')
  t.after(() => rmSync(home, { recursive: true, force: true }))
  using _env = withEnv({ HOME: home, KOVO_ALLOW_LOCAL_LAB: '1' })
  return await body(home)
}

/** The CLI's `closeLabSeed`: idempotent, also run by `t.after` so a failed assertion never leaks a listener. */
async function openSeed(
  t: TestContext,
  runner: LabRunner,
  gen: string,
): Promise<Omit<CliLabSeed, 'close'> & { close: () => Promise<CliLabSeedReport | null> }> {
  const opened = await openSeedRaw(runner, gen)
  let open: CliLabSeed | null = opened
  const close = async () => {
    const seed = open
    open = null
    return seed ? seed.close() : null
  }
  t.after(close)
  return { generation: opened.generation, bindRun: opened.bindRun, close }
}

function openSeedRaw(runner: LabRunner, gen: string): Promise<CliLabSeed> {
  const seedDocker = createSeedDockerCli(
    (args, signal) => runner.supervisor.docker(args, signal),
    noSqliteSearch,
  )
  return openCliLabSeed({
    dir: gen,
    observeBoot: async origin =>
      (await observeSeedOriginBootGeneration(seedDocker, origin, AbortSignal.timeout(5_000)))
        .bootGenerationId,
    origins: [ORIGIN],
    localLab: true,
    token: randomUUID().slice(0, 12),
    signal: AbortSignal.timeout(5_000),
  })
}

function labRunner(t: TestContext): LabRunner {
  const stateDir = mkdtempSync(join(dir, 'lab-state-'))
  const runner = new LabRunner({ listSqliteFiles: noSqliteSearch, docker, stateDir })
  t.after(() => runner.stopAll())
  return runner
}

/** Nothing the seed opened outlives the run: no fixture snapshot, no ext-host socket dir. */
function assertSeedReleased(home: string): void {
  for (const sub of ['fixture-snapshots', 's']) {
    const root = join(home, '.cache', 'kovo', sub)
    assert.deepEqual(existsSync(root) ? readdirSync(root) : [], [], `${sub} left behind`)
  }
}

/** The published generation stays byte-intact. */
function assertGenerationIntact(gen: string): void {
  assert.deepEqual(readdirSync(gen).sort(), [
    'ext-host-state.json',
    'personas.json',
    'seed-manifest.json',
  ])
}

test('scan CLI --seed-manifest: bindRun hands the rehydrated IdP alias to the run', async t => {
  const gen = await publishGeneration('bound', 'http://mock-idp:8080')
  await withSeedHome(t, async home => {
    const runner = labRunner(t)
    const seed = await openSeed(t, runner, gen)
    assert.equal(seed.generation.bootGenerationId, BOOT_ID)
    const runId = `run-${randomUUID()}`
    await seed.bindRun(
      runId,
      runner,
      labRunAttachScope(false, ORIGIN),
      new AbortController().signal,
    )
    assert.deepEqual(
      runner
        .extResolverFor(runId)
        .bindings()
        .map(b => ({ alias: b.alias, service: b.service, port: b.canonicalPort })),
      [{ alias: 'mock-idp', service: 'oidc', port: 8080 }],
    )
    const report = await seed.close()
    assert.ok(report)
    assert.equal(report.oidc.issuer, 'http://mock-idp:8080')
    assert.ok(report.oidc.jwksKeys > 0)
    assert.equal(report.restored, 0)
    await runner.stopAll()
    assertSeedReleased(home)
  })
  assertGenerationIntact(gen)
})

test('scan CLI --seed-manifest: a refused binding fails closed and leaves nothing behind', async t => {
  const gen = await publishGeneration('refused', 'http://idp.lab.test:8080')
  await withSeedHome(t, async home => {
    const runner = labRunner(t)
    const seed = await openSeed(t, runner, gen)
    const runId = `run-${randomUUID()}`
    await assert.rejects(
      seed.bindRun(runId, runner, labRunAttachScope(false, ORIGIN), new AbortController().signal),
      /not an allowlisted lab external alias/,
    )
    assert.deepEqual(
      runner.extResolverFor(runId).bindings(),
      [],
      'a refused binding never reaches the run',
    )
    // The CLI's `finally` closes the seed once: the shared idempotent teardown never double-fails.
    await seed.close()
    await runner.stopAll()
    assertSeedReleased(home)
  })
  assertGenerationIntact(gen)
})

test('scan CLI --seed-manifest: the engine stop (stopAll) before close keeps the run sensor report', async t => {
  const gen = await publishGeneration('stopped', 'http://mock-idp:8080')
  await withSeedHome(t, async home => {
    const runner = labRunner(t)
    const seed = await openSeed(t, runner, gen)
    const runId = `run-${randomUUID()}`
    await seed.bindRun(
      runId,
      runner,
      labRunAttachScope(false, ORIGIN),
      new AbortController().signal,
    )
    // `scripts/cli.ts` order: `engine.stop()` (an owned LabRunner's `stopAll`) runs before `closeLabSeed()`.
    await runner.stopAll()
    const report = await seed.close()
    assert.ok(report)
    assert.notEqual(report.ebpfSensors.kind, 'detached', 'a sensor that ran never reports detached')
    assert.deepEqual(report.forkSensorCgroups, {
      watched: 0,
      unwatched: 0,
      refused: 0,
      lastRefusal: null,
    })
    assert.equal(await runner.releaseExternalServices(runId), null, 'the stop report is read once')
    assertSeedReleased(home)
  })
  assertGenerationIntact(gen)
})
