/**
 * Live container-engine harness for `tests/container-db-contracts-docker.test.ts`: probes every installed engine
 * (`docker`, rootless `podman`) for the locally cached DB images (never pulls), and hands each case a labelled run
 * whose `t.after` reaps its containers, volumes and networks and asserts none is left.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import type { DockerRunner } from '../../src/server/runtime/lab/lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import { labRunLabels } from './lab-run-labels.ts'
import { spawnAsync } from './spawn-async.ts'
import { HERMETIC_READS } from './hermetic-db-reads.ts'

/** A DB image's run contract: its server's numeric non-root `uid:gid`, env, and a readiness probe. */
export type DbImage = {
  readonly image: string
  /** The image's own DB-server account, numeric (SANDBOX-RULE refuses names). */
  readonly user: string
  readonly env: readonly string[]
  /** `exec` argv answering 0 once the final, TCP-listening server is up (init servers listen on a socket only). */
  readonly ready: readonly string[]
  /** A file the initialised server writes into its declared data `VOLUME`. */
  readonly marker: string
}

export const PG: DbImage = {
  image: 'postgres:16-alpine',
  user: '70:70',
  env: ['POSTGRES_PASSWORD=su_pw'],
  ready: ['pg_isready', '--quiet', '--host=127.0.0.1'],
  marker: 'PG_VERSION',
}
const MYSQL_PING = ['--host=127.0.0.1', '--user=root', '--password=root_pw', 'ping']
export const DB_IMAGES: readonly DbImage[] = [
  PG,
  {
    image: 'mariadb:11.4',
    user: '999:999',
    env: ['MARIADB_ROOT_PASSWORD=root_pw'],
    ready: ['mariadb-admin', ...MYSQL_PING],
    marker: 'ibdata1',
  },
  {
    image: 'mysql:8.0',
    user: '999:999',
    env: ['MYSQL_ROOT_PASSWORD=root_pw'],
    ready: ['mysqladmin', ...MYSQL_PING],
    marker: 'ibdata1',
  },
]

/** SANDBOX-RULE run flags: cached image only, non-root, no capabilities, no privilege gain, an explicit network. */
export const hardened = (user: string, network = 'none'): string[] => [
  '--pull=never',
  '--network',
  network,
  '--user',
  user,
  '--cap-drop',
  'ALL',
  '--security-opt',
  'no-new-privileges',
]

export function scratchDir(t: TestContext, prefix: string): string {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

export type EngineRun = {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

/** A blocking engine call, for the module-level probe and the `t.after` reap (no test-scoped child handles). */
function engineSync(bin: string, args: readonly string[]): EngineRun {
  const out = spawnSync(bin, [...args], { encoding: 'utf8', timeout: 60_000 })
  return {
    code: out.error ? -1 : out.status,
    stdout: out.stdout ?? '',
    stderr: out.stderr || String(out.error ?? ''),
  }
}

/** `ready`: the engine answers `info` and holds `PG.image` (the baseline contract image) plus `images` cached. */
export type EngineProbe =
  | { readonly kind: 'ready'; readonly bin: string; readonly images: ReadonlySet<string> }
  | { readonly kind: 'unavailable'; readonly bin: string; readonly reason: string }

export function probeEngines(): EngineProbe[] {
  return ['docker', 'podman'].map((bin): EngineProbe => {
    const info = engineSync(bin, ['info', '--format', '{{json .}}'])
    if (info.code !== 0) {
      const reason = `${bin} info failed: ${info.stderr.trim().split('\n')[0] ?? ''}`
      return { kind: 'unavailable', bin, reason }
    }
    const cached = DB_IMAGES.filter(
      db => engineSync(bin, ['image', 'inspect', db.image]).code === 0,
    )
    const images = new Set(cached.map(db => db.image))
    return images.has(PG.image)
      ? { kind: 'ready', bin, images }
      : {
          kind: 'unavailable',
          bin,
          reason: `${bin}: image ${PG.image} absent locally (never pulled here)`,
        }
  })
}

/** The ready probe, or a failure naming why the engine is unusable (reached only under `KOVO_REQUIRE_DOCKER_TESTS=1`). */
export function requireReady(engine: EngineProbe): Extract<EngineProbe, { kind: 'ready' }> {
  if (engine.kind !== 'ready')
    assert.fail(`KOVO_REQUIRE_DOCKER_TESTS=1 but no container engine is usable: ${engine.reason}`)
  return engine
}

/** One labelled run on a live engine: argv helpers plus a `t.after` that reaps and asserts zero leaks. */
export function engineRun(t: TestContext, engine: EngineProbe) {
  const { bin } = requireReady(engine)
  const runId = `kcdc-${process.pid}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
  const runLabel = `dev.kovo.run=${runId}`
  const labels = labRunLabels(runId)
  const calls: string[][] = []
  /** Every in-case engine call: a process-group child the test's `t.after` reaps, bound to the test's signal. */
  const raw = async (args: readonly string[], signal?: AbortSignal): Promise<EngineRun> => {
    const out = await spawnAsync(t, bin, args, {
      cwd: process.cwd(),
      signal: signal ? AbortSignal.any([t.signal, signal]) : t.signal,
    })
    return { code: out.status, stdout: out.stdout, stderr: out.stderr }
  }
  const must = async (args: readonly string[]): Promise<string> => {
    const out = await raw(args, AbortSignal.timeout(60_000))
    if (out.code !== 0)
      throw new Error(`${bin} ${args.join(' ')} exited ${out.code}: ${out.stderr.trim()}`)
    return out.stdout
  }
  /** The production `DockerRunner` shape: every argv must pass SANDBOX-RULE (role `lab`). */
  const docker: DockerRunner = async (args, signal, role) => {
    assertSandboxRuleArgv(args, role ?? 'lab')
    calls.push([...args])
    const out = await raw(args, signal)
    if (out.code !== 0)
      throw new Error(`${bin} ${args.join(' ')} exited ${out.code}: ${out.stderr.trim()}`)
    return out.stdout
  }
  const exec: DbPlantExecutor = {
    run: (argv, signal) => docker([...argv], signal),
    readSession: HERMETIC_READS,
  }
  const labelled = (kind: 'container' | 'volume' | 'network'): string[] => {
    const all = kind === 'container' ? ['-a'] : []
    const args = [kind, 'ls', ...all, '-q', '--filter', `label=${runLabel}`]
    const out = engineSync(bin, args)
    assert.equal(out.code, 0, `${bin} ${args.join(' ')}: ${out.stderr.trim()}`)
    return out.stdout.split('\n').filter(Boolean)
  }
  const reap = (args: readonly string[]): void => {
    const out = engineSync(bin, args)
    assert.equal(out.code, 0, `${bin} ${args.join(' ')}: ${out.stderr.trim()}`)
  }
  t.after(() => {
    const containers = labelled('container')
    if (containers.length > 0) reap(['container', 'rm', '--force', '--volumes', ...containers])
    const volumes = labelled('volume')
    if (volumes.length > 0) reap(['volume', 'rm', '--force', ...volumes])
    const networks = labelled('network')
    if (networks.length > 0) reap(['network', 'rm', ...networks])
    assert.deepEqual(labelled('container'), [], 'no container outlives the case')
    assert.deepEqual(labelled('volume'), [], 'no volume outlives the case')
    assert.deepEqual(labelled('network'), [], 'no network outlives the case')
  })

  /** A labelled, hardened `/bin/sh` PID 1 that sleeps (or runs `script`) under the image's DB account. */
  const startShell = async (
    db: DbImage,
    name: string,
    opts: {
      readonly mounts?: readonly string[]
      readonly network?: string
      readonly script?: string
    },
  ): Promise<string> => {
    const container = `${runId}-${name}`
    const script = opts.script ?? 'while :; do sleep 1; done'
    await docker(
      [
        'run',
        '-d',
        '--name',
        container,
        ...hardened(db.user, opts.network),
        ...labels,
        ...(opts.mounts ?? []),
        '--entrypoint',
        '/bin/sh',
        '--',
        db.image,
        '-c',
        script,
      ],
      AbortSignal.timeout(30_000),
    )
    return container
  }
  /** A hardened DB server under its own non-root account; resolves once its final (TCP-listening) server is ready. */
  const startDb = async (
    db: DbImage,
    name: string,
    opts: { readonly mounts?: readonly string[]; readonly network?: string } = {},
  ): Promise<string> => {
    const container = `${runId}-${name}`
    await docker(
      [
        'run',
        '-d',
        '--name',
        container,
        ...hardened(db.user, opts.network),
        ...labels,
        ...(opts.mounts ?? []),
        ...db.env.flatMap(e => ['--env', e]),
        '--',
        db.image,
      ],
      AbortSignal.timeout(30_000),
    )
    const deadline = AbortSignal.timeout(90_000)
    while ((await raw(['exec', container, ...db.ready])).code !== 0) {
      if (deadline.aborted) {
        const logs = await raw(['logs', container])
        assert.fail(`${container} never became ready: ${logs.stderr.trim()}`)
      }
      await delay(200)
    }
    return container
  }
  const startPg = (name: string, mounts: readonly string[] = []): Promise<string> =>
    startDb(PG, name, { mounts })
  /** `psql` over the container's local (trust) socket; one `--command` per statement, rows as `a|b` lines. */
  const psql = async (
    container: string,
    opts: { readonly db: string; readonly user?: string; readonly env?: readonly string[] },
    ...sql: string[]
  ): Promise<EngineRun> =>
    raw(
      [
        'exec',
        ...(opts.env ?? []).flatMap(e => ['--env', e]),
        container,
        'psql',
        '--no-psqlrc',
        '--no-align',
        '--tuples-only',
        '--set=ON_ERROR_STOP=1',
        '--set=VERBOSITY=verbose',
        `--username=${opts.user ?? 'postgres'}`,
        `--dbname=${opts.db}`,
        ...sql.map(s => `--command=${s}`),
      ],
      AbortSignal.timeout(60_000),
    )
  const query = async (
    container: string,
    opts: { readonly db: string; readonly user?: string; readonly env?: readonly string[] },
    ...sql: string[]
  ): Promise<string> => {
    const out = await psql(container, opts, ...sql)
    assert.equal(out.code, 0, `psql ${sql.join('; ')}: ${out.stderr.trim()}`)
    return out.stdout.trim()
  }
  return {
    bin,
    runId,
    labels,
    calls,
    raw,
    must,
    docker,
    exec,
    startShell,
    startDb,
    startPg,
    psql,
    query,
  }
}

export type EngineHarness = ReturnType<typeof engineRun>
