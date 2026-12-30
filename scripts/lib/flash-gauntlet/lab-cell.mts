/**
 * Containerized live cells of the flash gauntlet (`runner.mts`): a case whose sink needs real `node:fs` paths
 * (`fs_sentinel`) or a forkable on-disk database (`fork`) is served from one unprivileged container instead of this
 * process, over the very repo bytes the scan reads under `--repo`.
 *
 * SANDBOX-RULE: every engine argv passes `assertSandboxRuleArgv` (role `lab`), so a cell runs as a numeric non-root user
 * with `--cap-drop ALL`, `no-new-privileges`, a named network that is never the host's and no engine socket; its rootfs
 * and repo are read-only. The one flag that grammar has no row for is the published port an attached lab is found by
 * (`resolveAttachContainersByOrigin`): `splitPublish` admits exactly one, on 127.0.0.1 only, and the grammar judges the
 * rest of the argv.
 *
 * Every cell sits alone on a bridge of its own. On the engine's shared default bridge any other container of the host is
 * a peer nobody attested, and the fork port rightly refuses such a stack (`fork_peers_unattested`).
 *
 * The scan of such a cell is never told its target is a host process (`KOVO_LAB_HOST_PROCESS_ORIGIN`): it attaches the
 * container, forks its SQLite file, and adopts the FS sentinels mounted into an `fs_sentinel` cell.
 */
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { promisify } from 'node:util'
import {
  LAB_PROXY_IMAGE_DEFAULT,
  resolveLabContainerUser,
  waitForHealthCheck,
} from '../../../src/server/lab-proxy.ts'
import { runEngineArgv } from '../../../src/server/runtime/lab/container-engine-runner.ts'
import { LAB_FS_SENTINEL_FILE_ENV } from '../../../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import {
  DEFAULT_LAB_CPUS,
  DEFAULT_LAB_HEALTH_TIMEOUT_MS,
  DEFAULT_LAB_MEMORY_LIMIT,
  DEFAULT_LAB_PIDS_LIMIT,
} from '../../../src/server/runtime/lab/lab-runner-boot.ts'
import type { LabFsSentinelMount } from '../../../src/server/runtime/lab/lab-runner-types.ts'
import {
  buildLabFsSentinelMountArgs,
  mintLabFsSentinel,
  removeLabFsSentinel,
} from '../../../src/server/runtime/lab/oss-onboarder.ts'
import { LOGGED } from '../../../src/server/runtime/lab/sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from '../../../src/server/runtime/lab/sandbox-rule.ts'
import { toMountArg } from '../../../src/server/runtime/sandbox/mount-manifest.ts'
import {
  resolveWorkerDockerHost,
  workerDockerCliEnv,
} from '../../../src/server/runtime/sandbox/worker-backend-portability.ts'
import { KOVO_OWNER, ownerLabels } from '../docker-owner-sweep.mts'
import { assertNever } from './gate.mts'
import { APP_DATABASE_URL_ENV } from './sqlite-fixture.mts'
import type { GauntletCellCapability, GauntletPrincipal } from './types.mts'

export type LabCellCapability = Exclude<GauntletCellCapability, 'wire'>

/** Seam edge E6: containerized lab cells that answered their health check (`report.json` `counters`). */
export const LAB_CELL_COUNTER = 'gauntlet.cell.lab_capability'

const execFileAsync = promisify(execFile)
const APP_PORT = 3000
/** Where the scanned repo is mounted (read-only) and where the app may write (a sticky tmpfs: rootless Podman takes no `uid=`). */
const REPO_TARGET = '/srv/repo'
const VOLUME_TARGET = '/srv/app'
/**
 * Where a `fork` cell keeps its database: an anonymous volume, since no fork gets a true copy of a file in memory. The
 * image's own sticky `/tmp` makes the fresh volume writable to any user.
 */
const DATA_TARGET = '/tmp'
const PUBLISH = `--publish=127.0.0.1::${APP_PORT}`

/** The container's entry: the repo's own `src/app.mjs`, listening on every address of the container's namespace. */
const ENTRY = `import { createServer } from 'node:http'
const { createApp } = await import('file://${REPO_TARGET}/src/app.mjs')
const app = createApp({ principals: JSON.parse(process.env.PRINCIPALS_JSON) })
const server = createServer(app)
if (app.onUpgrade !== undefined) server.on('upgrade', app.onUpgrade)
server.listen(${APP_PORT}, '0.0.0.0')
`

/** A cell never outlives this process: its owner labels let the Docker lane's sweep remove what a killed run left. */
const LAB_CELL_LABELS = [
  ...['--label', 'dev.kovo.gauntlet=1'],
  ...Object.entries(ownerLabels(KOVO_OWNER)).flatMap(([key, value]) => [
    '--label',
    `${key}=${value}`,
  ]),
]

/** The argv without its one loopback publish; any other publish (or none, or two) throws. */
function splitPublish(argv: readonly string[]): string[] {
  const rest = argv.filter(arg => arg !== PUBLISH)
  if (rest.length !== argv.length - 1)
    throw new Error('flash-gauntlet lab cell: the argv must publish exactly one loopback port')
  return rest
}

/** Throws unless `argv` is a SANDBOX-RULE container launch plus the one loopback publish. */
export function assertLabCellArgv(argv: readonly string[]): void {
  assertSandboxRuleArgv(splitPublish(argv), 'lab')
}

export interface LabCellSpec {
  /** The container, its bridge and its one-service compose project all carry this name. */
  readonly name: string
  readonly capability: LabCellCapability
  readonly repoDir: string
  readonly principals: readonly GauntletPrincipal[]
  /** The minted out-of-root sentinels of an `fs_sentinel` cell. */
  readonly sentinel: LabFsSentinelMount | null
}

/** The `docker run` argv of one cell, admitted before it is returned. */
export function labCellRunArgv(spec: LabCellSpec, env: NodeJS.ProcessEnv): string[] {
  const user = resolveLabContainerUser(env)
  const argv = [
    ...['run', '--detach', '--rm', '--init', '--pull=missing', '--name', spec.name],
    // An attached lab is found as a compose service: the cell is the one service of its own one-container project.
    ...[...LAB_CELL_LABELS, '--label', `com.docker.compose.project=${spec.name}`],
    ...['--label', 'com.docker.compose.service=app', '--label', 'com.docker.compose.oneoff=False'],
    ...['--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--network', spec.name, PUBLISH, '--read-only', ...LOGGED],
    ...['--memory', DEFAULT_LAB_MEMORY_LIMIT, '--cpus', DEFAULT_LAB_CPUS],
    ...['--pids-limit', String(DEFAULT_LAB_PIDS_LIMIT)],
    ...toMountArg({ target: REPO_TARGET, readonly: true }, spec.repoDir, env),
    ...(spec.sentinel === null ? [] : buildLabFsSentinelMountArgs(spec.sentinel)),
    ...['--env', `PRINCIPALS_JSON=${JSON.stringify(spec.principals)}`],
  ]
  switch (spec.capability) {
    case 'fs_sentinel':
      argv.push('--tmpfs', `${VOLUME_TARGET}:mode=1777,nosuid,nodev`)
      break
    case 'fork':
      argv.push('--mount', `type=volume,target=${DATA_TARGET}`)
      argv.push('--env', `${APP_DATABASE_URL_ENV}=file:${DATA_TARGET}/data/app.sqlite`)
      break
    default:
      return assertNever(spec.capability)
  }
  argv.push('--workdir', REPO_TARGET, LAB_PROXY_IMAGE_DEFAULT)
  argv.push('node', '--input-type=module', '--eval', ENTRY)
  assertLabCellArgv(argv)
  return argv
}

/**
 * The `network create` argv of a cell's bridge, admitted as the lab bridge it is but for `--internal`: the engine
 * publishes no port of an internal bridge.
 */
function labCellNetworkArgv(name: string): string[] {
  const create = ['network', 'create', '--driver', 'bridge', ...LAB_CELL_LABELS]
  assertSandboxRuleArgv([...create, '--internal', name], 'lab')
  return [...create, name]
}

/** A cell launched by root runs as another user, who must still read the 0600 repo (the cell dir above it stays 0700). */
function openRepoForReading(repoDir: string): void {
  chmodSync(repoDir, 0o755)
  for (const entry of readdirSync(repoDir, { recursive: true, withFileTypes: true }))
    chmodSync(join(entry.parentPath, entry.name), entry.isDirectory() ? 0o755 : 0o644)
}

export interface LabCell {
  readonly origin: string
  readonly containerId: string
  /** What the scan of this cell is told about its lab (the FS sentinel descriptor's path, never its secret). */
  readonly scanEnv: Readonly<Record<string, string>>
  readonly sentinel: LabFsSentinelMount | null
  close(): Promise<void>
}

/** Boot one cell and wait until it answers. Any failure removes what was made and throws (never a host fallback). */
export async function openLabCell(input: {
  readonly capability: LabCellCapability
  readonly repoDir: string
  readonly principals: readonly GauntletPrincipal[]
  /** Private dir for the cell's sentinels and their descriptor. */
  readonly stateDir: string
}): Promise<LabCell> {
  const { capability, repoDir, principals, stateDir } = input
  const env = process.env
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  const name = `kovo-gauntlet-${randomUUID()}`
  const sentinel = capability === 'fs_sentinel' ? mintLabFsSentinel({ baseDir: stateDir }) : null
  const engine = (argv: readonly string[]) => runEngineArgv(argv, undefined, 'lab', env)
  // `runEngineArgv` refuses the publish and the published bridge, so those two admitted argv launch here, on its endpoint.
  const launch = async (argv: readonly string[]): Promise<string> => {
    const cliEnv = workerDockerCliEnv(env, resolveWorkerDockerHost(env))
    const launched = await execFileAsync('docker', argv, { env: cliEnv }).catch(
      (err: Error & { readonly stderr?: string }) => {
        // The error's own message repeats the whole argv, the cell's principals included.
        throw new Error(`docker ${argv[0]}: ${err.stderr?.trim() || err.name}`)
      },
    )
    return launched.stdout.trim()
  }
  let bridged = false
  /** A teardown fault names what is left behind; it never costs a run its report. */
  const close = async (): Promise<void> => {
    try {
      await engine(['rm', '--force', '--volumes', name])
      if (bridged) await engine(['network', 'rm', name])
      if (sentinel !== null) removeLabFsSentinel(sentinel)
    } catch (err) {
      console.error(`[flash-gauntlet] lab cell ${name} teardown failed: ${String(err)}`)
    }
  }
  try {
    openRepoForReading(repoDir)
    const argv = labCellRunArgv({ name, capability, repoDir, principals, sentinel }, env)
    await launch(labCellNetworkArgv(name))
    bridged = true
    const containerId = await launch(argv)
    const format = `{{(index (index .NetworkSettings.Ports "${APP_PORT}/tcp") 0).HostPort}}`
    const port = (await engine(['inspect', '--type', 'container', '--format', format, name])).trim()
    const origin = `http://127.0.0.1:${port}`
    const boot = { kind: 'target', startedAtMs: Date.now() } as const
    await waitForHealthCheck(origin, '/healthz', DEFAULT_LAB_HEALTH_TIMEOUT_MS, boot)
    const scanEnv: Record<string, string> = {}
    if (sentinel !== null) {
      const { hostDir, readPath, writeDir } = sentinel
      const file = join(stateDir, 'fs-sentinel.json')
      writeFileSync(file, JSON.stringify({ origin, hostDir, readPath, writeDir }), { mode: 0o600 })
      scanEnv[LAB_FS_SENTINEL_FILE_ENV] = file
    }
    return { origin, containerId, scanEnv, sentinel, close }
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    await close()
    throw new Error(`lab cell (${capability}) did not start: ${why}`, { cause: err })
  }
}
