/**
 * An attached compose stack (`app-a`: one web primary with a writable volume at `/data`, one PostgreSQL server) as the
 * real `AttachLabForks` + `ContainerSupervisor` see it through a scripted container engine (test helper, no
 * Docker). The primary's user is the caller's, and its image ships no `cp`; a copy into a mount target the image seeds
 * root-owned is denied, as the real engine denies it. `around` wraps the engine's answer to any argv, so a test can fail,
 * hang or abort one step before or after it took effect.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../../src/server/lab-runner.ts'
import { fromTest, listenDisposable } from './disposable.ts'
import { loopbackApp, withForkIngress } from './fork-ingress-engine.ts'
import { flagValues, pgForkEngine } from './pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './pg-fork-server-engine.ts'
import { S0Ledger } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS, noSqliteSearch } from './hermetic-db-reads.ts'
import { hostAttachForks } from './fork-db-ports.ts'
import { unwatchedForks } from './fork-sensor-watch.ts'

export const ATTACH_RUN = 'run-owner'
export const PRIMARY_IMAGE = `sha256:${'c'.repeat(64)}`
/** The primary's writable volume, as the engine reports it (another holder of it refuses the fork). */
export const DATA_MOUNT = { Type: 'volume', Name: 'app-a_state', Destination: '/data', RW: true }
const ORIGIN = 'http://127.0.0.1:18080'
const PRIMARY_ID = 'a'.repeat(64)
export const DB_ID = 'b'.repeat(64)

export const nameOfRun = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''
export const isForkRun = (argv: readonly string[]): boolean =>
  argv[0] === 'run' && nameOfRun(argv).startsWith('kovo-lab-fork-')
/** The helper copying the primary's volume into a clone (never a cloned server's `S_0` copy). */
export const isStateCopy = (argv: readonly string[]): boolean =>
  argv[0] === 'run' &&
  nameOfRun(argv).startsWith('kovo-lab-volclone-') &&
  flagValues(argv, '--mount').some(m => m.startsWith(`type=volume,source=${DATA_MOUNT.Name},`))
/** The helper cloning a fork's own app mount from the run's `S_0` copy of it, which no other fork waits for. */
export const isOwnCopy = (argv: readonly string[]): boolean =>
  argv[0] === 'run' &&
  nameOfRun(argv).startsWith('kovo-lab-volclone-') &&
  flagValues(argv, '--mount').some(m => m.includes('-opaques0-') && m.includes('/kovo-baseline'))
export const isVolumeCreate = (argv: readonly string[], prefix: string): boolean =>
  argv[0] === 'volume' && argv[1] === 'create' && (argv.at(-1) ?? '').startsWith(prefix)

/** The engine's own verdict on a state copy: the image needs a shell and `cp`, the target must be writable by `--user`. */
function assertCopyRuns(argv: readonly string[]): void {
  if (argv.includes(PRIMARY_IMAGE))
    throw new Error('exec: "sh": executable file not found in $PATH')
  const [, into = ''] = flagValues(argv, '--mount')
  if (!into.endsWith(',target=/tmp'))
    throw new Error(`cp: cannot create regular file '${into}': Permission denied`)
}

export async function attachedStack(
  t: TestContext,
  opts: {
    /** The primary's `Config.User`. */
    readonly user: string
    readonly around?: (
      argv: readonly string[],
      answer: () => string,
      signal: AbortSignal | undefined,
    ) => Promise<string>
    /** Runs on every health request the booted fork answers. */
    readonly onHealth?: () => void
    /** Other running containers on no live network, read on every call (a test may start one mid-run). */
    readonly others?: readonly PgForkEngineHost[]
  },
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kqa-owner-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const health = await listenDisposable(t, (_req, res) => {
    opts.onHealth?.()
    res.end('ok')
  })
  const pg = pgForkEngine({
    network: 'app-a_backend',
    servers: [{ container: DB_ID, aliases: ['db'] }],
    others: opts.others,
  })
  const env = ['DATABASE_URL=postgres://app:pw@db:5432/appdb']
  const portsOn = (hostPort: string) => ({
    '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: hostPort }],
  })
  const answer = (args: readonly string[]): string => {
    if (isStateCopy(args)) assertCopyRuns(args)
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb, , , , format = ''] = args
    if (verb === 'ps') return `${PRIMARY_ID}\n${DB_ID}\n`
    if (verb !== 'inspect') return ''
    const labels = { 'com.docker.compose.project': 'app-a' }
    if (format.startsWith('[{{json .ID}}'))
      return [
        JSON.stringify([PRIMARY_ID, portsOn('18080'), labels]),
        JSON.stringify([DB_ID, { '5432/tcp': null }, labels]),
      ].join('\n')
    if (format === '{{json .}}')
      return JSON.stringify({
        ...{ Id: PRIMARY_ID, Name: '/app-a-web-1', Image: PRIMARY_IMAGE, Mounts: [DATA_MOUNT] },
        State: { Status: 'running', Running: true },
        Config: { Env: env, Cmd: ['/server'], User: opts.user },
        NetworkSettings: { Ports: portsOn('18080'), Networks: { 'app-a_backend': {} } },
      })
    if (format === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ 'app-a_backend': {} })
    if (args.includes('{{json .State}}'))
      return JSON.stringify({ Running: true, Status: 'running', ExitCode: 0, OOMKilled: false })
    if (args.includes('{{json .Config.Env}}')) return JSON.stringify(env)
    return ''
  }
  const calls: string[][] = []
  const engineCli: DockerRunner = async (args, signal) => {
    signal?.throwIfAborted()
    calls.push([...args])
    return opts.around === undefined ? answer(args) : opts.around(args, () => answer(args), signal)
  }
  const ingress = withForkIngress(fromTest(t), engineCli, loopbackApp(health.port))
  const { docker } = ingress
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: (argv, signal) => docker([...argv], signal),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    discover: async () => ({
      kind: 'discovered',
      conns: [
        {
          ...{ engine: 'postgres', container: DB_ID, user: 'app', database: 'appdb' },
          auth: { kind: 'container_local' },
        },
      ],
    }),
    supervisor,
    healthTimeoutMs: 3_000,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeAll())
  const port = router.portFor(ATTACH_RUN, ORIGIN)
  return { router, port, calls, pg, stateDir, ingress, supervisor }
}
