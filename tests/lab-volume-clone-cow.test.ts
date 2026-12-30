/**
 * One helper per fork volume, every volume at once (`<5s`, `$0`; only the container CLI is scripted).
 *  1. A SQLite fork's copy, journal cleanup and `S_0` install are ONE helper on the primary's image. Its real script runs
 *     under the real `sh` and `cp`, `--reflink=auto` only where `cp` lists it (BusyBox refuses the option).
 *  2. App mounts, each alone at `/tmp` of its own helper, and cloned servers fill side by side; a failure surfaces only
 *     after every sibling ended, and teardown goes by phase whatever order the ledger holds.
 *  3. A MySQL-family reset replays the one dump taken of the running clone, and refuses an empty, cut short or second one.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { EngineArgvExitError } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { AttachForkVolumeClone } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { cloneStackSources } from '../src/server/runtime/lab/lab-fork-opaque-clone.ts'
import { frozenCopyOf } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type {
  NonRootUidGid,
  S0VolumeName,
  SourceKey,
} from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import {
  inspectClonedServerSpec,
  startForkIsolation,
  stopForkIsolation,
  type ForkLedger,
  hostForkIo,
  forkVolumeIo,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { PG_ADAPTER, type PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import {
  copyIntoLabVolumeClone,
  LabVolumeCloneError,
  settleForkSteps,
} from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { sha256OfParts } from '../src/server/runtime/lab/lab-s0-universe.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'

const execFileAsync = promisify(execFile)
const signal = (): AbortSignal => AbortSignal.timeout(4_000)
const RUN = 'run-cow'
const NETWORK = 'app-a_default'
const FORK_FILE = 'kovo-fork-00112233aabbccdd.sqlite'
const isCloneHelper = (argv: readonly string[]): boolean =>
  argv[0] === 'run' && (flagValues(argv, '--name')[0] ?? '').startsWith('kovo-lab-volclone-')

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kcow-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Runs `sh` for real; a non-zero exit is the engine runner's own error. */
async function sh(args: readonly string[], env: NodeJS.ProcessEnv = process.env): Promise<string> {
  try {
    return (await execFileAsync('sh', [...args], { env: { ...env, LC_ALL: 'C' } })).stdout
  } catch (err) {
    const { code, stderr } = err as { code: number; stderr: string }
    throw new EngineArgvExitError(stderr, code, stderr.trim())
  }
}

/** A `cp` first on `PATH`: logs its options, lists `--reflink` or refuses it as BusyBox does, then `then` runs. */
const cpShim = (dir: string, reflink: boolean, then: string): string =>
  [
    '#!/bin/sh',
    `if [ "$1" = --help ]; then echo "usage: cp -a ${reflink ? '--reflink[=WHEN]' : ''}" >&2; exit 1; fi`,
    `echo "$*" >> ${dir}/cp.log`,
    ...(reflink
      ? []
      : ['case "$*" in *--reflink*) echo "unrecognized option" >&2; exit 1 ;; esac']),
    'PATH=${PATH#*:}',
    'cp "$@"',
    'status=$?',
    // Only the walk of the whole source meets a vanishing file, never the install of `S_0` after it.
    `case "$*" in *'/. '*) ${then || ':'} ;; esac`,
    'exit "$status"',
  ].join('\n')

/** A live SQLite volume and an empty fork volume on disk, behind the clone helper's `docker run`. */
function sqliteBench(t: TestContext, opts: { readonly reflink: boolean; readonly then?: string }) {
  const dir = scratch(t)
  const [live, fork, bin] = ['live', 'fork', 'bin'].map(name => join(dir, name)) as [
    string,
    string,
    string,
  ]
  for (const path of [live, fork, bin]) mkdirSync(path)
  const files = { 'app.db': 'live', [FORK_FILE]: 's0', 'upload.txt': 'upload' }
  for (const [name, text] of Object.entries(files)) writeFileSync(join(live, name), text)
  for (const suffix of ['-wal', '-shm', '-journal'])
    writeFileSync(join(live, `app.db${suffix}`), 'live')
  writeFileSync(join(bin, 'cp'), cpShim(dir, opts.reflink, opts.then ?? ''))
  chmodSync(join(bin, 'cp'), 0o755)
  const calls: string[][] = []
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH ?? ''}` }
  const onHost = (arg: string): string =>
    arg.startsWith('/kovo-baseline/')
      ? arg.replace('/kovo-baseline', live)
      : arg.startsWith('/app/data')
        ? arg.replace('/app/data', fork)
        : arg
  const docker: DockerRunner = async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    try {
      return await sh(argv.slice(argv.indexOf('app-a:latest') + 1).map(onHost), env)
    } catch (err) {
      if (!(err instanceof EngineArgvExitError)) throw err
      const stderr = err.stderr.replaceAll(live, '/kovo-baseline')
      throw new EngineArgvExitError(stderr, err.exitCode, stderr)
    }
  }
  const clone = (liveFile = '/app/data/app.db') =>
    copyIntoLabVolumeClone(
      docker,
      {
        into: {
          ...{ kind: 'volume', volumeName: 'app-a-fork', volumeNonce: 'n1', dataDir: '/app/data' },
          ...{ baselineVolume: null, user: '1000:1000' },
        },
        ...{ fromVolume: 'app-a-data', imageName: 'app-a:latest', labels: [], context: 'cow' },
        content: { kind: 'sqlite_fork', liveFile, forkFile: `/app/data/${FORK_FILE}` },
      },
      signal(),
    )
  return { dir, live, fork, calls, clone }
}

for (const reflink of [true, false])
  test(`a SQLite fork is one helper: copy, journals dropped, S_0 installed (cp --reflink: ${reflink})`, async t => {
    const b = sqliteBench(t, { reflink })
    const before = readdirSync(b.live).sort()
    await b.clone()
    assert.equal(b.calls.length, 1)
    const [argv = []] = b.calls
    assert.deepEqual(flagValues(argv, '--mount'), [
      'type=volume,source=app-a-data,target=/kovo-baseline,readonly',
      'type=volume,source=app-a-fork,target=/app/data',
    ])
    // `S_0` stays beside the file it was installed over: a warm reset goes back to it.
    assert.deepEqual(readdirSync(b.fork).sort(), ['app.db', FORK_FILE, 'upload.txt'])
    assert.equal(readFileSync(join(b.fork, 'app.db'), 'utf8'), 's0')
    assert.deepEqual(readdirSync(b.live).sort(), before, 'the live volume never changes')
    assert.equal(readFileSync(join(b.live, 'app.db'), 'utf8'), 'live')
    const ran = readFileSync(join(b.dir, 'cp.log'), 'utf8')
    assert.equal(ran.startsWith('-a --reflink=auto '), reflink, ran)
  })

const complain = (path: string): string =>
  `echo "cp: cannot stat '$(dirname "$0")/../live/${path}': No such file or directory" ` +
  `| sed 's#/bin/../#/#' >&2; status=1`

test('a tolerated partial copy still installs S_0; a vanished app file or S_0 itself fails the clone', async t => {
  const journal = sqliteBench(t, { reflink: true, then: complain('./app.db-wal') })
  await journal.clone()
  assert.deepEqual(readdirSync(journal.fork).sort(), ['app.db', FORK_FILE, 'upload.txt'])
  assert.equal(readFileSync(join(journal.fork, 'app.db'), 'utf8'), 's0')

  const upload = sqliteBench(t, { reflink: true, then: complain('./upload.txt') })
  await assert.rejects(upload.clone(), LabVolumeCloneError)

  // `cp` naming the fork's own pool file reads as tolerable: the install is what refuses a clone without it.
  const lost = `rm ../fork/${FORK_FILE}`.replace('..', '"$(dirname "$0")/.."')
  const gone = sqliteBench(t, { reflink: true, then: `${lost}; ${complain(`./${FORK_FILE}`)}` })
  await assert.rejects(
    gone.clone(),
    (err: unknown) =>
      err instanceof LabVolumeCloneError &&
      err.cause instanceof EngineArgvExitError &&
      err.cause.exitCode === 71,
  )
})

test('a failed install or a killed copy is never a clone', async t => {
  const missingDir = sqliteBench(t, { reflink: true })
  await assert.rejects(missingDir.clone('/app/data/no/such/app.db'), LabVolumeCloneError)
  const killed = sqliteBench(t, { reflink: true, then: 'status=137' })
  await assert.rejects(killed.clone(), LabVolumeCloneError)
  assert.ok(existsSync(join(killed.fork, 'app.db-wal')), 'a killed copy installs nothing')
})

/** Resolves every waiter once `count` of them wait: a serial caller never gets past the first. */
function rendezvous(count: number): () => Promise<void> {
  const all = Promise.withResolvers<void>()
  let waiting = 0
  return () => {
    if (++waiting === count) all.resolve()
    return all.promise
  }
}

/** The PG-family engine edge; `onClone` runs inside every clone helper. */
function harness(t: TestContext, onClone: (argv: readonly string[]) => Promise<void>) {
  const servers = ['app-a-db-1', 'app-a-db-2'].map((container, at) => ({
    ...{ container, aliases: [`db${at}`] },
  }))
  const engine = pgForkEngine({ network: NETWORK, servers })
  const calls: string[][] = []
  const docker: DockerRunner = async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    if (isCloneHelper(argv)) await onClone(argv)
    return engine.answer(argv) ?? ''
  }
  const supervisor = new ContainerSupervisor({
    docker,
    stateDir: scratch(t),
    ownerPid: process.pid,
  })
  const io = hostForkIo({
    docker,
    exec: { run: (argv: readonly string[]) => docker([...argv]), readSession: HERMETIC_READS },
    supervisor,
  })
  return { io, calls, engine, servers }
}

const PATHS = ['/srv/a', '/srv/b', '/srv/c']
const FROZEN = PATHS.map(canonicalSource =>
  frozenCopyOf(
    {
      ...{ kind: 'copied_bind', key: `bind:${canonicalSource}` as SourceKey, canonicalSource },
      ownerUser: '1000:1000' as NonRootUidGid,
    },
    `app-a-s0${canonicalSource.replaceAll('/', '-')}` as S0VolumeName,
  ),
)
const STACK = {
  ...{ runId: RUN, helperImage: 'kovo-relay:local' },
  sources: new Map(FROZEN.map(source => [source.key, source])),
}

test('a stack copies its sources side by side, one /tmp volume per helper, and keeps their order', async t => {
  const h = harness(t, rendezvous(PATHS.length))
  const clones: AttachForkVolumeClone[] = []
  const own = await cloneStackSources(forkVolumeIo(h.io), STACK, clones, signal())
  const helpers = h.calls.filter(isCloneHelper)
  assert.equal(helpers.length, PATHS.length)
  for (const argv of helpers) {
    const [, into = '', ...more] = flagValues(argv, '--mount')
    assert.ok(into.endsWith(',target=/tmp') && more.length === 0, into)
  }
  assert.deepEqual(
    [...own],
    FROZEN.map(({ key }, at) => [
      key,
      { kind: 'fork_copy', volume: clones[at]?.volume.volumeName },
    ]),
  )
})

test('a failed mount copy surfaces only after every sibling copy ended, as the typed clone failure', async t => {
  for (const failing of [['s0-srv-a'], ['s0-srv-a', 's0-srv-b']]) {
    const meet = rendezvous(PATHS.length)
    let ended = 0
    const h = harness(t, async argv => {
      await meet()
      const [source = ''] = flagValues(argv, '--mount')
      if (failing.some(volume => source.includes(`${volume},`))) throw new Error('disk full')
      await new Promise(resolve => setTimeout(resolve, 20))
      ended++
    })
    const clones: AttachForkVolumeClone[] = []
    await assert.rejects(
      cloneStackSources(forkVolumeIo(h.io), STACK, clones, signal()),
      (err: unknown) => err instanceof LabVolumeCloneError && /disk full/.test(err.message),
    )
    assert.equal(ended, PATHS.length - failing.length, 'no copy still runs when the caller reaps')
    assert.equal(clones.length, PATHS.length, 'every volume is the caller to reap')
  }
})

test('several failures: a caller abort stays that abort, an unremoved helper is never hidden, a shared one is one', async () => {
  const caller = new AbortController()
  const gone = new Error('caller gone')
  caller.abort(gone)
  const rejected = (...errs: Error[]) => errs.map(err => Promise.reject(err))
  const other = new Error('cut off')
  await assert.rejects(settleForkSteps(rejected(gone, other), 'cow', caller.signal), gone)
  const unremoved = new AggregateError([gone, other], 'helper was not removed')
  await assert.rejects(
    settleForkSteps(rejected(gone, unremoved), 'cow', caller.signal),
    (err: unknown) => err instanceof AggregateError && err.errors.includes(unremoved),
  )
  // Two steps that waited for the one copy that failed.
  const live = new AbortController().signal
  await assert.rejects(settleForkSteps(rejected(other, other), 'cow', live), other)
})

async function frozenServers(h: ReturnType<typeof harness>) {
  return Promise.all(
    h.servers.map(async ({ container }, at) => {
      const live: PgLiveConnection = {
        ...{ engine: 'postgres', container, user: 'app', database: 'app' },
        auth: { kind: 'password_env', password: 'pw' },
      }
      const input = { live, networkNames: [NETWORK], fronts: () => [], signal: signal() }
      const spec = await inspectClonedServerSpec(PG_ADAPTER, h.io.live.exec, input)
      const volume = `kovo-lab-pgs0-00${at}`
      const digest = sha256OfParts([volume])
      return { spec, volume, layout: 'volume_root' as const, adapter: PG_ADAPTER, digest }
    }),
  )
}

test('cloned servers boot side by side, index-aligned, and are reaped by phase', async t => {
  const h = harness(t, rendezvous(2))
  const servers = await frozenServers(h)
  const ledger: ForkLedger = { runId: RUN, created: [] }
  const resolver = { kind: 'engine_internal' } as const
  const input = {
    runId: RUN,
    servers,
    peers: [],
    resolver,
    ...noSiblings(NETWORK),
    readyTimeoutMs: 3_000,
  }
  const isolation = await startForkIsolation(h.io, { ...input, signal: signal() }, ledger)
  assert.deepEqual(
    isolation.clones.map(c => c.live.container),
    h.servers.map(s => s.container),
  )
  let closedAt = -1
  const close = async () => void (closedAt = h.calls.length)
  // Oldest in the ledger, yet closed first: the order is the phase's, not the ledger's.
  ledger.created.unshift({ kind: 'host_stream', close })
  const before = h.calls.length
  await stopForkIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
  assert.equal(closedAt, before)
  const removed = h.calls
    .slice(before)
    .filter(a => a[1] === 'rm')
    .map(a => a[0])
  assert.deepEqual(removed, ['container', 'container', 'volume', 'volume', 'network'])
})

test('one failed server clone leaves no sibling still booting, and everything is reaped', async t => {
  const meet = rendezvous(2)
  const h = harness(t, async argv => {
    await meet()
    if (flagValues(argv, '--mount')[0]?.includes('pgs0-000')) throw new Error('disk full')
    await new Promise(resolve => setTimeout(resolve, 20))
  })
  const servers = await frozenServers(h)
  const ledger: ForkLedger = { runId: RUN, created: [] }
  const resolver = { kind: 'engine_internal' } as const
  const input = {
    runId: RUN,
    servers,
    peers: [],
    resolver,
    ...noSiblings(NETWORK),
    readyTimeoutMs: 3_000,
  }
  await assert.rejects(
    startForkIsolation(h.io, { ...input, signal: signal() }, ledger),
    LabVolumeCloneError,
  )
  assert.equal(h.engine.clones.length, 1, 'the sibling finished its boot first')
  await stopForkIsolation(h.io, ledger)
  assert.deepEqual([...h.engine.removedVolumes].sort(), [...h.engine.volumes].sort())
  assert.deepEqual(h.engine.removedNetworks, h.engine.networks)
})
