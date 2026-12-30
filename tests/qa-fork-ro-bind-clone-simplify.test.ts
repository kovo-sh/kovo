/**
 * Fork mounts, one rule (hermetic, scripted engine CLI edge, real host inodes): a fork launches with its own clone of
 * every live mount something could write, so no admission ever scans a host tree or reads the env for sockets.
 *
 * - freezing and cloning the app mounts copies a read-only host bind (one holding a socket) into a labelled per-fork volume the fork
 *   mounts `readonly`; a read-only volume nothing writes is mounted as is
 *   (`p31-ro-named-volume-share-and-isolation.test.ts`); an engine-socket bind refuses the freeze, and is never mounted.
 * - `readmitIsolatedFork` re-inspects the primary: a stack recreated with its `:ro` mount turned `rw` (in place or under
 *   a new id), or whose primary is gone or unreadable, refuses the fork; an unchanged one holds.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { AttachForkVolumeClone } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { freezeAndCloneMounts, StackNotFrozen } from './helpers/fork-app-mounts.ts'
import { freezableEngine } from './helpers/whole-inspect.ts'
import * as hostPaths from '../src/server/runtime/lab/lab-fork-host-paths.ts'
import * as pgMounts from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import {
  admitIsolatedFork,
  readmitIsolatedFork,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { readableMountsOfArgs } from '../src/server/runtime/lab/lab-fork-mount-argv.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest } from './helpers/disposable.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEnginePrimary } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { hostForkIo, forkVolumeIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'

const RUN = 'run-ro-clone'
const NETWORK = 'app-a_default'
const PRIMARY = { name: 'app-a-web-1', id: idOf('app-a-web-1') }
const DRIFTED = { kind: 'unavailable', reason: 'fork_primary_drifted' } as const
const signal = (): AbortSignal => AbortSignal.timeout(4_000)

function scratch(t: TestContext): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kro-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The engine edge; `state.primary` is the live primary it answers now (null: `no such object`). */
function harness(t: TestContext, mountArgs: readonly string[]) {
  const state: { primary: PgForkEnginePrimary | null } = { primary: { ...PRIMARY, mountArgs } }
  const engine = pgForkEngine({
    network: NETWORK,
    servers: [],
    get primary() {
      return state.primary ?? undefined
    },
  })
  const calls: string[][] = []
  const docker = freezableEngine(async args => {
    assertSandboxRuleArgv(args, 'lab')
    calls.push([...args])
    return engine.answer(args) ?? ''
  })
  const supervisor = new ContainerSupervisor({
    docker,
    stateDir: scratch(t),
    ownerPid: process.pid,
  })
  const io = hostForkIo({
    docker,
    exec: {
      run: (argv: readonly string[]) => docker([...argv]),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    supervisor,
  })
  const input = {
    ...{ runId: RUN, primary: PRIMARY, servers: [], hostOwnedMounts: [] },
    primaryMounts: readableMountsOfArgs(mountArgs),
    siblings: new Set<string>(),
    externalBridgePeerIds: new Set<string>(),
    mountCache: new LabForkMountCache(),
  }
  return { state, engine, calls, io, input }
}

test('a read-only bind is cloned into a per-fork volume; a writer-free read-only volume is shared; both readonly', async t => {
  const dir = scratch(t)
  mkdirSync(join(dir, 'sub'))
  writeFileSync(join(dir, 'sub', 'app.conf'), 'x=1\n')
  await listenDisposableStream(fromTest(t), socket => socket.end(), {
    socketPath: join(dir, 'app.sock'),
  })
  const sources = [`type=bind,source=${dir}`, 'type=volume,source=app-a_assets']
  const targets = ['/srv/run', '/srv/assets']
  const mountArgs = sources.flatMap((s, at) => ['--mount', `${s},target=${targets[at]},readonly`])
  const h = harness(t, mountArgs)
  // The socket in the bind is no refusal: the fork never mounts the live tree.
  assert.deepEqual(await admitIsolatedFork(h.io, { ...h.input, signal: signal() }), {
    kind: 'admitted',
    peers: [],
  })
  const [held, clones]: AttachForkVolumeClone[][] = [[], []]
  const app = {
    ...{ runId: RUN, primary: PRIMARY, imageName: 'kovo-relay:local' },
    primaryUser: { kind: 'non_root', user: '1000:1000' },
  } as const
  const own = await freezeAndCloneMounts(
    forkVolumeIo(h.io),
    { ...app, mounts: h.input.primaryMounts, mountCache: h.input.mountCache },
    { held, clones },
    signal(),
  )
  const names = clones.map(c => c.volume.volumeName)
  assert.equal(names.length, 1)
  const [s0 = ''] = held.map(c => c.volume.volumeName)
  assert.deepEqual(h.engine.volumes, [s0, ...names])
  assert.deepEqual(
    own.map(o => o.value),
    [
      `type=volume,source=${names[0]},target=/srv/run,volume-subpath=kovo-clone,readonly`,
      'type=volume,source=app-a_assets,target=/srv/assets,readonly',
    ],
  )
  const helpers = h.calls.filter(a => a.some(arg => arg.startsWith('kovo-lab-volclone-')))
  assert.deepEqual(
    helpers.map(a => flagValues(a, '--mount')[0]),
    [`type=bind,source=${dir}`, `type=volume,source=${s0},volume-subpath=kovo-clone`].map(
      from => `${from},target=/kovo-baseline,readonly`,
    ),
  )
})

test('an engine-socket bind refuses the freeze: no helper ever mounts it', async t => {
  const sock = '/var/run/docker.sock'
  const h = harness(t, ['--mount', `type=bind,source=${sock},target=${sock},readonly`])
  const mounts = [{ kind: 'bind', source: sock, target: sock, readOnly: true }] as const
  const app = {
    ...{ runId: RUN, primary: PRIMARY, imageName: 'kovo-relay:local' },
    primaryUser: { kind: 'non_root', user: '1000:1000' },
  } as const
  await assert.rejects(
    freezeAndCloneMounts(
      forkVolumeIo(h.io),
      { ...app, mounts, mountCache: h.input.mountCache },
      { held: [], clones: [] },
      signal(),
    ),
    (err: unknown) => err instanceof StackNotFrozen && /container-engine socket/.test(err.message),
  )
  assert.ok(!h.calls.some(a => a[0] === 'run'))
})

test('re-admission re-inspects the primary: a recreate swapping :ro to rw, or a lost primary, refuses', async t => {
  const dir = scratch(t)
  const ro = `type=bind,source=${dir},target=/srv/conf,readonly`
  const rw = `type=bind,source=${dir},target=/srv/conf`
  const recreated = idOf('app-a-web-1-recreated')
  const MOVED = { kind: 'unavailable', reason: 'fork_mounts_unattested' } as const
  type Refusal = typeof DRIFTED | typeof MOVED
  // Only another container, or none, is a primary that drifted: one id never changes its mounts.
  const drifts: readonly (readonly [string, PgForkEnginePrimary | null, RegExp, Refusal])[] = [
    [
      'rw under the same id',
      { ...PRIMARY, mountArgs: ['--mount', rw] },
      /holds no read-only mount at \/srv\/conf/,
      MOVED,
    ],
    [
      'recreated under a new id',
      { ...PRIMARY, id: recreated, mountArgs: ['--mount', rw] },
      /stopped or was replaced/,
      DRIFTED,
    ],
    [
      'renamed mid-recreate',
      { ...PRIMARY, name: 'old_app-a-web-1', mountArgs: ['--mount', ro] },
      /replaced/,
      DRIFTED,
    ],
    ['mount dropped', { ...PRIMARY, mountArgs: [] }, /holds no read-only mount/, MOVED],
    ['gone', null, /stopped or was replaced/, DRIFTED],
  ]
  for (const [what, primary, detail, refusal] of drifts) {
    const h = harness(t, ['--mount', ro])
    const admission = await admitIsolatedFork(h.io, { ...h.input, signal: signal() })
    assert.ok(admission.kind === 'admitted', what)
    const readmit = () =>
      readmitIsolatedFork(h.io, { ...h.input, signal: signal() }, admission.peers)
    assert.deepEqual(await readmit(), { kind: 'admitted' }, 'an unchanged primary still holds')
    h.state.primary = primary
    const warned: string[] = []
    const warn = t.mock.method(console, 'warn', (line: string) => void warned.push(line))
    assert.deepEqual(bareRefusal(await readmit()), refusal, what)
    warn.mock.restore()
    assert.match(warned.join('\n'), detail, what)
  }
})

test('the socket scan and env wordlist are gone; host-path attestation stays', () => {
  for (const gone of ['unixSocketEnvPaths', 'attestSocketFree', 'unattestedHostMount'])
    assert.ok(!(gone in hostPaths) && !(gone in pgMounts), gone)
  assert.deepEqual(Object.keys(hostPaths).sort(), [
    'attestEngineLocality',
    'canonicalHostPath',
    'readForkMounts',
    'sourceKeyOfMount',
    'volumeSubpath',
  ])
})
