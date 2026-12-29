/**
 * Which live mounts a fork shares (hermetic, scripted engine CLI edge, the real `S_0` split, copy and clone): exactly the named
 * volumes the primary holds read-only that nothing on the engine can write. The clone helper runs as the unprivileged
 * fork user, so here the engine fails every copy of a secrets volume (`0711` dir, `0400` files) with `EACCES`.
 *
 * - Writer-free read-only volume: mounted as is, `readonly`, with no `cp` helper and no clone volume.
 * - Any writer (running or stopped, or the primary itself), a host bind, a bind-backed volume, or a writable volume:
 *   cloned, and a clone that fails is the typed refusal, never a share.
 * - Writer metadata the engine omits or cannot answer (`ps`, `inspect`, a mount without `RW`, `volume inspect`): cloned.
 * Both launch paths mount the result: `lab-fork-unified-isolation-leak5-leak6.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type {
  AttachForkVolumeClone,
  AttachMount,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { freezeAndCloneMounts } from './helpers/fork-app-mounts.ts'
import { LabVolumeCloneError } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const PRIMARY = { name: 'app-a-web-1', id: idOf('app-a-web-1') }
const VOLUME = 'app-a_secrets'
const TARGET = '/run/keys'
const SECRETS: AttachMount = { kind: 'volume', name: VOLUME, target: TARGET, readOnly: true }
const SHARED = `type=volume,source=${VOLUME},target=${TARGET},readonly`

interface EngineOptions {
  /** Another container's engine-reported mount of the volume. */
  readonly other?: Record<string, unknown>
  readonly otherState?: 'running' | 'stopped'
  readonly volumeDoc?: Record<string, unknown>
  /** Whether the unprivileged `cp` helper may read its source (default: it may). */
  readonly copy?: 'eacces'
  /** The engine query that fails. */
  readonly fails?: (argv: readonly string[]) => boolean
}

function harness(t: TestContext, opts: EngineOptions) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kp31-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  t.mock.method(console, 'warn', () => undefined)
  const other =
    opts.other === undefined
      ? []
      : [{ container: 'app-a-vault-1', aliases: [], mounts: [opts.other] }]
  const stopped = opts.otherState === 'stopped'
  const engine = pgForkEngine({
    network: 'app-a_default',
    servers: [],
    others: stopped ? [] : other,
    stopped: stopped ? other : [],
    volumes: opts.volumeDoc === undefined ? {} : { [VOLUME]: opts.volumeDoc },
  })
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    assertSandboxRuleArgv(args, 'lab')
    calls.push([...args])
    if (opts.fails?.(args)) throw new Error('Cannot connect to the Docker daemon')
    if (args[0] === 'run' && opts.copy === 'eacces')
      throw new Error("cp: cannot open '/kovo-baseline/db.key' for reading: Permission denied")
    const answered = engine.answer(args)
    if (answered === undefined) throw new Error(`unanswered: ${args.join(' ')}`)
    return answered
  }
  const io = {
    docker,
    exec: { run: (argv: readonly string[]) => docker([...argv]), readSession: HERMETIC_READS },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  }
  const held: AttachForkVolumeClone[] = []
  const clones: AttachForkVolumeClone[] = []
  const resolve = (mounts: readonly AttachMount[]) =>
    freezeAndCloneMounts(
      io,
      {
        ...{ runId: 'run-p31', primary: PRIMARY, mounts },
        ...{ forkUser: '1000:1000', imageName: 'kovo-relay:local' },
        primaryUser: { kind: 'non_root', user: '1000:1000' },
        mountCache: new LabForkMountCache(),
      },
      { held, clones },
      AbortSignal.timeout(4_000),
    )
  /** The live source each `cp` helper mounted. */
  const copied = (): (string | undefined)[] =>
    calls.filter(a => a[0] === 'run').map(a => flagValues(a, '--mount')[0])
  return { resolve, held, clones, copied }
}

/** `live` launched as its own fresh clone, copied from `source` and mounted with the primary's access. */
async function assertCloned(
  t: TestContext,
  opts: EngineOptions,
  live: AttachMount,
  why: string,
): Promise<void> {
  const source =
    live.kind === 'volume' ? `volume,source=${live.name}` : `bind,source=${live.source}`
  const h = harness(t, opts)
  const own = await h.resolve([live])
  assert.equal(h.clones.length, 1, why)
  const value = `type=volume,source=${h.clones[0]?.volume.volumeName},target=${live.target},volume-subpath=kovo-clone`
  assert.deepEqual(own, [{ live, value: live.readOnly ? `${value},readonly` : value }], why)
  // The live mount is read once, by the freeze: the fork's clone is made of the frozen copy.
  const s0 = `type=volume,source=${h.held[0]?.volume.volumeName},volume-subpath=kovo-clone`
  assert.deepEqual(
    h.copied(),
    [`type=${source}`, s0].map(from => `${from},target=/kovo-baseline,readonly`),
    why,
  )
}

const held = (RW: boolean): Record<string, unknown> => ({
  ...{ Type: 'volume', Name: VOLUME, Destination: '/vault', RW },
})

test('(a) a read-only volume with no writer is mounted readonly as is: 0 copies, so 0711 / 0400 content never fails', async t => {
  for (const other of [undefined, held(false), { ...held(true), Name: 'app-a_other' }]) {
    const h = harness(t, { other, copy: 'eacces' })
    assert.deepEqual(await h.resolve([SECRETS]), [{ live: SECRETS, value: SHARED }])
    assert.deepEqual(h.copied(), [])
    assert.deepEqual(h.clones, [])
  }
})

test('(b) a read-only volume any other container can write, even a stopped one, is cloned or refused', async t => {
  for (const otherState of ['running', 'stopped'] as const) {
    const opts = { other: held(true), otherState }
    await assertCloned(t, opts, SECRETS, otherState)
    const h = harness(t, { ...opts, copy: 'eacces' })
    await assert.rejects(h.resolve([SECRETS]), LabVolumeCloneError, otherState)
  }
  // The primary writing the same volume through another mount is a writer too.
  const h = harness(t, {})
  await h.resolve([SECRETS, { ...SECRETS, target: '/srv/keys', readOnly: false }])
  assert.equal(h.clones.length, 2)
})

test('(c) a read-only host bind, or a volume backed by one, is cloned', async t => {
  const bind: AttachMount = { kind: 'bind', source: '/srv/keys', target: TARGET, readOnly: true }
  await assertCloned(t, {}, bind, 'bind')
  const Options = { type: 'none', o: 'bind', device: '/srv/keys' }
  const volumeDoc = { Name: VOLUME, Driver: 'local', Mountpoint: '/var/lib/v/_data', Options }
  await assertCloned(t, { volumeDoc }, SECRETS, 'bind-backed volume')
})

test('(d) a writable named volume is cloned', async t => {
  await assertCloned(t, {}, { ...SECRETS, readOnly: false }, 'writable')
})

test('(e) writer metadata the engine omits or cannot answer clones, never shares', async t => {
  const { RW: _omitted, ...noAccess } = held(false)
  await assertCloned(t, { other: noAccess }, SECRETS, 'a mount without RW')
  await assertCloned(t, { other: { Type: 'volume', RW: false } }, SECRETS, 'a mount without a name')
  const queries: Record<string, NonNullable<EngineOptions['fails']>> = {
    ps: a => a[0] === 'ps',
    inspect: a => a[0] === 'inspect',
    'volume inspect': a => a[0] === 'volume' && a[1] === 'inspect',
  }
  for (const [why, fails] of Object.entries(queries))
    await assertCloned(t, { other: held(false), fails }, SECRETS, why)
})
