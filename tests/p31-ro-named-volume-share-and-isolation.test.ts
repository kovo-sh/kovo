/**
 * Which live mounts a fork shares (hermetic, scripted engine CLI edge, the real stack closure, freeze and clone): exactly the
 * named volumes the primary holds read-only that nothing on the engine can write. The clone helper runs as the unprivileged
 * fork user, so here the engine fails every copy of a secrets volume (`0711` dir, `0400` files) with `EACCES`.
 *
 * - Writer-free read-only volume: mounted as is, `readonly`, with no `cp` helper and no clone volume.
 * - Any writer (running or stopped, or the primary itself), a host bind, a bind-backed volume, or a writable volume:
 *   cloned, and a clone that fails is the typed refusal, never a share.
 * - Writer metadata the engine omits or cannot answer (`ps`, `inspect`, a mount without `RW`, `volume inspect`): no fork.
 * Both launch paths mount the result: `lab-fork-unified-isolation-leak5-leak6.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type {
  AttachForkVolumeClone,
  AttachMount,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { EngineArgvExitError } from '../src/server/runtime/lab/engine-argv-exit-error.ts'
import { freezeAndCloneMounts, StackNotFrozen } from './helpers/fork-app-mounts.ts'
import { freezableEngine } from './helpers/whole-inspect.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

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

const isCopy = (argv: readonly string[]): boolean =>
  argv.some(arg => arg.startsWith('kovo-lab-volclone-'))

function harness(t: TestContext, opts: EngineOptions) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kp31-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  t.mock.method(console, 'warn', () => undefined)
  const other =
    opts.other === undefined
      ? []
      : [{ container: 'app-a-vault-1', aliases: [], mounts: [opts.other] }]
  const stopped = opts.otherState === 'stopped'
  /** The primary's mounts, as its engine reports them. */
  let mounted: readonly AttachMount[] = []
  const engine = pgForkEngine({
    network: 'app-a_default',
    servers: [],
    get primary() {
      const mountArgs = mounted.flatMap(({ target, readOnly, ...m }) => {
        const source = m.kind === 'volume' ? m.name : m.source
        return [
          '--mount',
          `type=${m.kind},source=${source},target=${target}${readOnly ? ',ro' : ''}`,
        ]
      })
      return { ...PRIMARY, mountArgs }
    },
    others: stopped ? [] : other,
    stopped: stopped ? other : [],
    volumes: opts.volumeDoc === undefined ? {} : { [VOLUME]: opts.volumeDoc },
  })
  const calls: string[][] = []
  const docker = freezableEngine(async args => {
    assertSandboxRuleArgv(args, 'lab')
    calls.push([...args])
    if (opts.fails?.(args)) throw new Error('Cannot connect to the Docker daemon')
    if (isCopy(args) && opts.copy === 'eacces') {
      const denied = "cp: cannot open '/kovo-baseline/db.key' for reading: Permission denied"
      throw new EngineArgvExitError(denied, 1, denied)
    }
    return engine.answer(args) ?? ''
  })
  const io = {
    docker,
    exec: {
      run: (argv: readonly string[]) => docker([...argv]),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  }
  const held: AttachForkVolumeClone[] = []
  const clones: AttachForkVolumeClone[] = []
  const resolve = (mounts: readonly AttachMount[]) => {
    mounted = mounts
    return freezeAndCloneMounts(
      io,
      {
        ...{ runId: 'run-p31', primary: PRIMARY, mounts },
        imageName: 'kovo-relay:local',
        primaryUser: { kind: 'non_root', user: '1000:1000' },
        mountCache: new LabForkMountCache(),
      },
      { held, clones },
      AbortSignal.timeout(4_000),
    )
  }
  /** The live source each `cp` helper mounted. */
  const copied = (): (string | undefined)[] =>
    calls.filter(isCopy).map(a => flagValues(a, '--mount')[0])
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
    await assert.rejects(h.resolve([SECRETS]), /sibling_multi_uid: .* may not read/, otherState)
    assert.deepEqual(h.clones, [])
  }
  // The primary writing the same volume through another mount is a writer too.
  const h = harness(t, {})
  const own = await h.resolve([SECRETS, { ...SECRETS, target: '/srv/keys', readOnly: false }])
  assert.equal(h.clones.length, 1, 'both places show the one copy')
  const copy = `type=volume,source=${h.clones[0]?.volume.volumeName}`
  assert.deepEqual(
    own.map(({ value }) => value),
    [
      `${copy},target=${TARGET},volume-subpath=kovo-clone,readonly`,
      `${copy},target=/srv/keys,volume-subpath=kovo-clone`,
    ],
  )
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

test('(e) writer metadata the engine omits or cannot answer makes no fork at all, and shares nothing', async t => {
  const { RW: _omitted, ...rest } = held(false)
  const refused = async (opts: EngineOptions, why: string) => {
    const h = harness(t, opts)
    await assert.rejects(
      h.resolve([SECRETS]),
      why === 'volume inspect' ? Error : StackNotFrozen,
      why,
    )
    assert.deepEqual([h.copied(), h.held, h.clones], [[], [], []], why)
  }
  await refused({ other: { ...rest, RW: null } }, 'a mount without RW')
  await refused({ other: { Type: 'volume', RW: false } }, 'a mount without a name')
  const queries: Record<string, NonNullable<EngineOptions['fails']>> = {
    ps: a => a[0] === 'ps',
    inspect: a => a[0] === 'inspect',
    'volume inspect': a => a[0] === 'volume' && a[1] === 'inspect',
  }
  for (const [why, fails] of Object.entries(queries))
    await refused({ other: held(false), fails }, why)
})
