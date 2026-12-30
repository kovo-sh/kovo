/**
 * The engine-blind `S_0` freeze of live siblings (`lab-fork-opaque-sibling.ts`) on a real engine: a journaled writer is
 * copied as one instant, two runs never pause it at once, and an abort, a refusal or a SIGKILL never leaves it paused. The app's
 * own mounts are copied under the same pause, and a fork isolation starts from those copies.
 *
 * Gate: runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS the cases; unset, they are
 * named skips. The fast tier's per-case wall cap would kill a real freeze on a loaded host and leave its live sibling
 * paused; the landing Docker lane runs every tagged suite with the variable set. Every container is `--cap-drop ALL`,
 * `no-new-privileges`, on an `--internal` bridge or no network (SANDBOX-RULE).
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { EngineArgvExitError } from '../src/server/runtime/lab/container-engine-runner.ts'
import { LOCAL_CONTAINER_HOST } from '../src/server/runtime/lab/lab-container-processes.ts'
import {
  hostForkIo,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { startOpaqueSiblingClones } from '../src/server/runtime/lab/lab-fork-opaque-clone.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import {
  dropOpaqueS0,
  freezeOpaqueSiblings,
} from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import type {
  FreezeInput,
  FreezeIo,
  FreezeOutcome,
  OpaqueS0,
} from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import { isCloneSourceDenied } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { volumeReaderArgv } from '../src/server/runtime/lab/lab-volume-tar-stream.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  ContainerSupervisor,
  readLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { kovoOwned, strangerOwned } from './helpers/owner-labels.ts'

const execFileAsync = promisify(execFile)
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const IMAGE = 'node:24-bookworm-slim'
const srcUrl = (path: string): string =>
  new URL(`../src/server/runtime/${path}`, import.meta.url).href

const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await execFileAsync('docker', [...args], { signal, maxBuffer: 64 * 1024 * 1024 })).stdout

/** `raw`, failing as the lab's own engine runner does: with the exit status and stderr of the command. */
const engineCli: DockerRunner = async (args, signal) => {
  try {
    return await raw(args, signal)
  } catch (err) {
    const { code, stderr } = err as { readonly code?: unknown; readonly stderr?: string }
    if (typeof code !== 'number') throw err
    throw new EngineArgvExitError(`docker ${args[0]}: ${stderr}`, code, (stderr ?? '').trim())
  }
}

/** Docker contracts stay opt-in: unset, no engine is probed. Set, a missing daemon or image fails here. */
const skip = REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'
if (REQUIRE_DOCKER) await raw(['image', 'inspect', '--format', 'ok', IMAGE])

/** `SLOTS` fixed-width slot files rewritten in order with one counter, as fast as the disk takes them. */
const SLOTS = 200
const WRITER_JS = `
const fs = require('node:fs')
const fds = Array.from({ length: ${SLOTS} }, (_, i) => fs.openSync('/home/node/slot-' + i, 'w+'))
require('node:net').createServer(s => s.end('live')).listen(7777, '0.0.0.0')
if (process.env.ROOTFS_WRITE) fs.writeFileSync('/tmp/rootfs-state', process.env.ROOTFS_WRITE)
let n = 0
const round = () => {
  for (let k = 0; k < 50; k++) {
    n++
    for (const fd of fds) fs.writeSync(fd, String(n).padStart(12, '0'), 0)
  }
  setImmediate(round)
}
!process.env.BUSY ? fds.forEach(fd => fs.writeSync(fd, '000000000007', 0)) : round()
console.log('up')
`

/** Prints `argv[1]` reads of every slot of the volume at `/v`, in write order. */
const READ_SLOTS_JS = `
const fs = require('node:fs')
const read = () => Array.from({ length: ${SLOTS} }, (_, i) =>
  Number(fs.readFileSync('/v/slot-' + i, 'utf8')))
console.log(JSON.stringify(Array.from({ length: Number(process.argv[1]) }, read)))
`

/** One instant of the writer: some prefix of the slots holds round `n`, every later one still holds `n - 1`. */
function isOneInstant(slots: readonly number[]): boolean {
  const last = slots.at(-1) ?? Number.NaN
  const boundary = slots.findIndex(value => value === last)
  return (
    slots.length === SLOTS &&
    slots.slice(0, boundary).every(value => value === last + 1) &&
    slots.slice(boundary).every(value => value === last)
  )
}

/** An app with nothing to copy is neither read nor paused. */
const APP_USER = {
  user: '1000:1000',
  primaryUser: { kind: 'non_root', user: '1000:1000' },
} as const
const NO_APP_MOUNTS: FreezeInput['app'] = { id: 'f'.repeat(64), ...APP_USER, mounts: [] }

const HARDENED = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pull=never']

async function readSlots(source: string, times = 1): Promise<number[][]> {
  const mount = ['--mount', `type=volume,source=${source},target=/v,readonly`]
  const run = ['run', '--rm', ...HARDENED, '--network', 'none', '--user', '1000:1000', ...mount]
  return JSON.parse(
    await raw([...run, IMAGE, 'node', '-e', READ_SLOTS_JS, String(times)]),
  ) as number[][]
}

const isPaused = async (id: string): Promise<boolean> =>
  (await raw(['inspect', '--type', 'container', '--format', '{{.State.Paused}}', id])).trim() ===
  'true'

interface Rig {
  readonly stateDir: string
  readonly network: string
  readonly runId: string
  /** Every argv any run of this rig sent, in order. */
  readonly seen: string[][]
  /** Start a sibling of the target (never labelled as Kovo's); returns its full id. */
  sibling(over?: SiblingShape): Promise<{ readonly id: string; readonly volume: string }>
  io(intercept?: (args: string[], signal?: AbortSignal) => Promise<void> | void): FreezeIo
  input(ids: readonly [string, ...string[]], over?: Partial<FreezeInput>): FreezeInput
  /** Volumes and containers labelled for `runId`, and `kovo-lab-s0` images named in `seen`. */
  leftovers(runId?: string): Promise<string[]>
}

interface SiblingShape {
  readonly user?: string
  readonly volume?: string
  readonly flags?: readonly string[]
}

async function rig(t: TestContext): Promise<Rig> {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const stateDir = mkdtempSync(join(root, 'opaque-freeze-'))
  const tag = randomBytes(4).toString('hex')
  const runId = `run-opaque-${tag}`
  const network = `opaque-target-${tag}`
  const siblings: string[] = []
  const volumes = new Set<string>()
  const seen: string[][] = []
  await raw(['network', 'create', '--internal', ...strangerOwned, network])
  t.after(async () => {
    // Force-removing a paused container works; its volumes go after every container.
    if (siblings.length > 0) await raw(['rm', '--force', '--volumes', ...siblings])
    for (const volume of volumes) await raw(['volume', 'rm', '--force', volume])
    await raw(['network', 'rm', network])
    rmSync(stateDir, { recursive: true, force: true })
  })
  const labelled = (kind: string[], id: string) =>
    raw([...kind, '-q', '--filter', `label=dev.kovo.run=${id}`])
  return {
    ...{ stateDir, network, runId, seen },
    sibling: async ({ user = '1000:1000', volume, flags = [] } = {}) => {
      const name = `opaque-kv-${tag}-${siblings.length}`
      const data = volume ?? `opaque-data-${tag}-${siblings.length}`
      volumes.add(data)
      siblings.push(name)
      await raw(['volume', 'create', ...strangerOwned, data])
      const mount = ['--mount', `type=volume,source=${data},target=/home/node`]
      const where = ['--network', network, '--network-alias', 'app-a-kv', '--expose', '7777']
      const run = ['run', '--detach', ...strangerOwned, '--name', name, ...HARDENED, '--user', user]
      const id = (
        await raw([...run, ...where, ...mount, ...flags, IMAGE, 'node', '-e', WRITER_JS])
      ).trim()
      while (!(await raw(['logs', '--tail', '1', id])).includes('up'))
        assert.match(await raw(['inspect', '-f', '{{.State.Status}}', id]), /running/)
      return { id, volume: data }
    },
    io: (intercept = () => undefined) => {
      const docker: DockerRunner = async (args, signal) => {
        assertSandboxRuleArgv(args, 'lab')
        seen.push([...args])
        await intercept(args, signal)
        return engineCli(args, signal)
      }
      const supervisor = new ContainerSupervisor({ docker, stateDir, env: {} })
      const exec = {
        run: (argv: readonly string[], signal: AbortSignal) => docker([...argv], signal),
        readSession: HERMETIC_READS,
      }
      return { docker, exec, supervisor }
    },
    input: (ids, over = {}) => ({
      siblings: ids.map(containerId => ({ containerId, netnsOwner: { kind: 'own' } as const })),
      ...{ runId, networkName: network, helperImage: IMAGE },
      ...{ host: LOCAL_CONTAINER_HOST, mountCache: new LabForkMountCache() },
      ...{ app: NO_APP_MOUNTS, sentinel: undefined, signal: AbortSignal.timeout(60_000) },
      ...over,
    }),
    leftovers: async (id = runId) => {
      const images = seen.flatMap(args => (args[0] === 'commit' ? args.slice(-1) : []))
      const kept = await Promise.all(
        images.map(image => raw(['image', 'ls', '-q', image]).then(out => out.trim())),
      )
      const engine = [await labelled(['ps', '--all'], id), await labelled(['volume', 'ls'], id)]
      return [...engine.join('\n').split(/\s+/), ...kept].filter(Boolean)
    },
  }
}

function frozen(outcome: FreezeOutcome): OpaqueS0 {
  if (outcome.kind === 'refused') assert.fail(`refused ${outcome.reason}: ${outcome.detail}`)
  return outcome.s0
}

const isCopy = (args: readonly string[]): boolean =>
  args[0] === 'run' && args.some(arg => arg.startsWith('kovo-lab-volclone-'))

/** Refused as `reason`, with the sibling running and nothing of the run left. */
async function assertRefused(r: Rig, outcome: FreezeOutcome, reason: string, id: string) {
  assert.equal(outcome.kind === 'refused' ? outcome.reason : outcome.kind, reason)
  assert.equal(await isPaused(id), false)
  assert.deepEqual(await r.leftovers(), [])
  assert.equal(readLabRunRecord(r.stateDir, r.runId), null)
}

describe('opaque sibling freeze', { skip, concurrency: 4 }, () => {
  test('a live journaled writer is copied as one instant, where an unpaused copy is torn', async t => {
    const r = await rig(t)
    const { id, volume } = await r.sibling({
      flags: ['--env', 'BUSY=1', '--env', 'ROOTFS_WRITE=kept'],
    })
    const live = await readSlots(volume, 200)
    assert.ok(!live.every(isOneInstant), 'the check sees a torn live read')
    const claims: unknown[] = []
    const onClaim = (message: unknown) => claims.push(message)
    subscribe('lab.supervisor.paused_container_claim', onClaim)
    t.after(() => unsubscribe('lab.supervisor.paused_container_claim', onClaim))

    const io = r.io()
    for (let round = 0; round < 5; round++) {
      const s0 = frozen(await freezeOpaqueSiblings(io, r.input([id])))
      assert.equal(await isPaused(id), false)
      const [sibling] = s0.siblings
      const source = `${sibling?.mounts[0]?.volume},volume-subpath=kovo-clone`
      assert.ok((await readSlots(source)).every(isOneInstant), 'torn S_0')
      assert.ok(s0.pausedMs > 0)
      await dropOpaqueS0(io, r.runId, s0.held)
    }
    assert.equal(claims.filter(c => (c as { runId: string }).runId === r.runId).length, 5)
    // Hashing is Phase B: nothing but the copy, the commit and the ownership audit ran under the pause.
    const verbs = r.seen.map(args => (args.includes('-e') ? 'node' : (args[0] ?? '')))
    assert.ok(verbs.lastIndexOf('node') > verbs.lastIndexOf('unpause'))
    assert.ok(verbs.lastIndexOf('commit') < verbs.lastIndexOf('unpause'))
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)
  })

  test('clones answer the live name from their own copy, and the digest names the state', async t => {
    const r = await rig(t)
    const { id } = await r.sibling({ flags: ['--env', 'ROOTFS_WRITE=kept'] })
    const io = r.io()
    const s0 = frozen(await freezeOpaqueSiblings(io, r.input([id])))
    const again = frozen(await freezeOpaqueSiblings(io, r.input([id])))
    assert.match(s0.digest, /^[0-9a-f]{64}$/)
    assert.equal(s0.siblings[0]?.user, '1000:1000')
    assert.match(s0.siblings[0]?.image ?? '', /^kovo-lab-s0:/, 'the changed rootfs was committed')
    assert.deepEqual(s0.siblings[0]?.readiness, { kind: 'tcp_ports', ports: [7777] })
    await dropOpaqueS0(io, r.runId, again.held)

    const forkNetwork = `${r.network}-fork`
    await raw(['network', 'create', '--internal', ...kovoOwned, forkNetwork])
    t.after(() => raw(['network', 'rm', forkNetwork]))
    const ledger: ForkLedger = { runId: r.runId, created: [] }
    const start = {
      ...{ siblings: s0.siblings, network: forkNetwork, helperImage: IMAGE, env: {} },
      readyTimeoutMs: 30_000,
    }
    const signal = AbortSignal.timeout(60_000)
    const started = await startOpaqueSiblingClones(hostForkIo(io), { ...start, signal }, ledger)
    const [clone] = started.clones
    assert.ok(clone)
    const inClone = (script: string) => raw(['exec', clone.container, 'node', '-e', script])
    assert.equal(
      await inClone("process.stdout.write(require('fs').readFileSync('/tmp/rootfs-state'))"),
      'kept',
    )
    await inClone("require('fs').writeFileSync('/home/node/slot-0', 'fork write')")
    const live = ['exec', id, 'cat', '/home/node/slot-0']
    assert.equal(await raw(live), '000000000007')
    const dial = `require('net').connect(7777,'app-a-kv').on('data',d=>process.stdout.write(d))`
    const dialer = ['run', '--rm', ...HARDENED, '--network', forkNetwork, '--user', '1000:1000']
    assert.equal(await raw([...dialer, IMAGE, 'node', '-e', dial]), 'live')
    await stopForkIsolation(hostForkIo(io), ledger)
    await dropOpaqueS0(io, r.runId, s0.held)

    await raw(['exec', id, 'sh', '-c', 'printf 8 > /home/node/slot-3'])
    const changed = frozen(await freezeOpaqueSiblings(io, r.input([id])))
    assert.notEqual(changed.digest, s0.digest)
    await dropOpaqueS0(io, r.runId, changed.held)
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)
  })

  test('the app stands still with its sibling, and a fork isolation starts from both copies', async t => {
    const r = await rig(t)
    const busy = { flags: ['--env', 'BUSY=1'] }
    const [app, sibling] = [await r.sibling(busy), await r.sibling(busy)]
    let pausedTogether = false
    const io = r.io(async args => {
      if (isCopy(args) && args.some(arg => arg.includes(app.volume)))
        pausedTogether = (await isPaused(app.id)) && (await isPaused(sibling.id))
    })
    const mount = {
      kind: 'volume',
      name: app.volume,
      target: '/home/node',
      readOnly: false,
    } as const
    const input = r.input([sibling.id], {
      app: { id: app.id, ...APP_USER, mounts: [mount] },
    })
    const s0 = frozen(await freezeOpaqueSiblings(io, input))
    assert.ok(pausedTogether, 'both were paused while the app mount was copied')
    assert.deepEqual([await isPaused(app.id), await isPaused(sibling.id)], [false, false])
    const [copied] = s0.appMounts
    assert.deepEqual(copied?.live, mount)
    const kept = `${copied?.volume},volume-subpath=kovo-clone`
    const before = await readSlots(kept)
    assert.ok(before.every(isOneInstant), 'torn app mount')

    const ledger: ForkLedger = { runId: r.runId, created: [] }
    const forkIo = hostForkIo(io)
    const isolation = await startForkIsolation(
      forkIo,
      {
        ...{ runId: r.runId, servers: [], siblings: s0.siblings, helperImage: IMAGE, env: {} },
        ...{ peers: [], resolver: { kind: 'engine_internal' }, readyTimeoutMs: 30_000 },
        signal: AbortSignal.timeout(60_000),
      },
      ledger,
    )
    const dial = `require('net').connect(7777,'app-a-kv').on('data',d=>process.stdout.write(d))`
    const dialer = ['run', '--rm', ...HARDENED, '--network', isolation.network]
    assert.equal(await raw([...dialer, '--user', '1000:1000', IMAGE, 'node', '-e', dial]), 'live')
    assert.deepEqual(
      isolation.siblings.map(({ live }) => live.id),
      [sibling.id],
    )
    await stopForkIsolation(forkIo, ledger)
    assert.deepEqual(ledger.created, [])
    assert.deepEqual(await readSlots(kept), before, 'no live write and no fork reached S_0')
    await dropOpaqueS0(io, r.runId, s0.held)
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)
  })

  test('siblings sharing a volume are one instant and share one copy', async t => {
    const r = await rig(t)
    const a = await r.sibling()
    const b = await r.sibling({ volume: a.volume })
    const alone = await freezeOpaqueSiblings(r.io(), r.input([a.id]))
    await assertRefused(r, alone, 'sibling_volume_writer_unquiesced', a.id)
    const io = r.io()
    const s0 = frozen(await freezeOpaqueSiblings(io, r.input([a.id, b.id])))
    assert.equal(s0.held.volumes.length, 1)
    await dropOpaqueS0(io, r.runId, s0.held)
  })

  test("a running container sharing the sibling's volumes blocks the freeze only when it can write", async t => {
    const r = await rig(t)
    const sibling = await r.sibling()
    /** A sleeper shaped as the SQLite helper is, over `sibling`'s volumes in `mode`. */
    const sharing = async (mode: '' | ':ro') => {
      const run = ['run', '--detach', '--rm', ...strangerOwned, ...HARDENED, '--network', 'none']
      const from = ['--read-only', '--user', '1000:1000', '--volumes-from', `${sibling.id}${mode}`]
      const id = await raw([...run, ...from, IMAGE, 'sleep', '300'])
      return { [Symbol.asyncDispose]: async () => void (await raw(['rm', '--force', id.trim()])) }
    }
    {
      await using _writer = await sharing('')
      const outcome = await freezeOpaqueSiblings(r.io(), r.input([sibling.id]))
      await assertRefused(r, outcome, 'sibling_volume_writer_unquiesced', sibling.id)
    }
    await using _reader = await sharing(':ro')
    const io = r.io()
    const s0 = frozen(await freezeOpaqueSiblings(io, r.input([sibling.id])))
    await dropOpaqueS0(io, r.runId, s0.held)
  })

  test('a read-only host file and directory are frozen, and mounted read-only on the clones', async t => {
    const r = await rig(t)
    const [entry, canary] = [join(r.stateDir, 'entry.sh'), join(r.stateDir, 'canary')]
    writeFileSync(entry, '#!/bin/sh\necho frozen\n', { mode: 0o755 })
    mkdirSync(join(canary, 'nested'), { recursive: true })
    writeFileSync(join(canary, 'nested', 'seed'), 'frozen')
    const file = ['--volume', `${entry}:/harness/entry.sh:ro`]
    const flags = [...file, '--volume', `${canary}:/kovo-canary:ro`]
    const [a, b] = [await r.sibling({ flags }), await r.sibling({ flags: file })]
    const io = r.io()
    const input = r.input([a.id, b.id])
    await using cleanup = new AsyncDisposableStack()
    const s0 = frozen(await freezeOpaqueSiblings(io, input))
    cleanup.defer(() => dropOpaqueS0(io, r.runId, s0.held))
    assert.equal(s0.held.volumes.length, 4, 'two data volumes, one shared file, one directory')
    const mountsOf = (id: string) => s0.siblings.find(({ live }) => live.id === id)?.mounts ?? []
    const copyAt = (id: string, target: string) => {
      const mount = mountsOf(id).find(m => m.target === target)
      assert.equal(mount?.readOnly, true)
      return mount.volume
    }
    assert.equal(copyAt(a.id, '/harness/entry.sh'), copyAt(b.id, '/harness/entry.sh'))

    // What the host writes later reaches neither S_0 nor a clone of it, but another freeze sees it.
    writeFileSync(entry, '#!/bin/sh\necho later\n')
    const changedFile = frozen(await freezeOpaqueSiblings(io, input))
    await dropOpaqueS0(io, r.runId, changedFile.held)
    writeFileSync(join(canary, 'nested', 'seed'), 'later')
    const changedBoth = frozen(await freezeOpaqueSiblings(io, input))
    await dropOpaqueS0(io, r.runId, changedBoth.held)
    const digests = [s0.digest, changedFile.digest, changedBoth.digest]
    assert.equal(new Set(digests).size, 3, 'the digest names the file and the directory')

    const forkNetwork = `${r.network}-fork`
    await raw(['network', 'create', '--internal', ...kovoOwned, forkNetwork])
    cleanup.defer(async () => void (await raw(['network', 'rm', forkNetwork])))
    const ledger: ForkLedger = { runId: r.runId, created: [] }
    cleanup.defer(() => stopForkIsolation(hostForkIo(io), ledger))
    const start = { siblings: s0.siblings, network: forkNetwork, helperImage: IMAGE, env: {} }
    const signal = AbortSignal.timeout(60_000)
    const bounds = { readyTimeoutMs: 30_000, signal }
    const { clones } = await startOpaqueSiblingClones(
      hostForkIo(io),
      { ...start, ...bounds },
      ledger,
    )
    const inClone = async (id: string, script: string) => {
      const clone = clones.find(({ live }) => live.id === id)
      assert.ok(clone)
      return (await raw(['exec', clone.container, 'sh', '-c', script])).trim()
    }
    for (const { id } of [a, b]) {
      assert.equal(await inClone(id, '/harness/entry.sh'), 'frozen')
      await assert.rejects(inClone(id, 'echo x >> /harness/entry.sh'), /Read-only file system/)
    }
    assert.equal(await inClone(a.id, 'cat /kovo-canary/nested/seed'), 'frozen')
    for (const path of ['/kovo-canary/new', '/kovo-canary/nested/seed'])
      await assert.rejects(inClone(a.id, `echo x > ${path}`), /Read-only file system/)
    await cleanup.disposeAsync()
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)
  })

  test('the tar stream a VM snapshot takes of a frozen read-only file or directory mounts the same', async t => {
    const r = await rig(t)
    const [entry, canary] = [join(r.stateDir, 'entry.sh'), join(r.stateDir, 'canary')]
    writeFileSync(entry, '#!/bin/sh\necho frozen\n', { mode: 0o755 })
    mkdirSync(canary)
    writeFileSync(join(canary, 'seed'), 'frozen')
    const flags = ['--volume', `${entry}:/entry.sh:ro`, '--volume', `${canary}:/kovo-canary:ro`]
    const { id } = await r.sibling({ flags })
    const io = r.io()
    await using cleanup = new AsyncDisposableStack()
    const s0 = frozen(await freezeOpaqueSiblings(io, r.input([id])))
    cleanup.defer(() => dropOpaqueS0(io, r.runId, s0.held))
    const reads = { '/entry.sh': '/entry.sh', '/kovo-canary': 'cat /kovo-canary/seed' }
    const helper = ['run', '--rm', ...HARDENED, '--network', 'none', '--user', '1000:1000']
    for (const [target, read] of Object.entries(reads)) {
      const from = s0.siblings[0]?.mounts.find(mount => mount.target === target)
      assert.equal(from?.readOnly, true)
      const guest = `opaque-guest-${randomBytes(4).toString('hex')}`
      cleanup.defer(async () => void (await raw(['volume', 'rm', '--force', guest])))
      await raw(['volume', 'create', ...kovoOwned, guest])
      const reader = volumeReaderArgv(
        { volume: from.volume, mountedAt: '/kovo-from', entry: 'kovo-clone' },
        { image: IMAGE, name: `${guest}-reader`, labels: [] },
      )
      assertSandboxRuleArgv(reader, 'lab')
      const { stdout } = await execFileAsync('docker', reader, { encoding: 'buffer' })
      const into = ['--interactive', '--mount', `type=volume,source=${guest},target=/tmp`]
      const unpack = ['sh', '-c', 'tar -C /tmp --no-same-owner -xf - && cat > /dev/null']
      const writer = execFileAsync('docker', [...helper, ...into, IMAGE, ...unpack])
      writer.child.stdin?.end(stdout)
      await writer
      const mount = `type=volume,source=${guest},target=${target},volume-subpath=kovo-clone,readonly`
      const inGuest = (script: string) =>
        raw([...helper, '--mount', mount, IMAGE, 'sh', '-c', script])
      assert.equal((await inGuest(read)).trim(), 'frozen')
      const write = target === '/entry.sh' ? 'echo x >> /entry.sh' : 'echo x > /kovo-canary/seed'
      await assert.rejects(inGuest(write), /Read-only file system/)
    }
  })

  test('two runs freezing one sibling take turns: neither resumes it under the other', async t => {
    const r = await rig(t)
    const { id } = await r.sibling({ flags: ['--env', 'BUSY=1'] })
    const runs = [r.runId, `${r.runId}-b`]
    const outcomes = await Promise.all(
      runs.map(async runId => {
        const io = r.io()
        const s0 = frozen(await freezeOpaqueSiblings(io, r.input([id], { runId })))
        const [mount] = s0.siblings[0]?.mounts ?? []
        const slots = await readSlots(`${mount?.volume},volume-subpath=kovo-clone`)
        await dropOpaqueS0(io, runId, s0.held)
        return slots.every(isOneInstant)
      }),
    )
    assert.deepEqual(outcomes, [true, true])
    const turns = r.seen
      .map(([verb]) => verb)
      .filter(verb => verb === 'pause' || verb === 'unpause')
    assert.deepEqual(turns, ['pause', 'unpause', 'pause', 'unpause'])
  })

  test('an abort in the middle of the copy still resumes the sibling and removes the copy', async t => {
    const r = await rig(t)
    const { id } = await r.sibling()
    const abort = new AbortController()
    const reason = new Error('run stopped')
    let pausedAtAbort = false
    const io = r.io(async args => {
      if (!isCopy(args)) return
      pausedAtAbort = await isPaused(id)
      setTimeout(() => abort.abort(reason), 50)
    })
    const input = r.input([id], { signal: abort.signal })
    await assert.rejects(freezeOpaqueSiblings(io, input), () => abort.signal.aborted)
    assert.ok(pausedAtAbort)
    assert.equal(await isPaused(id), false)
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)
  })

  test('a SIGKILL in the middle of the copy: recovery resumes the sibling and reaps the image', async t => {
    const r = await rig(t)
    const { id } = await r.sibling({ flags: ['--env', 'ROOTFS_WRITE=kept'] })
    const script = join(r.stateDir, 'freezer.mts')
    const helper = new URL('./helpers/hermetic-db-reads.ts', import.meta.url).href
    writeFileSync(
      script,
      `import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { LOCAL_CONTAINER_HOST } from ${JSON.stringify(srcUrl('lab/lab-container-processes.ts'))}
import { LabForkMountCache } from ${JSON.stringify(srcUrl('lab/lab-fork-mount-cache.ts'))}
import { freezeOpaqueSiblings } from ${JSON.stringify(srcUrl('lab/lab-fork-opaque-sibling.ts'))}
import { ContainerSupervisor } from ${JSON.stringify(srcUrl('sandbox/container-supervisor.ts'))}
import { HERMETIC_READS } from ${JSON.stringify(helper)}
const run = promisify(execFile)
const docker = async (args) => {
  if (args.some(arg => arg.startsWith('kovo-lab-volclone-'))) await new Promise(() => {})
  const { stdout } = await run('docker', args, { maxBuffer: Infinity })
  if (args[0] === 'commit') console.log(args.at(-1))
  return stdout
}
setInterval(() => {}, 1000)
await freezeOpaqueSiblings(
  {
    docker,
    exec: { run: argv => docker([...argv]), readSession: HERMETIC_READS },
    supervisor: new ContainerSupervisor({ docker, stateDir: ${JSON.stringify(r.stateDir)}, env: {} }),
  },
  {
    ...${JSON.stringify({ runId: r.runId, siblings: [{ containerId: id, netnsOwner: { kind: 'own' } }], networkName: r.network, helperImage: IMAGE })},
    app: ${JSON.stringify(NO_APP_MOUNTS)},
    sentinel: undefined,
    host: LOCAL_CONTAINER_HOST,
    mountCache: new LabForkMountCache(),
    signal: new AbortController().signal,
  },
)
`,
    )
    await using teardown = new AsyncDisposableStack()
    const stdio = ['ignore', 'pipe', 'inherit'] as const
    const { child } = spawnDisposable(teardown, process.execPath, [script], { stdio: [...stdio] })
    const closed = once(child, 'close')
    assert.ok(child.stdout)
    const committed = await Promise.race([once(child.stdout, 'data'), closed])
    const image = String(committed[0]).trim()
    assert.match(image, /^kovo-lab-s0:/)
    child.kill('SIGKILL')
    await closed

    assert.equal(await isPaused(id), true, 'the crash left the live sibling frozen')
    const record = readLabRunRecord(r.stateDir, r.runId)
    assert.deepEqual(record?.pausedContainers, [id])
    assert.deepEqual(record?.images, [image])

    // The host-wide label scan of a real recovery would reach other tests' labs: only this run's record is swept here.
    const scoped: DockerRunner = async (args, signal) =>
      args.includes('label=dev.kovo.lab=1') ? '' : raw(args, signal)
    const recovering = new ContainerSupervisor({ docker: scoped, stateDir: r.stateDir, env: {} })
    const results = await recovering.recoverAll()
    assert.deepEqual(
      results.map(({ runId, residual }) => ({ runId, residual })),
      [{ runId: r.runId, residual: null }],
    )
    assert.equal(await isPaused(id), false)
    assert.equal((await raw(['image', 'ls', '-q', image])).trim(), '')
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)

    // The dead process's lock died with it.
    const io = r.io()
    const s0 = frozen(await freezeOpaqueSiblings(io, r.input([id])))
    await dropOpaqueS0(io, r.runId, s0.held)
  })

  test('something else unpausing the sibling under the copy refuses it: s0_quiesce_broken', async t => {
    const r = await rig(t)
    const { id } = await r.sibling()
    const io = r.io(async args => {
      if (isCopy(args)) await raw(['unpause', id])
    })
    const outcome = await freezeOpaqueSiblings(io, r.input([id]))
    await assertRefused(r, outcome, 's0_quiesce_broken', id)
  })

  test('a sibling somebody already paused is refused, and stays paused', async t => {
    const r = await rig(t)
    const { id } = await r.sibling()
    await raw(['pause', id])
    const outcome = await freezeOpaqueSiblings(r.io(), r.input([id]))
    assert.equal(outcome.kind === 'refused' && outcome.reason, 's0_quiesce_broken')
    assert.equal(await isPaused(id), true)
    assert.ok(!r.seen.some(([verb]) => verb === 'unpause'))
  })

  test('siblings no unprivileged clone or container pause covers are refused before any pause', async t => {
    const r = await rig(t)
    const root = await r.sibling({ user: '0:0', flags: ['--cap-add', 'DAC_OVERRIDE'] })
    const asRoot = await freezeOpaqueSiblings(r.io(), r.input([root.id]))
    await assertRefused(r, asRoot, 'sibling_runs_as_root', root.id)

    const bound = await r.sibling({ flags: ['--volume', `${r.stateDir}:/etc/app-a`] })
    const withBind = await freezeOpaqueSiblings(r.io(), r.input([bound.id]))
    await assertRefused(r, withBind, 'sibling_host_bind_unquiesced', bound.id)

    // Read-only binds are copied, but one writable bind among them still refuses the sibling.
    const readOnly = ['--volume', `${r.stateDir}:/canary:ro`]
    const mixed = await r.sibling({ flags: [...readOnly, '--volume', `${r.stateDir}:/state:rw`] })
    const withBoth = await freezeOpaqueSiblings(r.io(), r.input([mixed.id]))
    await assertRefused(r, withBoth, 'sibling_host_bind_unquiesced', mixed.id)
    assert.match(
      withBoth.kind === 'refused' ? withBoth.detail : '',
      /binds a host path at \/state,/,
    )

    // An engine socket is no file to copy, read-only or not.
    const withSocket = join(r.stateDir, 'engine.sock')
    writeFileSync(withSocket, '')
    const socket = await r.sibling({ flags: ['--volume', `${withSocket}:/engine.sock:ro`] })
    const withEngine = await freezeOpaqueSiblings(r.io(), r.input([socket.id]))
    await assertRefused(r, withEngine, 'sibling_host_bind_unquiesced', socket.id)
    assert.match(withEngine.kind === 'refused' ? withEngine.detail : '', /container-engine socket/)

    const plain = await r.sibling()
    const host = {
      ...LOCAL_CONTAINER_HOST,
      resolveCgroup: async (_docker: unknown, container: string) => ({
        ...({ kind: 'unmapped', reason: 'cgroup_v1_or_hybrid' } as const),
        ...{ container, detail: 'pid 7 is not in a single unified cgroup-v2 hierarchy' },
      }),
    }
    const onV1 = await freezeOpaqueSiblings(r.io(), r.input([plain.id], { host }))
    await assertRefused(r, onV1, 's0_quiesce_unsupported', plain.id)
    assert.ok(!r.seen.some(([verb]) => verb === 'pause'))
  })

  test("a volume holding another user's entry is refused; a healthcheck exec as root is not", async t => {
    const r = await rig(t)
    const { id, volume } = await r.sibling()
    // An engine `exec` shares the cgroup but is no process of the sibling's own.
    await raw(['exec', '--detach', '--user', '0:0', id, 'sleep', '30'])
    const io = r.io()
    const s0 = frozen(await freezeOpaqueSiblings(io, r.input([id])))
    await dropOpaqueS0(io, r.runId, s0.held)

    const asRoot = ['run', '--rm', ...HARDENED, '--cap-add', 'DAC_OVERRIDE', '--user', '0:0']
    const mount = ['--network', 'none', '--mount', `type=volume,source=${volume},target=/v`]
    await raw([...asRoot, ...mount, IMAGE, 'touch', '/v/root-owned'])
    const outcome = await freezeOpaqueSiblings(r.io(), r.input([id]))
    await assertRefused(r, outcome, 'sibling_multi_uid', id)
    assert.match(outcome.kind === 'refused' ? outcome.detail : '', /uid 0 owns \/root-owned/)
  })

  test("a read-only volume holding another user's 0600 file is frozen and readable; a host file is not", async t => {
    const r = await rig(t)
    const seed = `${r.network}-init`
    // A finished init container of another uid; the image's sticky `/tmp` seeds the volume, so that uid may write it.
    await raw(['volume', 'create', ...strangerOwned, seed])
    const init = [
      'run',
      ...strangerOwned,
      '--name',
      seed,
      ...HARDENED,
      '--network',
      'none',
      '--user',
      '1654:1654',
    ]
    t.after(async () => {
      await raw(['rm', '--force', seed])
      await raw(['volume', 'rm', '--force', seed])
    })
    const write = 'umask 077; mkdir /tmp/keys; printf secret > /tmp/keys/key; printf top > /tmp/top'
    const into = ['--mount', `type=volume,source=${seed},target=/tmp`]
    await raw([...init, ...into, IMAGE, 'sh', '-c', write])
    const { id } = await r.sibling({
      flags: ['--mount', `type=volume,source=${seed},target=/keys,readonly`],
    })
    await assert.rejects(raw(['exec', id, 'cat', '/keys/top']), /Permission denied/)

    const io = r.io()
    await using cleanup = new AsyncDisposableStack()
    const s0 = frozen(await freezeOpaqueSiblings(io, r.input([id])))
    cleanup.defer(() => dropOpaqueS0(io, r.runId, s0.held))
    assert.equal(await isPaused(id), false)
    const forkNetwork = `${r.network}-fork`
    await raw(['network', 'create', '--internal', ...kovoOwned, forkNetwork])
    cleanup.defer(async () => void (await raw(['network', 'rm', forkNetwork])))
    const ledger: ForkLedger = { runId: r.runId, created: [] }
    cleanup.defer(() => stopForkIsolation(hostForkIo(io), ledger))
    const start = { siblings: s0.siblings, network: forkNetwork, helperImage: IMAGE, env: {} }
    const bounds = { readyTimeoutMs: 30_000, signal: AbortSignal.timeout(60_000) }
    const started = await startOpaqueSiblingClones(hostForkIo(io), { ...start, ...bounds }, ledger)
    const [clone] = started.clones
    assert.ok(clone)
    const inClone = (script: string) => raw(['exec', clone.container, 'sh', '-c', script])
    assert.equal(await inClone('cat /keys/keys/key /keys/top'), 'secrettop')
    assert.equal(await inClone("stat -c '%u %a' /keys/top"), '1000 600\n')
    await assert.rejects(inClone('echo x > /keys/top'), /Read-only file system/)
    await cleanup.disposeAsync()
    assert.deepEqual(await r.leftovers(), [])

    // This user's own 0600 host file, bound into a sibling of another uid whose data volume that uid owns.
    assert.notEqual(process.getuid?.(), 1654)
    const key = join(r.stateDir, 'secret-key')
    writeFileSync(key, 'secret', { mode: 0o600 })
    const data = `${r.network}-data`
    await raw(['volume', 'create', ...strangerOwned, data])
    const asRoot = ['run', '--rm', ...HARDENED, '--cap-add', 'CHOWN', '--user', '0:0']
    const mount = ['--network', 'none', '--mount', `type=volume,source=${data},target=/v`]
    const chown = 'touch /v/kept && chown 1654:1654 /v/kept /v'
    await raw([...asRoot, ...mount, IMAGE, 'sh', '-c', chown])
    const bound = await r.sibling({
      ...{ user: '1654:1654', volume: data },
      flags: ['--volume', `${key}:/etc/secret-key:ro`],
    })
    // Still the failure of the unprivileged `cp`: a root reader would have copied it, or failed as itself.
    await assert.rejects(freezeOpaqueSiblings(r.io(), r.input([bound.id])), isCloneSourceDenied)
    assert.equal(await isPaused(bound.id), false)
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)
  })
})
