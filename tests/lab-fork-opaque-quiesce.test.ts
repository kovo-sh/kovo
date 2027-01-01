/**
 * The engine-blind `S_0` freeze of a closed stack (`lab-fork-opaque-sibling.ts`) on a real engine: a journaled writer is
 * copied as one instant, two runs never pause it at once, and an abort, a refusal or a SIGKILL never leaves it paused. The app's
 * own mounts are copied under the same pause, a volume it shares with a sibling once, and a fork isolation starts from
 * those copies: what one of its containers writes the other reads, and nothing reaches the live stack.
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
import { EngineArgvExitError } from '../src/server/runtime/lab/engine-argv-exit-error.ts'
import { LOCAL_CONTAINER_HOST } from '../src/server/runtime/lab/lab-container-processes.ts'
import type { ContainerHost } from '../src/server/runtime/lab/lab-container-processes.ts'
import {
  hostForkIo,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { mirroredBridges } from '../src/server/runtime/lab/lab-fork-cloned-server-contracts.ts'
import {
  cloneStackSources,
  forkMountValue,
  startOpaqueSiblingClones,
} from '../src/server/runtime/lab/lab-fork-opaque-clone.ts'
import { bridgePeersOf, runOnBridges } from '../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import { sourceKeyOfMount } from '../src/server/runtime/lab/lab-fork-host-paths.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { StackClosure } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { dropOpaqueS0, freezeStackS0 } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import type {
  FreezeInput,
  FreezeIo,
  FreezeOutcome,
  OpaqueS0,
} from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import { volumeReaderArgv } from '../src/server/runtime/lab/lab-volume-tar-stream.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { AttachForkVolumeClone } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { reapForkClones } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { kovoOwned, strangerOwned } from './helpers/owner-labels.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'
import { listDockerSqliteFiles } from '../src/server/lab-proxy.ts'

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

const APP_USER = { kind: 'non_root', user: '1000:1000' } as const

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
  /** The stack around the rig's own app, which mounts nothing, or around sibling `app`, all of whose mounts are copied. */
  close(app?: string, runId?: string): Promise<StackClosure>
  input(over?: Partial<FreezeInput>, app?: string): Promise<FreezeInput>
  /** Start a clone of every sibling of `s0` on a fresh bridge, over the fork's own copies. */
  clones(io: FreezeIo, s0: OpaqueS0, cleanup: AsyncDisposableStack): Promise<StartedClones>
  /** Volumes and containers labelled for `runId`, and `kovo-lab-s0` images named in `seen`. */
  leftovers(runId?: string): Promise<string[]>
}

interface StartedClones {
  readonly network: string
  /** Runs `script` in the clone of live container `id`. */
  readonly inClone: (id: string, ...command: readonly string[]) => Promise<string>
}

interface SiblingShape {
  readonly user?: string
  readonly volume?: string
  readonly flags?: readonly string[]
}

async function rig(t: TestContext): Promise<Rig> {
  // No time limit of its own: the product bounds its waits, and the lane ends a suite that hangs.
  const { signal } = t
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
  const app = `opaque-app-${tag}`
  siblings.push(app)
  const idle = [
    'run',
    '--detach',
    ...strangerOwned,
    '--name',
    app,
    ...HARDENED,
    '--user',
    '1000:1000',
  ]
  await raw([...idle, '--network', network, IMAGE, 'sleep', '600'])
  t.after(async () => {
    // Force-removing a paused container works; its volumes go after every container.
    if (siblings.length > 0) await raw(['rm', '--force', '--volumes', ...siblings])
    for (const volume of volumes) await raw(['volume', 'rm', '--force', volume])
    await raw(['network', 'rm', network])
    rmSync(stateDir, { recursive: true, force: true })
  })
  const labelled = (kind: string[], id: string) =>
    raw([...kind, '-q', '--filter', `label=dev.kovo.run=${id}`])
  const exec = {
    run: (argv: readonly string[], signal: AbortSignal) => raw(argv, signal),
    listSqliteFiles: listDockerSqliteFiles,
    readSession: HERMETIC_READS,
  }
  const closing = async (of: string, id: string) => {
    const [engineId = '', name = ''] = (
      await raw(['inspect', '--type', 'container', '--format', '{{.Id}} {{.Name}}', of])
    )
      .trim()
      .split(' ')
    return {
      ...{ runId: id, primary: { id: engineId, name: name.slice(1) }, hostOwnedMounts: [], signal },
      ...{ serverIds: new Set<string>(), externalBridgePeerIds: new Set<string>() },
      mountCache: new LabForkMountCache(),
    }
  }
  const close = async (of = app, id = runId) => closeStack(exec, await closing(of, id))
  return {
    ...{ stateDir, network, runId, seen, close },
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
        listSqliteFiles: listDockerSqliteFiles,
        readSession: HERMETIC_READS,
      }
      return { docker, exec, supervisor }
    },
    input: async (over = {}, of = app) => {
      const attested = await closing(of, over.runId ?? runId)
      const closure = await closeStack(exec, attested)
      if (closure.kind === 'unsettled') assert.fail(`${closure.fault}: ${closure.detail}`)
      const { stack } = closure
      const mounts = of === app ? [] : (stack.members[0]?.mounts ?? [])
      return {
        ...{ ...attested, stack, app: { primaryUser: APP_USER, mounts }, helperImage: IMAGE },
        ...{ host: LOCAL_CONTAINER_HOST, databases: [], ...over },
      }
    },
    clones: async (io, s0, cleanup) => {
      const forkNetwork = `${network}-fork-${randomBytes(2).toString('hex')}`
      await raw(['network', 'create', '--internal', ...kovoOwned, forkNetwork])
      cleanup.defer(async () => void (await raw(['network', 'rm', forkNetwork])))
      const copies: AttachForkVolumeClone[] = []
      cleanup.defer(() => reapForkClones(io, runId, copies, run => run(), signal))
      const stack = { runId, sources: s0.sources, helperImage: IMAGE }
      const sources = clonedOrThrow(await cloneStackSources(io, stack, copies, signal))
      const ledger: ForkLedger = { runId, created: [] }
      cleanup.defer(() => stopForkIsolation(hostForkIo(io), ledger))
      const networkId = (await raw(['network', 'inspect', '--format', '{{.Id}}', network])).trim()
      const bridges = mirroredBridges([{ networkName: networkId, bridge: forkNetwork }])
      const start = { siblings: s0.siblings, bridges, sources, helperImage: IMAGE, env: {} }
      const { clones } = await startOpaqueSiblingClones(
        hostForkIo(io),
        { ...start, readyTimeoutMs: 30_000, signal },
        ledger,
      )
      return {
        network: forkNetwork,
        inClone: async (id, ...command) => {
          const clone = clones.find(({ live }) => live.id === id)
          assert.ok(clone, `no clone of ${id}`)
          return raw(['exec', clone.container, ...command])
        },
      }
    },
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
  if (outcome.kind !== 'frozen') assert.fail(JSON.stringify(outcome))
  return outcome.s0
}

/** The `S_0` volume of what live container `id` mounts at `target`, or of its one mount. */
function copyAt(s0: OpaqueS0, id: string, target?: string): string {
  const mounts = s0.siblings.find(({ live }) => live.id === id)?.mounts ?? s0.app.mounts
  const mount = mounts.find(m => target === undefined || m.target === target)
  const source = mount === undefined ? undefined : s0.sources.get(sourceKeyOfMount(mount))
  assert.ok(source !== undefined && source.kind !== 'writer_free_ro', `${target} was not copied`)
  return source.s0Volume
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
      const s0 = frozen(await freezeStackS0(io, await r.input()))
      assert.equal(await isPaused(id), false)
      const source = `${copyAt(s0, id)},volume-subpath=kovo-clone`
      assert.ok((await readSlots(source)).every(isOneInstant), 'torn S_0')
      assert.ok(s0.pausedMs > 0)
      await dropOpaqueS0(io, r.runId, s0.held)
    }
    // The sibling and the app, each in every round.
    assert.equal(claims.filter(c => (c as { runId: string }).runId === r.runId).length, 10)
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
    const s0 = frozen(await freezeStackS0(io, await r.input()))
    const again = frozen(await freezeStackS0(io, await r.input()))
    assert.match(s0.digest ?? '', /^[0-9a-f]{64}$/)
    assert.equal(s0.siblings[0]?.user, '1000:1000')
    assert.match(s0.siblings[0]?.image ?? '', /^kovo-lab-s0:/, 'the changed rootfs was committed')
    assert.deepEqual(s0.siblings[0]?.readiness, { kind: 'tcp_ports', ports: [7777] })
    await dropOpaqueS0(io, r.runId, again.held)

    {
      await using cleanup = new AsyncDisposableStack()
      const { network, inClone } = await r.clones(io, s0, cleanup)
      const inNode = (script: string) => inClone(id, 'node', '-e', script)
      assert.equal(
        await inNode("process.stdout.write(require('fs').readFileSync('/tmp/rootfs-state'))"),
        'kept',
      )
      await inNode("require('fs').writeFileSync('/home/node/slot-0', 'fork write')")
      const live = ['exec', id, 'cat', '/home/node/slot-0']
      assert.equal(await raw(live), '000000000007')
      const dial = `require('net').connect(7777,'app-a-kv').on('data',d=>process.stdout.write(d))`
      const dialer = ['run', '--rm', ...HARDENED, '--network', network, '--user', '1000:1000']
      assert.equal(await raw([...dialer, IMAGE, 'node', '-e', dial]), 'live')
    }
    await dropOpaqueS0(io, r.runId, s0.held)

    await raw(['exec', id, 'sh', '-c', 'printf 8 > /home/node/slot-3'])
    const changed = frozen(await freezeStackS0(io, await r.input()))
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
    const s0 = frozen(await freezeStackS0(io, await r.input({}, app.id)))
    assert.ok(pausedTogether, 'both were paused while the app mount was copied')
    assert.deepEqual([await isPaused(app.id), await isPaused(sibling.id)], [false, false])
    assert.deepEqual(
      s0.app.mounts.map(mount => sourceKeyOfMount(mount)),
      [`volume:${app.volume}`],
    )
    const kept = `${copyAt(s0, app.id)},volume-subpath=kovo-clone`
    const before = await readSlots(kept)
    assert.ok(before.every(isOneInstant), 'torn app mount')

    const ledger: ForkLedger = { runId: r.runId, created: [] }
    const forkIo = hostForkIo(io)
    const { signal } = t
    const copies: AttachForkVolumeClone[] = []
    const fork = { runId: r.runId, sources: s0.sources, helperImage: IMAGE }
    const isolation = clonedOrThrow(
      await startForkIsolation(
        forkIo,
        {
          ...{ runId: r.runId, servers: [], siblings: s0.siblings, helperImage: IMAGE, env: {} },
          ...{ peers: [], resolver: { kind: 'engine_internal' }, readyTimeoutMs: 30_000, signal },
          sources: cloneStackSources(io, fork, copies, signal),
          appNetworks: [(await raw(['network', 'inspect', '-f', '{{.Id}}', r.network])).trim()],
        },
        ledger,
      ),
    )
    const dial = `require('net').connect(7777,'app-a-kv').on('data',d=>process.stdout.write(d))`
    const dialer = ['run', '--rm', ...HARDENED, '--network', isolation.network]
    assert.equal(await raw([...dialer, '--user', '1000:1000', IMAGE, 'node', '-e', dial]), 'live')
    // The rig's own idle app is a sibling of this one too.
    assert.ok(isolation.siblings.some(({ live }) => live.id === sibling.id))
    await stopForkIsolation(forkIo, ledger)
    await reapForkClones(io, r.runId, copies, run => run(), signal)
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
    const io = r.io()
    const s0 = frozen(await freezeStackS0(io, await r.input()))
    assert.equal(s0.held.volumes.length, 1)
    assert.equal(copyAt(s0, a.id), copyAt(s0, b.id))
    await dropOpaqueS0(io, r.runId, s0.held)
  })

  test('a container that starts to share a volume while it is copied breaks the freeze only when it can write', async t => {
    const r = await rig(t)
    const sibling = await r.sibling()
    const late: string[] = []
    // Before the rig's own hook, which removes the volume they hold.
    await using sharers = new AsyncDisposableStack()
    sharers.defer(async () => void (late.length > 0 && (await raw(['rm', '--force', ...late]))))
    /** An engine under which a container in `mode` over `sibling`'s volumes starts with the first copy. */
    const joinedBy = (mode: '' | ':ro') => {
      let started = false
      return r.io(async args => {
        if (started || !isCopy(args)) return
        started = true
        const run = [
          'run',
          '--detach',
          ...strangerOwned,
          '--rm',
          ...HARDENED,
          '--network',
          'none',
          '--read-only',
        ]
        const from = ['--user', '1000:1000', '--volumes-from', `${sibling.id}${mode}`]
        late.push((await raw([...run, ...from, IMAGE, 'sleep', '300'])).trim())
      })
    }
    const input = await r.input()
    const outcome = await freezeStackS0(joinedBy(''), input)
    await assertRefused(r, outcome, 's0_quiesce_broken', sibling.id)
    assert.match(outcome.kind === 'refused' ? outcome.detail : '', /may have written volume:/)
    await raw(['rm', '--force', ...late.splice(0)])

    const again = await r.input()
    const io = joinedBy(':ro')
    const s0 = frozen(await freezeStackS0(io, again))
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
    const input = await r.input()
    await using cleanup = new AsyncDisposableStack()
    const s0 = frozen(await freezeStackS0(io, input))
    cleanup.defer(() => dropOpaqueS0(io, r.runId, s0.held))
    assert.equal(s0.held.volumes.length, 4, 'two data volumes, one shared file, one directory')
    const readOnlyMounts = s0.siblings.flatMap(({ mounts }) => mounts.filter(m => m.readOnly))
    assert.equal(readOnlyMounts.length, 3)
    assert.equal(copyAt(s0, a.id, '/harness/entry.sh'), copyAt(s0, b.id, '/harness/entry.sh'))

    // What the host writes later reaches neither S_0 nor a clone of it, but another freeze sees it.
    writeFileSync(entry, '#!/bin/sh\necho later\n')
    const changedFile = frozen(await freezeStackS0(io, input))
    await dropOpaqueS0(io, r.runId, changedFile.held)
    writeFileSync(join(canary, 'nested', 'seed'), 'later')
    const changedBoth = frozen(await freezeStackS0(io, input))
    await dropOpaqueS0(io, r.runId, changedBoth.held)
    const digests = [s0.digest, changedFile.digest, changedBoth.digest]
    assert.equal(new Set(digests).size, 3, 'the digest names the file and the directory')

    const clones = await r.clones(io, s0, cleanup)
    const inClone = async (id: string, script: string) =>
      (await clones.inClone(id, 'sh', '-c', script)).trim()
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
    const s0 = frozen(await freezeStackS0(io, await r.input()))
    cleanup.defer(() => dropOpaqueS0(io, r.runId, s0.held))
    const reads = { '/entry.sh': '/entry.sh', '/kovo-canary': 'cat /kovo-canary/seed' }
    const helper = ['run', '--rm', ...HARDENED, '--network', 'none', '--user', '1000:1000']
    for (const [target, read] of Object.entries(reads)) {
      const volume = copyAt(s0, id, target)
      const guest = `opaque-guest-${randomBytes(4).toString('hex')}`
      cleanup.defer(async () => void (await raw(['volume', 'rm', '--force', guest])))
      await raw(['volume', 'create', ...kovoOwned, guest])
      const reader = volumeReaderArgv(
        { volume, mountedAt: '/kovo-from', entry: 'kovo-clone' },
        {
          ...{ image: IMAGE, name: `${guest}-reader`, labels: [] },
          reader: { kind: 'own_user', user: '1000:1000' },
        },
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
    const input = await r.input()
    const outcomes = await Promise.all(
      runs.map(async runId => {
        const io = r.io()
        const s0 = frozen(await freezeStackS0(io, { ...input, runId }))
        const slots = await readSlots(`${copyAt(s0, id)},volume-subpath=kovo-clone`)
        await dropOpaqueS0(io, runId, s0.held)
        return slots.every(isOneInstant)
      }),
    )
    assert.deepEqual(outcomes, [true, true])
    const turns = r.seen
      .map(([verb]) => verb)
      .filter(verb => verb === 'pause' || verb === 'unpause')
    // One `pause` holds the sibling and the app; each is resumed by its own `unpause`.
    const turn = ['pause', 'unpause', 'unpause']
    assert.deepEqual(turns, [...turn, ...turn])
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
    const input = await r.input({ signal: abort.signal })
    await assert.rejects(freezeStackS0(io, input), () => abort.signal.aborted)
    assert.ok(pausedAtAbort)
    assert.equal(await isPaused(id), false)
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)
  })

  test('a SIGKILL in the middle of the copy: recovery resumes the sibling and reaps the image', async t => {
    const r = await rig(t)
    const { id } = await r.sibling({ flags: ['--env', 'ROOTFS_WRITE=kept'] })
    const script = join(r.stateDir, 'freezer.mts')
    const [primary] = (await r.input()).stack.members
    const attested = { primary: { id: primary?.id, name: primary?.name } }
    const helper = new URL('./helpers/hermetic-db-reads.ts', import.meta.url).href
    writeFileSync(
      script,
      `import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { LOCAL_CONTAINER_HOST } from ${JSON.stringify(srcUrl('lab/lab-container-processes.ts'))}
import { LabForkMountCache } from ${JSON.stringify(srcUrl('lab/lab-fork-mount-cache.ts'))}
import { freezeStackS0 } from ${JSON.stringify(srcUrl('lab/lab-fork-opaque-sibling.ts'))}
import { closeStack } from ${JSON.stringify(srcUrl('lab/lab-fork-stack-closure.ts'))}
import { ContainerSupervisor } from ${JSON.stringify(srcUrl('sandbox/container-supervisor.ts'))}
import { HERMETIC_READS, noSqliteSearch } from ${JSON.stringify(helper)}
const run = promisify(execFile)
// The kill leaves a docker command that still runs alive, and its container would come after the recovery: once the commit
// is through, none starts and the others end before the parent hears of it.
const running = new Set()
let committed = false
const docker = async (args) => {
  if (committed || args.some(arg => arg.startsWith('kovo-lab-volclone-'))) await new Promise(() => {})
  const command = run('docker', args, { maxBuffer: Infinity })
  running.add(command)
  const { stdout } = await command.finally(() => running.delete(command))
  if (args[0] === 'commit') {
    committed = true
    await Promise.allSettled(running)
    console.log(args.at(-1))
  }
  return stdout
}
setInterval(() => {}, 1000)
const exec = {
  run: argv => docker([...argv]),
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}
const attested = {
  ...${JSON.stringify({ runId: r.runId, primary: attested.primary, hostOwnedMounts: [] })},
  serverIds: new Set(),
  externalBridgePeerIds: new Set(),
  mountCache: new LabForkMountCache(),
  signal: new AbortController().signal,
}
const { stack } = await closeStack(exec, attested)
await freezeStackS0(
  {
    docker,
    exec,
    supervisor: new ContainerSupervisor({ docker, stateDir: ${JSON.stringify(r.stateDir)}, env: {} }),
  },
  {
    ...attested,
    stack,
    app: ${JSON.stringify({ primaryUser: APP_USER, mounts: [] })},
    databases: [],
    helperImage: ${JSON.stringify(IMAGE)},
    host: LOCAL_CONTAINER_HOST,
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
    assert.deepEqual(record?.pausedContainers, [id, primary?.id])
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
    assert.deepEqual([await isPaused(id), await isPaused(primary?.id ?? '')], [false, false])
    assert.equal((await raw(['image', 'ls', '-q', image])).trim(), '')
    assert.deepEqual(await r.leftovers(), [])
    assert.equal(readLabRunRecord(r.stateDir, r.runId), null)

    // The dead process's lock died with it.
    const io = r.io()
    const s0 = frozen(await freezeStackS0(io, await r.input()))
    await dropOpaqueS0(io, r.runId, s0.held)
  })

  test('something else unpausing the sibling under the copy refuses it: s0_quiesce_broken', async t => {
    const r = await rig(t)
    const { id } = await r.sibling()
    const io = r.io(async args => {
      if (isCopy(args)) await raw(['unpause', id])
    })
    const outcome = await freezeStackS0(io, await r.input())
    await assertRefused(r, outcome, 's0_quiesce_broken', id)
  })

  test('a sibling somebody already paused is refused, and stays paused', async t => {
    const r = await rig(t)
    const { id } = await r.sibling()
    const input = await r.input()
    await raw(['pause', id])
    // Closed now, the stack says so itself; one paused since it was closed is found by the freeze.
    const closure = await r.close()
    assert.equal(closure.kind === 'unsettled' && closure.fault, 's0_freeze_refused')
    const outcome = await freezeStackS0(r.io(), input)
    assert.equal(outcome.kind === 'refused' && outcome.reason, 's0_quiesce_broken')
    assert.equal(await isPaused(id), true)
    assert.ok(!r.seen.some(([verb]) => verb === 'unpause'))
  })

  test('siblings no container pause covers are refused before any pause', async t => {
    /** One sibling with `flags`, frozen on `host`. */
    const refusedOver = async (
      reason: string,
      detail: RegExp,
      flags: (stateDir: string) => readonly string[],
      over: Partial<FreezeInput> = {},
    ) => {
      const r = await rig(t)
      const { id } = await r.sibling({ flags: flags(r.stateDir) })
      const outcome = await freezeStackS0(r.io(), await r.input(over))
      await assertRefused(r, outcome, reason, id)
      assert.match(outcome.kind === 'refused' ? outcome.detail : '', detail)
      assert.ok(!r.seen.some(([verb]) => verb === 'pause'))
    }
    const unstopped = /binds host path .*, which no container pause stops writes to/
    await refusedOver('sibling_host_bind_unquiesced', unstopped, dir => [
      ...['--volume', `${dir}:/etc/app-a`],
    ])
    // Read-only binds are copied, but one writable bind among them still refuses the sibling.
    await refusedOver('sibling_host_bind_unquiesced', unstopped, dir => {
      mkdirSync(join(dir, 'state'))
      return ['--volume', `${dir}/state:/canary:ro`, '--volume', `${dir}/state:/state:rw`]
    })
    // An engine socket is no file to copy, read-only or not.
    await refusedOver('sibling_host_bind_unquiesced', /container-engine socket/, dir => {
      writeFileSync(join(dir, 'engine.sock'), '')
      return ['--volume', `${join(dir, 'engine.sock')}:/engine.sock:ro`]
    })
    const resolveCgroup: ContainerHost['resolveCgroup'] = async (_docker, container) => ({
      ...{ kind: 'unmapped', reason: 'cgroup_v1_or_hybrid', container },
      detail: 'pid 7 is not in a single unified cgroup-v2 hierarchy',
    })
    const host = { ...LOCAL_CONTAINER_HOST, resolveCgroup }
    await refusedOver('s0_quiesce_unsupported', /cgroup-v2/, () => [], { host })
  })

  test("a sibling that runs as root is cloned as an unprivileged user, who owns the copy of root's own files", async t => {
    const r = await rig(t)
    const { id } = await r.sibling({ user: '0:0', flags: ['--cap-add', 'DAC_OVERRIDE'] })
    await raw(['exec', id, 'sh', '-c', 'umask 077; printf secret > /home/node/key'])
    const io = r.io()
    await using cleanup = new AsyncDisposableStack()
    const s0 = frozen(await freezeStackS0(io, await r.input()))
    cleanup.defer(() => dropOpaqueS0(io, r.runId, s0.held))
    const { inClone } = await r.clones(io, s0, cleanup)
    assert.equal((await inClone(id, 'id', '-u')).trim(), '65532')
    const own = "cat /home/node/key; stat -c ' %u %a' /home/node/key"
    assert.equal((await inClone(id, 'sh', '-c', own)).trim(), 'secret 65532 600')
  })

  test("a volume holding another user's entry is refused; a healthcheck exec as root is not", async t => {
    const r = await rig(t)
    const { id, volume } = await r.sibling()
    // An engine `exec` shares the cgroup but is no process of the sibling's own.
    await raw(['exec', '--detach', '--user', '0:0', id, 'sleep', '30'])
    const io = r.io()
    const s0 = frozen(await freezeStackS0(io, await r.input()))
    await dropOpaqueS0(io, r.runId, s0.held)

    const asRoot = ['run', '--rm', ...HARDENED, '--cap-add', 'DAC_OVERRIDE', '--user', '0:0']
    const mount = ['--network', 'none', '--mount', `type=volume,source=${volume},target=/v`]
    await raw([...asRoot, ...mount, IMAGE, 'touch', '/v/root-owned'])
    const outcome = await freezeStackS0(r.io(), await r.input())
    await assertRefused(r, outcome, 'sibling_multi_uid', id)
    assert.match(outcome.kind === 'refused' ? outcome.detail : '', /uid 0 owns \/root-owned/)
  })

  test("another user's 0600 file, in a read-only volume or on the host, is never read for a sibling that may not", async t => {
    /** A sibling of uid 1000 reading a volume that a finished init container of another uid filled by `write`. */
    const reader = async (write: string) => {
      const r = await rig(t)
      const seed = `${r.network}-init`
      // The image's sticky `/tmp` seeds the volume, so that uid may write it.
      const init = ['run', '--name', seed, ...HARDENED, '--network', 'none', '--user', '1654:1654']
      const into = ['--mount', `type=volume,source=${seed},target=/tmp`]
      await raw([...init, ...into, IMAGE, 'sh', '-c', write])
      const { id } = await r.sibling({
        flags: ['--mount', `type=volume,source=${seed},target=/keys,readonly`],
      })
      t.after(async () => {
        await raw(['rm', '--force', seed, id])
        await raw(['volume', 'rm', '--force', seed])
      })
      return { r, id }
    }
    const closed = await reader('umask 077; printf top > /tmp/top')
    await assert.rejects(raw(['exec', closed.id, 'cat', '/keys/top']), /Permission denied/)
    const denied = await freezeStackS0(closed.r.io(), await closed.r.input())
    await assertRefused(closed.r, denied, 'sibling_multi_uid', closed.id)
    assert.match(denied.kind === 'refused' ? denied.detail : '', /holds an entry 1000:1000 may not/)

    const open = await reader('printf top > /tmp/top; chmod 644 /tmp/top')
    const io = open.r.io()
    await using cleanup = new AsyncDisposableStack()
    const s0 = frozen(await freezeStackS0(io, await open.r.input()))
    cleanup.defer(() => dropOpaqueS0(io, open.r.runId, s0.held))
    const { inClone } = await open.r.clones(io, s0, cleanup)
    assert.equal(await inClone(open.id, 'cat', '/keys/top'), 'top')
    const write = inClone(open.id, 'sh', '-c', 'echo x > /keys/top')
    await assert.rejects(write, /Read-only file system/)

    // This user's own 0600 host file, bound into a sibling of another uid whose data volume that uid owns.
    assert.notEqual(process.getuid?.(), 1654)
    const r = await rig(t)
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
    const outcome = await freezeStackS0(r.io(), await r.input())
    await assertRefused(r, outcome, 'sibling_multi_uid', bound.id)
    assert.match(outcome.kind === 'refused' ? outcome.detail : '', /bind:.* may not read/)
  })

  test('app-web-worker on two networks: one copy of their volume, both bridges, and no write to the live stack', async t => {
    const r = await rig(t)
    const tag = randomBytes(4).toString('hex')
    const [uploads, back] = [`stack-uploads-${tag}`, `stack-back-${tag}`]
    const names = ['web', 'worker', 'migrate', 'mail'].map(name => `stack-${name}-${tag}`)
    const [web = '', worker = '', migrate = '', mail = ''] = names
    // Before the rig's own hook, which removes the first network.
    await using stack = new AsyncDisposableStack()
    stack.defer(async () => {
      await raw(['rm', '--force', '--volumes', ...names])
      await raw(['volume', 'rm', '--force', uploads])
      await raw(['network', 'rm', back])
    })
    await raw(['network', 'create', '--internal', ...strangerOwned, back])
    const base = [...HARDENED, '--user', '1000:1000']
    await raw(['volume', 'create', ...strangerOwned, uploads])
    const seeded = `type=volume,source=${uploads},target=/home/node`
    const seed = 'mkdir -p /home/node/jobs; printf live > /home/node/jobs/kept'
    await raw([
      'run',
      '--name',
      migrate,
      ...base,
      '--network',
      'none',
      '--mount',
      seeded,
      IMAGE,
      'sh',
      '-c',
      seed,
    ])
    const listen = "require('net').createServer(s=>s.end('ok')).listen(7000,'0.0.0.0')"
    await raw([
      'run',
      '-d',
      ...strangerOwned,
      '--name',
      web,
      ...base,
      '--network',
      r.network,
      '--mount',
      seeded,
      IMAGE,
      'sleep',
      '600',
    ])
    await raw(['network', 'connect', back, web])
    // It sees one directory of the volume, and is on the second network alone.
    const jobs = `type=volume,source=${uploads},target=/jobs,volume-subpath=jobs`
    const queue = ['--network', back, '--network-alias', 'queue', '--expose', '7000']
    await raw([
      'run',
      '-d',
      ...strangerOwned,
      '--name',
      worker,
      ...base,
      ...queue,
      '--mount',
      jobs,
      IMAGE,
      'node',
      '-e',
      listen,
    ])
    const at = ['--network', back, '--network-alias', 'mailer']
    const mailId = (
      await raw([
        'run',
        '-d',
        ...strangerOwned,
        '--name',
        mail,
        ...base,
        ...at,
        IMAGE,
        'node',
        '-e',
        listen,
      ])
    ).trim()

    const io = r.io()
    const attested = { externalBridgePeerIds: new Set([mailId]) }
    const webId = (await raw(['inspect', '-f', '{{.Id}}', web])).trim()
    const { signal } = t
    const close = async () => {
      const closure = await closeStack(io.exec, {
        ...{ runId: r.runId, primary: { id: webId, name: web }, hostOwnedMounts: [], signal },
        ...{ ...attested, serverIds: new Set<string>(), mountCache: new LabForkMountCache() },
      })
      if (closure.kind === 'unsettled') assert.fail(`${closure.fault}: ${closure.detail}`)
      return closure.stack
    }
    const input = async (): Promise<FreezeInput> => {
      const stack = await close()
      const app = { primaryUser: APP_USER, mounts: stack.members[0]?.mounts ?? [] }
      return {
        ...{ runId: r.runId, stack, app, ...attested, hostOwnedMounts: [], helperImage: IMAGE },
        ...{ host: LOCAL_CONTAINER_HOST, mountCache: new LabForkMountCache(), signal },
        databases: [],
      }
    }
    const first = await input()
    assert.deepEqual(
      first.stack.stoppedWriters.map(({ name }) => name),
      [migrate],
    )
    // The finished init container runs once more while its volume is copied: no one instant.
    let rerun = false
    const disturbed = r.io(async args => {
      if (rerun || !isCopy(args)) return
      rerun = true
      await raw(['start', '--attach', migrate])
    })
    const broken = await freezeStackS0(disturbed, first)
    assert.equal(broken.kind === 'refused' && broken.reason, 's0_quiesce_broken')
    assert.match(broken.kind === 'refused' ? broken.detail : '', /ran again while volume:/)
    assert.deepEqual([await isPaused(web), await isPaused(worker)], [false, false])

    await using cleanup = new AsyncDisposableStack()
    const again = await input()
    const s0 = frozen(await freezeStackS0(io, again))
    cleanup.defer(() => dropOpaqueS0(io, r.runId, s0.held))
    assert.equal(s0.held.volumes.length, 1, 'the shared volume was copied once')
    const { peers, refused } = bridgePeersOf(again.stack, [])
    assert.deepEqual([peers.map(({ name }) => name), refused], [[mail], []])

    const forkIo = hostForkIo(io)
    const copies: AttachForkVolumeClone[] = []
    cleanup.defer(() => reapForkClones(io, r.runId, copies, run => run(), signal))
    const fork = { runId: r.runId, sources: s0.sources, helperImage: IMAGE }
    const sources = cloneStackSources(io, fork, copies, signal)
    const ledger: ForkLedger = { runId: r.runId, created: [] }
    cleanup.defer(() => stopForkIsolation(forkIo, ledger))
    const { netns } = again.stack.members[0] ?? assert.fail('no primary')
    assert.ok(netns.kind === 'segments')
    const isolation = clonedOrThrow(
      await startForkIsolation(
        forkIo,
        {
          ...{ runId: r.runId, servers: [], siblings: s0.siblings, helperImage: IMAGE, env: {} },
          ...{ peers, resolver: { kind: 'engine_internal' }, readyTimeoutMs: 30_000, signal },
          ...{ sources, appNetworks: netns.endpoints.map(({ network }) => network) },
        },
        ledger,
      ),
    )
    assert.equal(isolation.appBridges.length, 1)
    assert.equal(copies.length, 1, 'the app and the worker share the fork copy')
    const app = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    ledger.created.push({ kind: 'container', name: app })
    const own = forkMountValue(
      clonedOrThrow(await sources),
      s0.app.mounts[0] ?? assert.fail('no app mount'),
    )
    const run = ['run', '--detach', ...kovoOwned, '--name', app, ...base]
    run.push('--network', isolation.network)
    const launch = [...run, '--log-driver', 'none', '--mount', own, IMAGE, 'sleep', '600']
    await runOnBridges(io.docker, launch, { name: app, further: isolation.appBridges }, signal)

    const clone = isolation.siblings.find(({ live }) => live.name === worker)?.container ?? ''
    await raw(['exec', app, 'sh', '-c', 'printf forked > /home/node/jobs/new'])
    assert.equal(await raw(['exec', clone, 'cat', '/jobs/new']), 'forked')
    await raw(['exec', clone, 'sh', '-c', 'printf done > /jobs/kept'])
    assert.equal(await raw(['exec', app, 'cat', '/home/node/jobs/kept']), 'done')
    const ls = await raw(['exec', web, 'sh', '-c', 'ls /home/node/jobs; cat /home/node/jobs/kept'])
    assert.equal(ls, 'kept\nlive', 'the live volume never changed')
    // The worker's clone, and the attested live sidecar, on the bridge that mirrors their network.
    const dial = (host: string) =>
      `require('net').connect(7000,'${host}').on('data',d=>process.stdout.write(d)).on('error',e=>console.log(e.code))`
    for (const host of ['queue', 'mailer'])
      assert.equal(await raw(['exec', app, 'node', '-e', dial(host)]), 'ok', host)
    // A container on the first bridge alone reaches neither, as on the live network it mirrors.
    const apart = ['run', '--rm', ...base, '--network', isolation.network, IMAGE, 'node', '-e']
    assert.match(await raw([...apart, dial('queue')]), /ENOTFOUND|EAI_AGAIN/)
    await cleanup.disposeAsync()
    assert.deepEqual(await r.leftovers(), [])
  })
})
