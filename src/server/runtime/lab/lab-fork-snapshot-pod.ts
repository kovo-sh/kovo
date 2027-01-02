/**
 * A run's `S_0` stack started on a guest's own engine (`layer: runtime`, `SnapshotPlan.pod`): the same frozen databases,
 * clones of the primary's mounts and the primary's own `docker run` as a cold fork, through the same primitives, with the
 * guest as the {@link ForkIo} pod.
 *
 *   - Data crosses once, before anything starts: each volume is streamed `tar` to `tar` between one read-only reader on the
 *     host's engine and one writer on the guest's, run as the unprivileged user that owns the copy. An `S_0` copy is
 *     read as that user too, who may read all of it, or the transfer ends and the run stays on cold Docker. Nothing a
 *     container was denied live gets into its clone.
 *   - Every image runs by the ref the guest's own engine loaded it under, never by the host's. That of an app whose rootfs
 *     was frozen is the committed one.
 *   - A server's data volume keeps the root its image seeds, owner and mode, where the user it is written as owns that
 *     root. An image without the directory, or with one root owns, seeds a root of another uid: the copy is then laid out
 *     as an app mount's, in a directory the unprivileged writer makes itself ({@link importServers}).
 *   - What the app and its siblings mount, SQLite files included, comes from the one `S_0` copy of each source, and the pod
 *     clones it once more for all of them, as a cold fork does ({@link importSources}).
 *   - A read-only volume nothing writes, which a cold fork shares with the live stack, is copied in once for each user that
 *     mounts it, without what that one may not open ({@link entriesLeftOut}), and only that user's containers mount the
 *     copy ({@link importSlices}). The run's sentinel binds never enter the guest: neither its launch argv nor any
 *     copy holds one. The app, its servers and siblings mount the guest's own witness directory instead.
 *   - The guest has one bridge for each live network, as a cold fork has. A live peer the clones relay gets a stand-in on
 *     each it is on: a container that only sleeps, under the peer's live names there, whose ports lead to the relays of
 *     whichever clone it wakes in ({@link startPeer}).
 *   - The guest ends whole, so nothing in it is claimed in the run's record or removed one by one.
 */
import { labForkIds } from '../../core/ids/lab-ids.ts'
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { posix } from 'node:path'
import type { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import { mapResult, unwrapOrThrow } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import { spawnEngineArgv } from './container-engine-runner.ts'
import { SQLITE_HELPER_IMAGE } from './db-plant-sqlite-client.ts'
import type { DbConnection } from './db-plant.ts'
import { appImageOf, waitForForkHealthOrExit } from './lab-attach-fork-launch.ts'
import { withLabContainerExitDiagnostics } from './lab-container-exit-diagnostics.ts'
import { quotasOnEngine, readEngineCpus } from './lab-engine-cpus.ts'
import { bridgeMirroring } from './lab-fork-cloned-server-contracts.ts'
import type { MirroredBridges } from './lab-fork-cloned-server-contracts.ts'
import { forkVolumeIo, startForkIsolation } from './lab-fork-cloned-server.ts'
import type { ClonedServerS0, ForkIo, ForkLedger } from './lab-fork-cloned-server.ts'
import type { ForkRunInput } from './lab-fork-coordinator.ts'
import { clonesIn, forkSqlOf, journalsOf } from './lab-fork-launch-pipeline.ts'
import { sourceKeyOfMount } from './lab-fork-host-paths.ts'
import { cloneStackSources } from './lab-fork-opaque-clone.ts'
import type { ForkSources, PerUserCopies } from './lab-fork-opaque-clone.ts'
import { forkOriginAt } from './lab-fork-origin.ts'
import { runOnBridges } from './lab-fork-pg-bridge.ts'
import { backendOf } from './lab-fork-run-s0.ts'
import type { RunS0 } from './lab-fork-run-s0.ts'
import type { ForkSqlState } from './lab-s0-universe.ts'
import { admissionMounts, appOwnMounts } from './lab-fork-shared-mounts.ts'
import type { PodWitness, RunningPod, SnapshotCandidate, SnapshotPod } from './lab-fork-snapshot.ts'
import type { ForkVolumeName, FrozenSource, SourceKey } from './lab-fork-stack-closure.ts'
import type { StackMountSource } from './lab-fork-stack-mounts.ts'
import { witnessMountsOn } from './lab-fork-witness-mount.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  LAB_MOUNT_CLONE_SUBPATH,
  createLabVolumeClone,
  labVolumeCloneLabels,
  removeCloneHelper,
  settleCloneSteps,
  settleForkSteps,
  volumeCloneError,
} from './lab-fork-volume-clone.ts'
import type { LabDataCloneLayout, VolumeCloneFault } from './lab-fork-volume-clone.ts'
import { labDataVolumeName, releaseLabNetworkSubnet } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import {
  STREAM_HELPER,
  VOLUME_READER_DIR,
  exited,
  userSliceReaderArgv,
  volumeReaderArgv,
} from './lab-volume-tar-stream.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv, sandboxRuleRunImageIndex } from './sandbox-rule.ts'
import { VM_GUEST_RELAY_IP } from './vm/vm-clone-relays.ts'
import type { GuestPeer } from './vm/vm-clone-relays.ts'
import type { VmGuestContract, VmGuestEngine } from './vm/vm-guest-engine.ts'
import { guestImageOf } from './vm/vm-image-stage.ts'
import type { GuestImages } from './vm/vm-image-stage.ts'

/**
 * One message per copy of a live volume that holds less than it, since the user it is for may not open the rest:
 * `{ by, runId, volume, entries }`.
 */
const entriesLeftOut = channel('lab.fork.snapshot_entries_left_out')

/**
 * Unpacks the entry `$2` into `$1`. `tar` leaves at the end marker, before the padding: read that too, or the reader dies of
 * a closed pipe.
 */
const UNPACK = 'tar -C "$1" --no-same-owner -xf - && cat > /dev/null'

/** {@link UNPACK} of a slice: its user, whom a group's or the others' bits let in live, owns the copy and needs its own. */
const UNPACK_SLICE = `${UNPACK} && chmod -R u+rX -- "$1/$2"`

/** The pod's side of a run whose containers live and die with one guest: nothing of them is in the host's record. */
const guestForkIo = (host: ForkIo, engine: VmGuestEngine): ForkIo => ({
  live: host.live,
  pod: { endpoint: engine.endpoint, docker: engine.docker },
  supervisor: {
    stateDir: host.supervisor.stateDir,
    claimArtifact: () => undefined,
    releaseArtifact: () => undefined,
    ownerExtraLabels: () => host.supervisor.ownerExtraLabels(),
    removeContainerOutcome: () =>
      Promise.reject(new Error('a guest ends whole: none of its containers is removed alone')),
  },
})

/** One volume to copy under its own name, as `user` owns it in the guest: what that one may not open there is a fault. */
interface VolumeImport {
  readonly volume: string
  readonly user: string
  /** Where the fresh volume takes its root's owner and mode from: the directory the image (a host ref) ships there. */
  readonly seed: { readonly image: string; readonly dir: string }
  /** The entry of `mountedAt` to copy (`.`: all of it). */
  readonly entry: string
  /** Where the reader mounts the volume: at an entry of {@link VOLUME_READER_DIR}, the copy sits under that name. */
  readonly mountedAt: string
}

/** The part of the live `volume` that `user` may open, to copy into the guest's `into`, laid out as a mount's clone. */
interface SliceImport {
  readonly volume: string
  readonly into: string
  readonly user: string
  /** Where the user's containers mount the volume: a subpath of it, or all of it (`null`). */
  readonly roots: ReadonlySet<string | null>
}

/** One stream from a reader on the host's engine into a fresh volume of the guest. */
interface GuestCopy extends Pick<VolumeImport, 'volume' | 'user' | 'seed' | 'entry'> {
  readonly into: string
  /** The `sh` script that unpacks it at `$1/$2`. */
  readonly unpack: string
  readonly readerArgv: (as: {
    readonly image: string
    readonly name: string
    readonly labels: readonly string[]
  }) => Promise<string[]>
}

/** What a fresh volume seeded from `image`'s `dir` looks like to `user`. */
type SeededRoot = 'own' | 'foreign'
const seededRoot = z.enum(['own', 'foreign'])
/** Ownership, not write access alone: `tar` restores the root's mode and times, which only its owner may. */
const ROOT_PROBE = 'if [ -O "$1" ] && [ -w "$1" ]; then echo own; else echo foreign; fi'

/** The unprivileged container that prints the {@link SeededRoot} of a throwaway volume the engine seeds from `image`. */
export function seededRootProbeArgv({ user, seed }: Pick<VolumeImport, 'user' | 'seed'>): string[] {
  return [
    ...[...STREAM_HELPER, '--user', user, '--mount', `type=volume,target=${seed.dir}`],
    ...['--entrypoint', 'sh', '--', seed.image, '-c', ROOT_PROBE, 'kovo-probe', seed.dir],
  ]
}

/** A `docker run` argv of `image` with the guest's ref in its place; every other word stays, even one that equals it. */
export function runOnGuestImage(
  argv: readonly string[],
  image: string,
  images: GuestImages,
): string[] {
  const at = sandboxRuleRunImageIndex(argv, 'lab')
  if (argv[at] !== image) throw new Error(`the pod runs ${argv[at]}, not its target's ${image}`)
  return argv.with(at, guestImageOf(images, image))
}

/** The pod's databases, each SQLite one with the helper image as the guest loaded it, where it was staged. */
export function guestSqlOf(sql: ForkSqlState, images: GuestImages): ForkSqlState {
  if (sql.kind === 'none' || !images.has(SQLITE_HELPER_IMAGE)) return sql
  const [first, ...rest] = sql.connections
  const helperImage = guestImageOf(images, SQLITE_HELPER_IMAGE)
  const known = (conn: DbConnection): DbConnection =>
    conn.engine === 'sqlite' ? { ...conn, helperImage } : conn
  return { ...sql, connections: [known(first), ...rest.map(known)] }
}

class PodTransfer {
  readonly #candidate: SnapshotCandidate
  readonly #engine: VmGuestEngine
  readonly #images: GuestImages
  readonly #signal: AbortSignal

  constructor(
    candidate: SnapshotCandidate,
    engine: VmGuestEngine,
    images: GuestImages,
    signal: AbortSignal,
  ) {
    this.#candidate = candidate
    this.#engine = engine
    this.#images = images
    this.#signal = signal
  }

  /** The image of every writer, as the guest knows it. */
  get #writerImage(): string {
    return guestImageOf(this.#images, this.#candidate.relayImage)
  }

  /** Whose root the guest's engine gives a fresh volume at `seed`, as `user` sees it. */
  async seededRoot({ user, seed }: Pick<VolumeImport, 'user' | 'seed'>): Promise<SeededRoot> {
    const image = guestImageOf(this.#images, seed.image)
    const argv = seededRootProbeArgv({ user, seed: { ...seed, image } })
    assertSandboxRuleArgv(argv, 'lab')
    return seededRoot.parse((await this.#engine.docker(argv, this.#signal)).trim())
  }

  /** Copy one host volume into a new guest volume of the same name. */
  async volume({ mountedAt, ...copy }: VolumeImport): Promise<void> {
    const { volume, user, entry } = copy
    const reader = { kind: 'own_user', user } as const
    await this.#copy({
      ...{ ...copy, into: volume, unpack: UNPACK },
      readerArgv: async as => volumeReaderArgv({ volume, mountedAt, entry }, { ...as, reader }),
    })
  }

  /** Copy what one user may open of a live host volume into a new guest volume, and tell how much it may not. */
  async slice({ into, ...from }: SliceImport): Promise<void> {
    const { runId, relayImage, io } = this.#candidate
    const { volume, user } = from
    const { seed, entry } = asMountClone(relayImage)
    const leftOut = await this.#copy({
      ...{ volume, user, seed, entry, into, unpack: UNPACK_SLICE },
      readerArgv: as => userSliceReaderArgv(io.pod.docker, from, as, this.#signal),
    })
    if (leftOut > 0) entriesLeftOut.publish({ by: 1, runId, volume, entries: leftOut })
  }

  /** Answers how many lines the reader printed on its error output. */
  async #copy(copy: GuestCopy): Promise<number> {
    const { volume, user, seed, entry, unpack } = copy
    const { runId, relayImage, io } = this.#candidate
    const { docker } = this.#engine
    const signal = this.#signal
    const labels = labVolumeCloneLabels(runId, { [LAB_LABELS.role]: 'fork' })
    const made = await createLabVolumeClone(docker, { volumeName: copy.into, labels }, signal)
    unwrapOrThrow(made, volumeCloneError)
    const into = `type=volume,source=${copy.into},target=${seed.dir}`
    const seeding = [
      ...[...STREAM_HELPER, '--user', user, '--mount', into],
      ...['--entrypoint', 'sh', '--', guestImageOf(this.#images, seed.image), '-c', ':'],
    ]
    assertSandboxRuleArgv(seeding, 'lab')
    await docker(seeding, signal)
    await using scope = new RunScope(signal)
    const name = `kovo-lab-volread-${randomBytes(6).toString('hex')}`
    const labelled = labVolumeCloneLabels(runId, {
      [LAB_LABELS.role]: 'fork',
      ...io.supervisor.ownerExtraLabels(),
    })
    const reader = await copy.readerArgv({ image: relayImage, name, labels: labelled })
    try {
      const source = spawnEngineArgv(scope, reader, 'lab', this.#candidate.env)
      source.child.stdin?.end()
      const { stdout } = source.child
      if (stdout === null) throw new Error(`volume ${volume}: its reader has no output`)
      const said: Buffer[] = []
      source.child.stderr?.on('data', (chunk: Buffer) => said.push(chunk))
      const unpacking = ['-c', unpack, 'kovo-unpack', seed.dir, entry]
      const sink = ['--entrypoint', 'sh', '--', this.#writerImage, ...unpacking]
      await settleForkSteps(
        [exited(source, `read of volume ${volume}`), this.#write(scope, stdout, user, into, sink)],
        `copy of volume ${volume} into the guest`,
        signal,
      )
      return Buffer.concat(said).toString('utf8').split('\n').filter(Boolean).length
    } catch (err) {
      // Its CLI may have died without it.
      await removeCloneHelper(io.pod.docker, name, err)
      throw err
    }
  }

  async #write(
    scope: RunScope,
    from: Readable,
    user: string,
    mount: string,
    command: readonly string[],
  ): Promise<void> {
    const argv = [...STREAM_HELPER, '--interactive', '--user', user, '--mount', mount, ...command]
    const writer = spawnEngineArgv(scope, argv, 'lab', this.#engine.env)
    const { stdin, stdout } = writer.child
    if (stdin === null) throw new Error('the guest writer has no input')
    stdout?.resume()
    await settleForkSteps(
      [exited(writer, 'write into the guest'), pipeline(from, stdin, { signal: this.#signal })],
      'write into the guest',
      this.#signal,
    )
  }
}

/** A container that does not run has pid 0, and no address on any network it is still listed on. */
const inspected = z.tuple([
  z.number().int().nonnegative(),
  z.record(z.string(), z.object({ IPAddress: z.union([z.ipv4(), z.literal('')]) })).nullable(),
])

/** Start the candidate's stack on `engine`, and resolve once its app answers on the guest's app port. */
async function startPod(
  candidate: SnapshotCandidate,
  engine: VmGuestEngine,
  signal: AbortSignal,
  images: GuestImages,
  peers: readonly GuestPeer[],
): Promise<RunningPod> {
  const { runId, target, io: host, s0 } = candidate
  const appImage = appImageOf(s0.app.rootfs, target.image)
  const guest = guestForkIo(host, engine)
  const transfer = new PodTransfer(candidate, engine, images, signal)
  const nonce = randomBytes(6).toString('hex')
  const [forkId, containerName] = [
    labForkIds.of(`kovo-vmpod-${nonce}`),
    `kovo-lab-fork-${nonce}`,
  ]

  await using hostScope = new RunScope()
  const ledger: ForkLedger = { runId, created: [] }
  // The bridge is the guest's: the block of addresses the host's allocator lent it is free again.
  hostScope.defer(() => {
    for (const made of ledger.created)
      if (made.kind === 'network') releaseLabNetworkSubnet(made.name)
  })
  const step = `VM pod of run ${runId}`
  const helperImage = guestImageOf(images, candidate.relayImage)
  const engineCpus = await readEngineCpus(engine.docker, signal)
  const isolated = {
    ...{ runId, peers: [], signal, appNetworks: s0.appNetworks },
    resolver: { kind: 'engine_internal' },
    siblings: s0.siblings.map(s => ({
      ...{ ...s, image: guestImageOf(images, s.image) },
      launch: { ...s.launch, quotas: quotasOnEngine(s.launch.quotas, engineCpus) },
    })),
    ...{ helperImage, env: candidate.env, readyTimeoutMs: target.healthTimeoutMs },
  } as const
  const copySources = async (): Promise<Result<ForkSources, VolumeCloneFault>> => {
    const { copied, perUser } = await importSources(transfer, candidate)
    const held = { runId, sources: copied, helperImage }
    // A slice is mounted as it is: only its own user's containers do, `readonly`.
    return mapResult(
      await cloneStackSources(forkVolumeIo(guest), held, [], signal),
      own => new Map<SourceKey, StackMountSource | PerUserCopies>([...own, ...perUser]),
    )
  }
  const sources = copySources()
  const isolate = async () => {
    const servers = (await importServers(transfer, s0.servers, candidate.relayImage)).map(
      ({ spec, ...held }) => ({
        ...held,
        spec: { ...spec, image: guestImageOf(images, spec.image) },
      }),
    )
    return startForkIsolation(guest, { ...isolated, servers, sources }, ledger)
  }
  // Whatever ends a capture, its one reader (`RunForkTemplate`) boots the run's forks cold.
  const made = await settleCloneSteps([isolate(), sources], step, signal)
  const [isolation, copies] = unwrapOrThrow(made, volumeCloneError)
  const { mounts, droppedMounts } = podMountsOf(candidate)
  const ownMounts = appOwnMounts(mounts, s0.app, copies)
  const witnessMounts = witnessMountsOn(engine.endpoint, mounts)
  // The app may dial a peer as it starts.
  const standIns = { bridges: isolation.bridges, image: helperImage }
  const relays: string[] = []
  for (const peer of peers) relays.push(await startPeer(engine, peer, standIns, signal))
  const launch = target.runArgs({
    ...{ runId, containerName, isolation, ownMounts, droppedMounts },
    ...{ forkUser: s0.app.user, rootfs: s0.app.rootfs },
    ...{ addedMounts: witnessMounts, owner: host.supervisor.ownerExtraLabels(), engineCpus },
  })
  const argv = runOnGuestImage(launch, appImage, images)
  const on = { name: containerName, further: isolation.appBridges }
  await runOnBridges(engine.docker, argv, on, signal)
  // The app may need a sibling of its own network namespace before it answers.
  const whole = await isolation.joinPrimary(containerName)
  const app = await endpointOf(engine, containerName, isolation.network, signal)
  // Dialed inside the app's own network namespace.
  await engine.routeApp({ ...app, port: target.internalPort }, signal)
  const origin = forkOriginAt(target.originBase, Number(new URL(engine.appOrigin).port))
  const { healthPath, healthTimeoutMs: timeoutMs } = target
  await waitForForkHealthOrExit(
    engine.docker,
    { origin, healthPath, timeoutMs, containerName },
    signal,
  )
  const clones = clonesIn(whole)
  const witness = await witnessOf(engine, witnessMounts, app.pid, clones, signal)
  return {
    containers: [containerName, ...clones, ...relays],
    witness,
    sql: guestSqlOf(forkSqlOf({ runId, forkId, s0, containerName }, whole), images),
    journals: journalsOf(whole),
  }
}

/** What the clones' witness watches: the network of the app and of each container beside it that runs. */
async function witnessOf(
  engine: Pick<VmGuestEngine, 'docker'>,
  appMounts: readonly string[],
  appPid: number,
  clones: readonly string[],
  signal: AbortSignal,
): Promise<PodWitness> {
  if (appMounts.length === 0) return { kind: 'occupied' }
  const read = clones.map(async container => (await stateOf(engine, container, signal))[0])
  const pids = await settleForkSteps(read, 'processes of the pod', signal)
  return { kind: 'mounted', netnsPids: [appPid, ...pids.filter(pid => pid > 0)] }
}

/**
 * Stand in for `peer` on the pod's bridge that mirrors its network: its names answer there, and each of its ports leads to a
 * clone's relay. Answers the container: a peer on two networks has one on each, so its live name is an alias of both.
 */
async function startPeer(
  engine: VmGuestEngine,
  { networkName, name, aliases, ports }: GuestPeer,
  { bridges, image }: { readonly bridges: MirroredBridges; readonly image: string },
  signal: AbortSignal,
): Promise<string> {
  const container = `kovo-lab-peer-${randomBytes(6).toString('hex')}`
  const bridge = bridgeMirroring(bridges, networkName)
  const argv = [
    ...['run', '-d', '--pull=never', '--name', container, '--network', bridge],
    ...[name, ...aliases].flatMap(alias => ['--network-alias', alias]),
    ...['--user', DEFAULT_UNPRIVILEGED_LAB_USER, '--cap-drop', 'ALL'],
    ...['--security-opt', 'no-new-privileges:true', '--read-only', ...UNLOGGED],
    ...['--entrypoint', 'sleep', '--', image, 'infinity'],
  ]
  assertSandboxRuleArgv(argv, 'lab')
  await engine.docker(argv, signal)
  const { pid } = await endpointOf(engine, container, bridge, signal)
  for (const { port, relayPort } of ports)
    await engine.routePeer({ pid, port, relayIp: VM_GUEST_RELAY_IP, relayPort }, signal)
  return container
}

/** Every user that mounts the source `key`, and where its containers' mounts of it start. */
function holdersOf(
  key: SourceKey,
  { app, siblings }: Pick<RunS0, 'app' | 'siblings'>,
): ReadonlyMap<string, ReadonlySet<string | null>> {
  const holders = new Map<string, Set<string | null>>()
  for (const { user, mounts } of [app, ...siblings])
    for (const mount of mounts) {
      if (sourceKeyOfMount(mount) !== key) continue
      const roots = holders.get(user) ?? new Set()
      holders.set(user, roots.add(mount.kind === 'volume' ? mount.subpath : null))
    }
  return holders
}

/** What the guest was given of the stack's sources: `S_0` copies the pod clones once more, and slices it mounts as they are. */
interface ImportedSources {
  readonly copied: ReadonlyMap<SourceKey, FrozenSource>
  readonly perUser: ReadonlyMap<SourceKey, PerUserCopies>
}

/** Put every source of the stack in the guest: each `S_0` copy once, a volume nothing writes once for each of its users. */
async function importSources(
  transfer: Pick<PodTransfer, 'volume' | 'slice'>,
  { runId, s0, relayImage }: Pick<SnapshotCandidate, 'runId' | 's0' | 'relayImage'>,
): Promise<ImportedSources> {
  const copied = new Map<SourceKey, FrozenSource>()
  const perUser = new Map<SourceKey, PerUserCopies>()
  for (const [key, source] of s0.sources) {
    if (source.kind === 'writer_free_ro') {
      perUser.set(key, await importSlices(transfer, runId, source.liveVolume, holdersOf(key, s0)))
      continue
    }
    // A copy already is laid out as a mount's clone.
    const { s0Volume: volume, ownerUser: user } = source
    const from = { ...asMountClone(relayImage), mountedAt: VOLUME_READER_DIR }
    await transfer.volume({ volume, user, ...from })
    copied.set(key, source)
  }
  return { copied, perUser }
}

/**
 * Copy the live `volume` in for each of its `holders`. One user's copy holds what that one may open, as its own: another
 * user could not read it, or would read what it was denied live.
 */
async function importSlices(
  transfer: Pick<PodTransfer, 'slice'>,
  runId: string,
  volume: string,
  holders: ReadonlyMap<string, ReadonlySet<string | null>>,
): Promise<PerUserCopies> {
  const byUser = new Map<string, ForkVolumeName>()
  for (const [user, roots] of holders) {
    const into =
      holders.size === 1 ? volume : labDataVolumeName(runId, 'ro', randomBytes(4).toString('hex'))
    await transfer.slice({ volume, into, user, roots })
    byUser.set(user, into as ForkVolumeName)
  }
  return { kind: 'per_user', byUser }
}

/** The app's mounts in the pod, and the live ones it goes without: the run's sentinel binds. */
function podMountsOf({
  target,
  sentinelSpec,
}: Pick<SnapshotCandidate, 'target' | 'sentinelSpec'>): Pick<ForkRunInput, 'droppedMounts'> & {
  readonly mounts: SnapshotCandidate['target']['mounts']
} {
  const { primaryMounts: mounts } = admissionMounts(target.mounts, sentinelSpec)
  return { mounts, droppedMounts: target.mounts.filter(mount => !mounts.includes(mount)) }
}

/** Put every frozen server's volume in the guest; each `layout` answered is the one it has there. */
export async function importServers(
  transfer: Pick<PodTransfer, 'volume' | 'seededRoot'>,
  frozen: readonly ClonedServerS0[],
  relayImage: string,
): Promise<readonly ClonedServerS0[]> {
  const servers: ClonedServerS0[] = []
  for (const s0 of frozen) {
    const { image, user, dataMount: dir } = s0.spec
    const data = { volume: s0.volume, user, seed: { image, dir } }
    servers.push({ ...s0, layout: await importData(transfer, data, relayImage) })
  }
  return servers
}

/** Copy one data volume in: at its root where `user` owns the root `seed` gives it, else as a mount's clone. */
async function importData(
  transfer: Pick<PodTransfer, 'volume' | 'seededRoot'>,
  { volume, user, seed }: Pick<VolumeImport, 'volume' | 'user' | 'seed'>,
  relayImage: string,
): Promise<LabDataCloneLayout> {
  const root = await transfer.seededRoot({ user, seed })
  const whole = { volume, user }
  switch (root) {
    case 'own':
      await transfer.volume({ ...whole, seed, entry: '.', mountedAt: VOLUME_READER_DIR })
      return 'volume_root'
    case 'foreign':
      await transfer.volume({ ...whole, ...asMountClone(relayImage) })
      return 'clone_subpath'
    default:
      return assertNever(root)
  }
}

/** Lays a whole volume out in the guest as a mount's clone: under a directory the writer makes in the relay image's `/tmp`. */
const asMountClone = (relayImage: string): Pick<VolumeImport, 'seed' | 'entry' | 'mountedAt'> => ({
  seed: { image: relayImage, dir: LAB_MOUNT_CLONE_ROOT },
  entry: LAB_MOUNT_CLONE_SUBPATH,
  mountedAt: posix.join(VOLUME_READER_DIR, LAB_MOUNT_CLONE_SUBPATH),
})

async function stateOf(
  engine: Pick<VmGuestEngine, 'docker'>,
  container: string,
  signal: AbortSignal,
): Promise<z.infer<typeof inspected>> {
  const format = '[{{json .State.Pid}},{{json .NetworkSettings.Networks}}]'
  const argv = ['inspect', '--type', 'container', '--format', format, container]
  assertSandboxRuleArgv(argv, 'lab')
  return inspected.parse(JSON.parse(await engine.docker(argv, signal)))
}

/**
 * The guest's pid of `container`, and its address on `bridge`. One that has none, as it stopped or never ran, rejects with
 * its state and the end of its logs: the guest ends with the failed capture, and they are gone with it.
 */
export async function endpointOf(
  engine: Pick<VmGuestEngine, 'docker'>,
  container: string,
  bridge: string,
  signal: AbortSignal,
): Promise<{ readonly pid: number; readonly ip: string }> {
  const [pid, networks] = await stateOf(engine, container, signal)
  const ip = networks?.[bridge]?.IPAddress
  if (pid > 0 && ip) return { pid, ip }
  signal.throwIfAborted()
  const why = pid === 0 ? 'is not running' : `has no address on ${bridge}`
  const failure = new Error(`container ${container} ${why}`)
  throw await withLabContainerExitDiagnostics(engine.docker, container, failure)
}

/** The candidate's stack as `RunForkTemplate` captures it, with a stand-in for each of `peers`. */
export function snapshotPodOf(
  candidate: SnapshotCandidate,
  guest: VmGuestContract,
  peers: readonly GuestPeer[],
): SnapshotPod {
  const { s0, target, relayImage } = candidate
  const app = appImageOf(s0.app.rootfs, target.image)
  const servers = s0.servers.map(({ spec }) => spec.image)
  const siblings = s0.siblings.map(({ image }) => image)
  return {
    guest,
    backend: backendOf(s0),
    images: [...new Set([app, ...servers, ...siblings, relayImage])],
    // Discovery ran the same client ladder on the same files: a host without the helper never needed it.
    cachedImages: s0.observers.some(({ kind }) => kind === 'sqlite') ? [SQLITE_HELPER_IMAGE] : [],
    start: (engine, signal, images) => startPod(candidate, engine, signal, images, peers),
  }
}
