/**
 * A run's `S_0` stack started on a guest's own engine (`layer: runtime`, `SnapshotPlan.pod`): the same frozen databases,
 * clones of the primary's mounts and the primary's own `docker run` as a cold fork, through the same primitives, with the
 * guest as the {@link ForkIo} pod.
 *
 *   - Data crosses once, before anything starts: each volume is streamed `tar` to `tar` between one read-only reader on the
 *     host's engine ({@link volumeReaderArgv}) and one unprivileged writer on the guest's, under the name it has on the
 *     host. Whatever uid owned an entry, the guest's copy is the fork user's.
 *   - Every image runs by the ref the guest's own engine loaded it under, never by the host's.
 *   - A database volume (SQLite's, or a server's data mount) keeps the root its image seeds, owner and mode, where the
 *     user it is written as owns that root. An image without the directory, or with one root owns, seeds a root of
 *     another uid: the copy is then laid out as an app mount's, in a directory the unprivileged writer makes itself
 *     ({@link importDatabases}).
 *   - A SQLite file of a sibling is in that sibling's volumes, and reaches the guest with them.
 *   - App mounts and the siblings' volumes come from their `S_0` copies, under the user each one was copied for.
 *   - A read-only volume nothing writes, which a cold fork shares with the primary, is copied in as it stands. The run's
 *     sentinel binds never enter the guest: neither its launch argv nor any copy holds one.
 *   - A live peer the clones relay gets a stand-in: a container that only sleeps, under the peer's live names, whose ports
 *     lead to the relays of whichever clone it wakes in ({@link startPeer}).
 *   - The guest ends whole, so nothing in it is claimed in the run's record or removed one by one.
 */
import { randomBytes } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { join, posix } from 'node:path'
import type { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import type { DisposableChild } from '../disposable-handles.ts'
import { spawnEngineArgv } from './container-engine-runner.ts'
import { SQLITE_HELPER_IMAGE } from './db-plant-sqlite-client.ts'
import type { DbConnection } from './db-plant.ts'
import { waitForForkHealthOrExit } from './lab-attach-fork-launch.ts'
import type { ForkOwnMount, StagedForkMount } from './lab-attach-fork-launch.ts'
import { frozenMountOf, ownMountIn } from './lab-fork-app-mounts.ts'
import { startForkIsolation } from './lab-fork-cloned-server.ts'
import type { ClonedServerS0, ForkIo, ForkLedger } from './lab-fork-cloned-server.ts'
import { forkDbOf } from './lab-fork-coordinator.ts'
import type { ForkRunInput } from './lab-fork-coordinator.ts'
import {
  bindIsolatedDb,
  bindVolumeClone,
  clonesIn,
  copySqliteS0,
} from './lab-fork-launch-pipeline.ts'
import type { BoundForkDb, ForkDb } from './lab-fork-launch-pipeline.ts'
import { forkOriginAt } from './lab-fork-origin.ts'
import { backendOf, serversOf } from './lab-fork-run-s0.ts'
import { launchedForkSql } from './lab-fork-sibling-sqlite.ts'
import type { ForkSqlState } from './lab-s0-universe.ts'
import { admissionMounts } from './lab-fork-shared-mounts.ts'
import type { RunningPod, SnapshotCandidate, SnapshotPod } from './lab-fork-snapshot.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  LAB_MOUNT_CLONE_SUBPATH,
  createLabVolumeClone,
  labVolumeCloneLabels,
  removeCloneHelper,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import type { LabDataCloneLayout } from './lab-fork-volume-clone.ts'
import { releaseLabNetworkSubnet } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv, sandboxRuleRunImageIndex } from './sandbox-rule.ts'
import { VM_GUEST_RELAY_IP } from './vm/vm-clone-relays.ts'
import type { GuestPeer } from './vm/vm-clone-relays.ts'
import type { VmGuestContract, VmGuestEngine } from './vm/vm-guest-engine.ts'
import { VM_GUEST_STAGE_DIR } from './vm/vm-guest-image.ts'
import { guestImageOf } from './vm/vm-image-stage.ts'
import type { GuestImages } from './vm/vm-image-stage.ts'

const FROM_DIR = '/kovo-from'
/** `tar` leaves at the end marker, before the padding: read that too, or the reader dies of a closed pipe. */
const UNPACK = 'tar -C "$1" --no-same-owner -xf - && cat > /dev/null'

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

/** Resolves once `child` exited 0; rejects with what it printed otherwise. */
function exited({ child }: DisposableChild, what: string): Promise<void> {
  const stderr: Buffer[] = []
  child.stderr?.on('data', (chunk: Buffer) => stderr.push(chunk))
  return new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('close', (code, killedBy) => {
      if (code === 0) resolve()
      else
        reject(
          new Error(
            `${what} ended with ${code ?? killedBy}: ${Buffer.concat(stderr).toString('utf8').trim()}`,
          ),
        )
    })
  })
}

const HELPER = [
  ...['run', '--rm', '--pull=never', '--network', 'none'],
  ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', ...UNLOGGED],
]

/** One volume to copy, as `user` owns it in the guest. */
interface VolumeImport {
  readonly volume: string
  readonly user: string
  /** Where the fresh volume takes its root's owner and mode from: the directory the image (a host ref) ships there. */
  readonly seed: { readonly image: string; readonly dir: string }
  /** The entry of `mountedAt` to copy (`.`: all of it). */
  readonly entry: string
  /** Where the reader mounts the volume: at an entry of {@link FROM_DIR}, the copy sits under that name. */
  readonly mountedAt: string
}

/** What a fresh volume seeded from `image`'s `dir` looks like to `user`. */
type SeededRoot = 'own' | 'foreign'
const seededRoot = z.enum(['own', 'foreign'])
/** Ownership, not write access alone: `tar` restores the root's mode and times, which only its owner may. */
const ROOT_PROBE = 'if [ -O "$1" ] && [ -w "$1" ]; then echo own; else echo foreign; fi'

/** The unprivileged container that prints the {@link SeededRoot} of a throwaway volume the engine seeds from `image`. */
export function seededRootProbeArgv({ user, seed }: Pick<VolumeImport, 'user' | 'seed'>): string[] {
  return [
    ...[...HELPER, '--user', user, '--mount', `type=volume,target=${seed.dir}`],
    ...['--entrypoint', 'sh', '--', seed.image, '-c', ROOT_PROBE, 'kovo-probe', seed.dir],
  ]
}

/**
 * The host container that streams `entry` of `volume` as `tar`. It is root with `DAC_READ_SEARCH` and nothing else, since
 * a live volume may hold `0600` entries of any uid: the one shape the sandbox rule admits so, with no network and
 * nothing but the `readonly` volume mounted.
 */
export function volumeReaderArgv(
  { volume, mountedAt, entry }: Pick<VolumeImport, 'volume' | 'mountedAt' | 'entry'>,
  as: { readonly image: string; readonly name: string; readonly labels: readonly string[] },
): string[] {
  return [
    ...[
      ...HELPER,
      '--cap-add',
      'DAC_READ_SEARCH',
      '--user',
      '0:0',
      '--name',
      as.name,
      ...as.labels,
    ],
    ...['--mount', `type=volume,source=${volume},target=${mountedAt},readonly`],
    ...['--entrypoint', 'tar', '--', as.image, '-C', FROM_DIR, '-cf', '-', entry],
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
  return { kind: 'sql', connections: [known(first), ...rest.map(known)] }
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
  async volume({ volume, user, seed, entry, mountedAt }: VolumeImport): Promise<void> {
    const { runId, relayImage, io } = this.#candidate
    const { docker } = this.#engine
    const signal = this.#signal
    const labels = labVolumeCloneLabels(runId, { [LAB_LABELS.role]: 'fork' })
    await createLabVolumeClone(docker, { volumeName: volume, labels }, signal)
    const into = `type=volume,source=${volume},target=${seed.dir}`
    const seeding = [
      ...[...HELPER, '--user', user, '--mount', into],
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
    const as = { image: relayImage, name, labels: labelled }
    const reader = volumeReaderArgv({ volume, mountedAt, entry }, as)
    try {
      const source = spawnEngineArgv(scope, reader, 'lab', this.#candidate.env)
      source.child.stdin?.end()
      const { stdout } = source.child
      if (stdout === null) throw new Error(`volume ${volume}: its reader has no output`)
      const unpack = ['-c', UNPACK, 'kovo-unpack', seed.dir]
      const sink = ['--entrypoint', 'sh', '--', this.#writerImage, ...unpack]
      await settleForkSteps(
        [exited(source, `read of volume ${volume}`), this.#write(scope, stdout, user, into, sink)],
        `copy of volume ${volume} into the guest`,
        signal,
      )
    } catch (err) {
      // Its CLI may have died without it.
      await removeCloneHelper(io.pod.docker, name, err)
      throw err
    }
  }

  /** Copy a file the host staged for this pod into the guest's stage directory; answers its path there. */
  async file(hostFile: string, user: string): Promise<string> {
    const guestFile = posix.join(VM_GUEST_STAGE_DIR, posix.basename(hostFile))
    const into = `type=bind,source=${VM_GUEST_STAGE_DIR},target=${VM_GUEST_STAGE_DIR}`
    const write = ['--entrypoint', 'sh', '--', this.#writerImage]
    await using scope = new RunScope(this.#signal)
    const script = ['-c', 'cat > "$1"', 'kovo-stage', guestFile]
    await this.#write(scope, createReadStream(hostFile), user, into, [...write, ...script])
    return guestFile
  }

  async #write(
    scope: RunScope,
    from: Readable,
    user: string,
    mount: string,
    command: readonly string[],
  ): Promise<void> {
    const argv = [...HELPER, '--interactive', '--user', user, '--mount', mount, ...command]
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

const inspected = z.tuple([
  z.number().int().positive(),
  z.record(z.string(), z.object({ IPAddress: z.ipv4() })),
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
  const guest = guestForkIo(host, engine)
  const transfer = new PodTransfer(candidate, engine, images, signal)
  const nonce = randomBytes(6).toString('hex')
  const [forkId, containerName] = [`kovo-vmpod-${nonce}`, `kovo-lab-fork-${nonce}`]
  const db = forkDbOf(s0.sql, target, forkId)
  if (db.kind === 'unavailable') throw new Error(`the target changed: ${db.reason}`)

  await using hostScope = new RunScope()
  if (db.kind === 'sqlite' && db.staging.kind === 'host_staged') {
    const { staging } = db
    hostScope.defer(() => staging.remove())
  }
  const ledger: ForkLedger = { runId, created: [] }
  // The bridge is the guest's: the block of addresses the host's allocator lent it is free again.
  hostScope.defer(() => {
    for (const made of ledger.created)
      if (made.kind === 'network') releaseLabNetworkSubnet(made.name)
  })
  const step = `VM pod of run ${runId}`
  const isolated = {
    ...{ runId, peers: [], signal },
    resolver: { kind: 'engine_internal' },
    siblings: s0.siblings.map(s => ({ ...s, image: guestImageOf(images, s.image) })),
    ...{ helperImage: guestImageOf(images, candidate.relayImage), env: candidate.env },
    readyTimeoutMs: target.healthTimeoutMs,
  } as const
  const isolate = async () => {
    const app = { image: target.image, relayImage: candidate.relayImage, containerName }
    const { bound, servers: held } = await importDatabases(transfer, db, app)
    await importSiblings(transfer, candidate)
    const servers = held.map(({ spec, ...s0 }) => {
      return { ...s0, spec: { ...spec, image: guestImageOf(images, spec.image) } }
    })
    const isolation = await startForkIsolation(guest, { ...isolated, servers }, ledger)
    return { imported: bound, isolation }
  }
  const [{ imported, isolation }, { ownMounts, droppedMounts }] = await settleForkSteps(
    [isolate(), importAppMounts(candidate, transfer, db)],
    step,
    signal,
  )
  // The app may dial a peer as it starts.
  const standIns = { network: isolation.network, image: guestImageOf(images, candidate.relayImage) }
  for (const peer of peers) await startPeer(engine, peer, standIns, signal)
  const build = { runId, containerName, clones: [] }
  const bound =
    imported ??
    (db.kind === 'sqlite'
      ? await copySqliteS0(guest, { target, forkId, build, signal }, db)
      : bindIsolatedDb(target, db, isolation))
  const { rewrite, volume, sql } = bound
  const launch = target.runArgs({
    ...{ runId, containerName, rewrite, isolation, volume, ownMounts, droppedMounts },
    staged: await stageInGuest(transfer, bound, target.forkUser),
    ...{ addedMounts: [], owner: host.supervisor.ownerExtraLabels() },
  })
  const argv = runOnGuestImage(launch, target.image, images)
  assertSandboxRuleArgv(argv, 'lab')
  await engine.docker(argv, signal)
  // The app may need a sibling of its own network namespace before it answers.
  const whole = await isolation.joinPrimary(containerName)
  const app = await endpointOf(engine, containerName, signal)
  // Dialed inside the app's own network namespace.
  await engine.routeApp({ ...app, port: target.internalPort }, signal)
  const origin = forkOriginAt(target.originBase, Number(new URL(engine.appOrigin).port))
  const { healthPath, healthTimeoutMs: timeoutMs } = target
  await waitForForkHealthOrExit(
    engine.docker,
    { origin, healthPath, timeoutMs, containerName },
    signal,
  )
  const beside = [...clonesIn(whole), ...peers.map(({ name }) => name)]
  return {
    containers: [containerName, ...beside],
    sql: guestSqlOf(launchedForkSql(sql, whole), images),
  }
}

/** Stand in for `peer` on the pod's `network`: its names answer there, and each of its ports leads to a clone's relay. */
async function startPeer(
  engine: VmGuestEngine,
  { name, aliases, ports }: GuestPeer,
  { network, image }: { readonly network: string; readonly image: string },
  signal: AbortSignal,
): Promise<void> {
  const argv = [
    ...['run', '-d', '--pull=never', '--name', name, '--network', network],
    ...aliases.flatMap(alias => ['--network-alias', alias]),
    ...['--user', DEFAULT_UNPRIVILEGED_LAB_USER, '--cap-drop', 'ALL'],
    ...['--security-opt', 'no-new-privileges:true', '--read-only', ...UNLOGGED],
    ...['--entrypoint', 'sleep', '--', image, 'infinity'],
  ]
  assertSandboxRuleArgv(argv, 'lab')
  await engine.docker(argv, signal)
  const { pid } = await endpointOf(engine, name, signal)
  for (const { port, relayPort } of ports)
    await engine.routePeer({ pid, port, relayIp: VM_GUEST_RELAY_IP, relayPort }, signal)
}

/** Put the copy of every sibling's volumes in the guest, each owned by the one user that wrote it (a shared one, once). */
async function importSiblings(
  transfer: PodTransfer,
  { s0, relayImage }: SnapshotCandidate,
): Promise<void> {
  const users = new Map(s0.siblings.flatMap(s => s.mounts.map(m => [m.volume, s.user] as const)))
  for (const [volume, user] of users)
    await transfer.volume({ volume, user, ...asMountClone(relayImage), mountedAt: FROM_DIR })
}

/**
 * The `S_0` copy of every app mount, which the pod mounts as it is (nothing else in the guest reads it); and the live
 * mounts the pod goes without, the run's sentinel binds.
 */
async function importAppMounts(
  { target, s0, relayImage, sentinelSpec }: SnapshotCandidate,
  transfer: PodTransfer,
  db: ForkDb,
): Promise<Pick<ForkRunInput, 'ownMounts' | 'droppedMounts'>> {
  const { forkUser: user } = target
  const rewrite = db.kind === 'sqlite' ? db.staging.rewrite : null
  const cloned = rewrite?.kind === 'exact_volume_clone' ? rewrite.volume : null
  const { primaryMounts: mounts, replacedMounts } = admissionMounts(target.mounts, {
    ...{ cloned, sentinel: sentinelSpec },
  })
  const carried = new Set([...mounts, ...replacedMounts])
  const droppedMounts = target.mounts.filter(mount => !carried.has(mount))
  const laidOut = asMountClone(relayImage)
  const imported = new Set<string>()
  const ownMounts: ForkOwnMount[] = []
  for (const live of mounts) {
    const frozen = frozenMountOf(s0.appMounts, live)
    if (frozen === undefined) throw new Error(`the target changed: S_0 has no ${live.target}`)
    const shared = frozen.kind === 'shared'
    const volume = shared ? frozen.live.name : frozen.volume
    // A copy already is laid out as a mount's clone; the guest's copy of a shared volume becomes one.
    if (!imported.has(volume))
      await transfer.volume({
        volume,
        user,
        ...laidOut,
        ...(shared ? {} : { mountedAt: FROM_DIR }),
      })
    imported.add(volume)
    ownMounts.push(ownMountIn(volume, live))
  }
  return { ownMounts, droppedMounts }
}

/** The databases {@link importDatabases} put in a guest. */
export interface ImportedDatabases {
  /** The app's binding to its SQLite volume; `null`: bound later (a staged or sibling's file, a cloned server) or no database. */
  readonly bound: BoundForkDb | null
  /** Every frozen server, its `layout` the one its volume has in the guest. */
  readonly servers: readonly ClonedServerS0[]
}

/**
 * Put every frozen database volume in the guest. A SQLite volume is the pod's only copy, so the app `containerName` mounts
 * it as it is; a server's is the `S_0` its clone in the guest is copied from. A host-staged SQLite file follows its own
 * copy.
 */
export async function importDatabases(
  transfer: Pick<PodTransfer, 'volume' | 'seededRoot'>,
  db: ForkDb,
  app: { readonly image: string; readonly relayImage: string; readonly containerName: string },
): Promise<ImportedDatabases> {
  if (db.kind === 'none') return { bound: null, servers: [] }
  if (db.kind === 'cloned_server') {
    const servers: ClonedServerS0[] = []
    for (const s0 of db.servers) {
      const { image, user, dataMount: dir } = s0.spec
      const data = { volume: s0.volume, user, seed: { image, dir } }
      servers.push({ ...s0, layout: await importData(transfer, data, app.relayImage) })
    }
    return { bound: null, servers }
  }
  const { s0, staging } = db
  if (staging.kind !== 'in_place') return { bound: null, servers: [] }
  if (s0.copy.kind !== 'volume') throw new Error('S_0 of a volume-backed SQLite is in no volume')
  const { volume } = s0.copy
  const { user, dataDir } = staging.rewrite.volume
  const data = { volume, user, seed: { image: app.image, dir: dataDir } }
  const layout = await importData(transfer, data, app.relayImage)
  return { bound: bindVolumeClone(staging.rewrite, app.containerName, volume, layout), servers: [] }
}

/** Copy one data volume in: at its root where `user` owns the root `seed` gives it, else as a mount's clone. */
async function importData(
  transfer: Pick<PodTransfer, 'volume' | 'seededRoot'>,
  { volume, user, seed }: Pick<VolumeImport, 'volume' | 'user' | 'seed'>,
  relayImage: string,
): Promise<LabDataCloneLayout> {
  const root = await transfer.seededRoot({ user, seed })
  switch (root) {
    case 'own':
      await transfer.volume({ volume, user, seed, entry: '.', mountedAt: FROM_DIR })
      return 'volume_root'
    case 'foreign':
      await transfer.volume({ volume, user, ...asMountClone(relayImage) })
      return 'clone_subpath'
    default:
      return assertNever(root)
  }
}

/** Lays a whole volume out in the guest as a mount's clone: under a directory the writer makes in the relay image's `/tmp`. */
const asMountClone = (relayImage: string): Pick<VolumeImport, 'seed' | 'entry' | 'mountedAt'> => ({
  seed: { image: relayImage, dir: LAB_MOUNT_CLONE_ROOT },
  entry: LAB_MOUNT_CLONE_SUBPATH,
  mountedAt: posix.join(FROM_DIR, LAB_MOUNT_CLONE_SUBPATH),
})

/** The staged mount of a pod's own SQLite file, with the file in the guest instead of on the host. */
async function stageInGuest(
  transfer: PodTransfer,
  { staged, sql }: BoundForkDb,
  user: string,
): Promise<StagedForkMount> {
  switch (staged.kind) {
    case 'none':
      return staged
    case 'dir': {
      const conn = sql.kind === 'sql' ? sql.connections[0] : undefined
      if (conn?.engine !== 'sqlite') throw new Error('only a SQLite file is ever staged')
      await transfer.file(join(staged.hostDir, posix.basename(conn.file)), user)
      return { kind: 'dir', hostDir: VM_GUEST_STAGE_DIR }
    }
    case 'file':
      return { ...staged, hostFile: await transfer.file(staged.hostFile, user) }
    default:
      return assertNever(staged)
  }
}

/** The guest's pid of `container`, and its address on the one network it is on. */
async function endpointOf(
  engine: VmGuestEngine,
  container: string,
  signal: AbortSignal,
): Promise<{ readonly pid: number; readonly ip: string }> {
  const format = '[{{json .State.Pid}},{{json .NetworkSettings.Networks}}]'
  const argv = ['inspect', '--type', 'container', '--format', format, container]
  assertSandboxRuleArgv(argv, 'lab')
  const [pid, networks] = inspected.parse(JSON.parse(await engine.docker(argv, signal)))
  const [endpoint, ...others] = Object.values(networks)
  if (endpoint === undefined || others.length > 0)
    throw new Error(`${container} is on ${others.length + (endpoint ? 1 : 0)} networks, not one`)
  return { pid, ip: endpoint.IPAddress }
}

/** The candidate's stack as `RunForkTemplate` captures it, with a stand-in for each of `peers`. */
export function snapshotPodOf(
  candidate: SnapshotCandidate,
  guest: VmGuestContract,
  peers: readonly GuestPeer[],
): SnapshotPod {
  const { s0, target, relayImage } = candidate
  const servers = serversOf(s0.sql).map(({ spec }) => spec.image)
  const siblings = s0.siblings.map(({ image }) => image)
  return {
    guest,
    backend: backendOf(s0),
    images: [...new Set([target.image, ...servers, ...siblings, relayImage])],
    // Freezing `S_0` ran the same client ladder on the same image: a host without the helper never needed it.
    cachedImages: s0.sql.kind === 'sqlite' ? [SQLITE_HELPER_IMAGE] : [],
    start: (engine, signal, images) => startPod(candidate, engine, signal, images, peers),
  }
}
