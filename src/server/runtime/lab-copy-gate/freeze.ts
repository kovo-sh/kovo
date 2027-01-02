/**
 * `freeze` (`layer: runtime`): the lab's data as of one moment, copied while every container of the lab stands still.
 *
 *   1. Look at the lab and refuse what cannot be copied whole, or what there is no memory or disk for. Nothing is paused yet.
 *   2. Pause the app and Kovo's own containers. Nobody writes to the database now, so its rows can be counted (one hash
 *      over all of them) and it can write down what it still holds in memory. Then pause the database as well.
 *   3. Copy every mount through the engine, and the containers' own files as images. Let everything go on.
 *   4. Read the copies back: each must be byte for byte what step 3 read. A copy whose database then answers with
 *      other rows than step 2 counted never counts as one (`copy.ts`). Nobody counts the rows of a SQLite file, so SQLite
 *      itself looks each one over instead. The answer names those that it could not check.
 */
import { posix } from 'node:path'
import type { FrozenId, LabCopyAnswer, LabName } from '../../../domain/lab-copies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { flatMapResult, isErr, mapResult, ok } from '../../core/fx/result.ts'
import type { Err, Result } from '../../core/fx/result.ts'
import {
  answering,
  flushServer,
  seesEveryDatabase,
  serverDataFolder,
  serverDigest,
  serverEngineOf,
  serverLoginsOf,
  sqliteCheckCommand,
  sqliteCheckIn,
  unlessLocked,
} from './databases.ts'
import type { ServerLogin } from './databases.ts'
import { measuring } from './engine.ts'
import type { EngineFault, TreeCopy } from './engine.ts'
import { appFolderVolumeOf, containersOf } from './lab-record.ts'
import type { RecordedLab } from './lab-record.ts'
import { isUnder, named, originalOf, runOf, stateOf } from './original.ts'
import type { Original, OriginalMount, Part } from './original.ts'
import { asList, asRecord, asText, refused } from './refusal.ts'
import type { Undone } from './refusal.ts'
import { bytesOf, demandDisk, demandMemory } from './room.ts'
import type { Room } from './room.ts'
import { databasesOf, inReader, namesUnsafeJournal, ownSqliteFiles } from './sqlite-files.ts'
import type { AppMount, SqliteFile } from './sqlite-files.ts'
import { sqliteFilesIn } from './tar-files.ts'
import { keptFolder, settled } from './workshop.ts'
import type { Owner, Workshop } from './workshop.ts'

/** One mounted file or folder of the lab, once however many containers mount it. */
interface FrozenTree {
  /** The end of its path: what the engine calls its copy inside the volume. */
  readonly base: string
  readonly sha256: string
  readonly bytes: number
}

/** One container of the lab as its copies are started. */
export interface FrozenPart {
  readonly original: Original
  readonly image: string
  readonly mounts: readonly AppMount[]
}

export type FrozenDatabase =
  | {
      readonly kind: 'server'
      readonly part: FrozenPart
      readonly login: ServerLogin
      /** Over every row it held when it stood still. */
      readonly digest: string
    }
  /** In files of the app's container. */
  | { readonly kind: 'sqlite' }

export interface Frozen {
  readonly owner: Owner
  /** The lab as it was recorded then. A lab that was started anew has other containers. */
  readonly recorded: RecordedLab
  readonly app: FrozenPart
  readonly port: number
  readonly database: FrozenDatabase
  readonly trees: readonly FrozenTree[]
  /** The container that holds the volume of each tree, by number. */
  readonly keeper: string
  /** What the lab's app and database used when they were frozen: what a copy needs too. */
  readonly memoryBytes: number
}

/** What was taken of a lab while it stood still. */
interface Cut {
  readonly digest: string
  readonly copied: readonly TreeCopy[]
  readonly images: readonly string[]
}

const OF_THE_LAB =
  "The lab's database does not answer Kovo's questions with the login the lab gives it."

const treeKey = (original: Original, mount: OriginalMount): string =>
  mount.kind === 'volume'
    ? JSON.stringify([mount.volume, mount.subpath])
    : JSON.stringify([original.id, mount.target])

/** The options `kovo lab boot` makes the volume of the app's folder with, and no others. */
const bindsFolder = (options: Record<string, unknown>): boolean =>
  Object.keys(options).sort().join() === 'device,o,type' &&
  options.type === 'none' &&
  options.o === 'bind' &&
  posix.isAbsolute(asText(options.device))

/**
 * What a volume is: `data` of the lab in a plain folder of the engine, or the folder of the app on the computer, whose files
 * count as the computer's own like any other the lab mounts. Refuses any other. The engine alone says so: the name counts only
 * together with the options.
 */
async function volumeKind(
  { engine }: Workshop,
  lab: LabName,
  volume: string,
): Promise<Result<'data' | 'app_folder', Undone>> {
  const seen = await engine.get(['volumes', volume])
  if (isErr(seen)) return seen
  const { Driver, Options } = asRecord(seen.value)
  const options = asRecord(Options)
  if (Driver === 'local' && volume === appFolderVolumeOf(lab) && bindsFolder(options))
    return ok('app_folder')
  if (options.type === 'tmpfs')
    return refused('data_in_memory', 'The lab keeps data in a volume that is only in memory.')
  if (Driver !== 'local' || Object.keys(options).length > 0)
    return refused(
      'data_on_host_path',
      'The lab keeps data in a volume that is a folder of the computer or lies outside it.',
    )
  return ok('data')
}

/** Refuses a volume that a container outside the lab writes to, or could at any moment. */
async function checkWriters(
  { engine }: Workshop,
  volume: string,
  lab: ReadonlySet<string>,
): Promise<Result<void, Undone>> {
  const status = ['running', 'paused', 'restarting']
  const filters = JSON.stringify({ volume: [volume], status })
  const listed = await engine.get(['containers', 'json'], { filters })
  if (isErr(listed)) return listed
  const users = asList(listed.value).map(asRecord)
  const writes = (raw: unknown): boolean => {
    const { Name, RW } = asRecord(raw)
    return Name === volume && RW !== false
  }
  return users.some(user => !lab.has(asText(user.Id)) && asList(user.Mounts).some(writes))
    ? refused(
        'shared_with_another_container',
        'A container outside the lab writes to the data of the lab, so a pause does not hold it still.',
      )
    : ok(undefined)
}

/** What a container uses, without the file contents the kernel would give up at once. */
async function memoryOf(
  { engine }: Workshop,
  container: string,
): Promise<Result<number, EngineFault>> {
  const query = { stream: 'false', 'one-shot': 'true' }
  const answer = await engine.get(['containers', container, 'stats'], query)
  if (isErr(answer)) return answer
  const { usage, stats } = asRecord(asRecord(answer.value).memory_stats)
  const { inactive_file: spare } = asRecord(stats)
  if (typeof usage !== 'number') throw new Error('the engine names no memory use of a container')
  return ok(usage - (typeof spare === 'number' ? spare : 0))
}

/** Kovo's Firebase sign-in service in a lab (`packages/cli/src/lab-firebase-names.mjs`, which the server image does not have). */
const FIREBASE_SERVICE = 'kovo-firebase'

/**
 * Why a lab that runs `services` beside its app has no copies. The label only picks the words: the lab is refused either way.
 */
async function otherService(
  { engine }: Workshop,
  services: readonly string[],
): Promise<Err<Undone>> {
  const filters = JSON.stringify({ label: [`com.docker.compose.service=${FIREBASE_SERVICE}`] })
  const found = await engine.get(['containers', 'json'], { filters })
  if (isErr(found)) return found
  return refused(
    'other_service',
    asList(found.value)
      .map(asRecord)
      .some(({ Id }) => services.includes(asText(Id)))
      ? "The lab runs Kovo's Firebase sign-in service, which Kovo cannot copy yet. Without it the app of a copy could check no sign-in."
      : 'The lab runs something beside one app and one database that Kovo can copy.',
  )
}

/** The first of `logins` the database answers to, with the folder it keeps its data in. */
async function opening(
  shop: Workshop,
  container: string,
  [as, next, ...rest]: readonly [ServerLogin, ...ServerLogin[]],
  signal: AbortSignal,
): Promise<Result<{ readonly as: ServerLogin; readonly folder: string }, Undone>> {
  const ask = () => serverDataFolder(shop.engine, container, as, signal)
  const folder = await answering(ask, OF_THE_LAB, shop.log, signal)
  if (!isErr(folder)) return ok({ as, folder: posix.normalize(folder.value) })
  switch (folder.error.kind) {
    case 'refused':
      return next === undefined ? folder : opening(shop, container, [next, ...rest], signal)
    case 'said_no':
    case 'missing':
    case 'unanswered':
      return folder
    default:
      return assertNever(folder.error)
  }
}

/** `turns`: called when the lab begins to stand still, and when it goes on. */
export async function freeze(
  shop: Workshop,
  recorded: RecordedLab,
  id: FrozenId,
  room: Room,
  signal: AbortSignal,
  turns: () => void,
): Promise<Result<{ readonly frozen: Frozen; readonly answer: LabCopyAnswer }, Undone>> {
  const { engine } = shop
  const owner: Owner = { lab: recorded.lab, id }
  const [service, ...more] = recorded.services
  if (more.length > 0) return otherService(shop, recorded.services)

  const inspected = async (container: string): Promise<Result<unknown, Undone>> => {
    const doc = await engine.get(['containers', container, 'json'])
    if (isErr(doc)) return doc
    const { running, paused } = stateOf(doc.value)
    if (running && !paused) return doc
    return refused('lab_not_running', 'A container of the lab is stopped or paused.')
  }
  const originalIn = async (container: string, part: Part): Promise<Result<Original, Undone>> =>
    flatMapResult(await inspected(container), (doc): Result<Original, Undone> =>
      originalOf(doc, part),
    )
  const ofApp = await originalIn(recorded.app.container, 'app')
  if (isErr(ofApp)) return ofApp
  const app = ofApp.value
  const ofServer = service === undefined ? ok(null) : await originalIn(service, 'database')
  if (isErr(ofServer)) return ofServer
  const server = ofServer.value
  const kind = server === null ? null : serverEngineOf(server.env)
  if (server !== null && kind === null) return otherService(shop, recorded.services)
  for (const container of recorded.kovo) {
    const doc = await inspected(container)
    if (isErr(doc)) return doc
  }

  const originals = server === null ? [app] : [app, server]
  const all = new Set(containersOf(recorded))
  const shared = new Set<string>()
  const trees = new Map<string, { from: { container: string; path: string }; base: string }>()
  for (const original of originals)
    for (const mount of original.mounts) {
      if (mount.kind === 'volume') {
        const kind = await volumeKind(shop, recorded.lab, mount.volume)
        if (isErr(kind)) return kind
        if (kind.value === 'data') {
          const alone = await checkWriters(shop, mount.volume, all)
          if (isErr(alone)) return alone
          shared.add(mount.volume)
        } else if (!mount.readOnly)
          return refused(
            'data_on_host_path',
            `${named(original.part)} may write to the app's own folder on the computer, or to a path in it. ` +
              'In the lab file, mount that path read-only, and use a named volume for what is written.',
          )
      }
      const { target } = mount
      const tree = { from: { container: original.id, path: target }, base: posix.basename(target) }
      const key = treeKey(original, mount)
      if (!trees.has(key)) trees.set(key, tree)
    }

  let login: { readonly server: Original; readonly as: ServerLogin } | null = null
  if (server !== null && kind !== null) {
    const logins = await serverLoginsOf(engine, server, kind, signal)
    if (isErr(logins)) return logins
    const open = await opening(shop, server.id, logins.value, signal)
    if (isErr(open)) return open
    const { as, folder } = open.value
    if (server.inMemory.some(place => isUnder(folder, place)))
      return refused('data_in_memory', 'The database keeps its data only in memory.')
    login = { server, as }
    if (!seesEveryDatabase(as))
      return refused(
        'data_not_all_visible',
        'The lab names no database login that sees everything, so Kovo cannot check a copy of it. Name the root password.',
      )
  }
  let memoryBytes = 0
  for (const original of originals) {
    const used = await memoryOf(shop, original.id)
    if (isErr(used)) return used
    memoryBytes += used.value
  }
  // What a copy will ask for. Without it nothing could run on the frozen data, so the lab need not stand still for that.
  const memory = demandMemory(room, memoryBytes)
  if (isErr(memory)) return memory
  let diskBytes = 0
  for (const original of originals) {
    const from = [...trees.values()].filter(tree => tree.from.container === original.id)
    const folders = from.map(tree => tree.from.path)
    const bytes = await bytesOf(shop, owner, original, folders, signal)
    if (isErr(bytes)) return bytes
    diskBytes += bytes.value
  }
  const disk = demandDisk(room, diskBytes)
  if (isErr(disk)) return disk

  const volumes: string[] = []
  for (const at of [...trees.keys()].keys()) {
    const volume = await shop.volume(owner, `data${at}`)
    if (isErr(volume)) return volume
    volumes.push(volume.value)
  }
  const kept = await shop.keeper(owner, volumes)
  if (isErr(kept)) return kept
  const keeper = kept.value
  signal.throwIfAborted()

  const before = performance.now()
  turns()
  const standing = shop.whilePaused<Cut, Undone>([...all], signal, async pause => {
    const quiet = await pause([...all].filter(container => container !== service))
    if (isErr(quiet)) return quiet
    let digest = ''
    if (login !== null) {
      const { server: from, as } = login
      const counted = await answering(
        () =>
          unlessLocked(engine, from.id, as, signal, async within => {
            const flushed = await flushServer(engine, from.id, as, within)
            return isErr(flushed) ? flushed : serverDigest(engine, from.id, as, within)
          }),
        OF_THE_LAB,
        shop.log,
        signal,
      )
      if (isErr(counted)) return counted
      digest = counted.value
      const still = await pause([from.id])
      if (isErr(still)) return still
    }
    const copying = [...trees.values()].map(({ from }, at) =>
      engine.copyTree(from, { container: keeper, dir: keptFolder(at) }, signal),
    )
    // A database's lock files or an app's cache: something in a container's own files always changed.
    const imaging = originals.map(({ part, id: container }) => shop.imageOf(owner, part, container))
    await Promise.allSettled([...copying, ...imaging])
    const copied = await settled(copying)
    if (isErr(copied)) return copied
    const images = await settled(imaging)
    if (isErr(images)) return images
    for (const original of originals) {
      const doc = await engine.get(['containers', original.id, 'json'])
      if (isErr(doc)) return doc
      if (!stateOf(doc.value).paused || runOf(doc.value) !== original.run)
        return refused('pause_broken', 'The lab did not stand still while its data was copied.')
    }
    // One may have started since the first look.
    for (const volume of shared) {
      const alone = await checkWriters(shop, volume, all)
      if (isErr(alone)) return alone
    }
    return ok({ digest, copied: copied.value, images: images.value })
  })
  const stood = await standing.finally(turns)
  if (isErr(stood)) return stood
  const cut = stood.value
  const pausedMs = Math.round(performance.now() - before)

  const keys = [...trees.keys()]
  const partOf = (original: Original, image = ''): FrozenPart => ({
    ...{ original, image },
    mounts: original.mounts.map(mount => ({
      tree: keys.indexOf(treeKey(original, mount)),
      target: mount.target,
      readOnly: mount.kind === 'host_file' || mount.readOnly,
    })),
  })
  const [appImage, serverImage] = cut.images
  const appPart = partOf(app, appImage)

  /** Reads one tree back whole: it must be what was read off the lab. Answers the SQLite files in it. */
  const verified = async (at: number, base: string): Promise<Result<string[], Undone>> => {
    const tar = await engine.archive(keeper, `${keptFolder(at)}/${base}`, signal)
    if (isErr(tar)) return tar
    const { stream, result } = measuring(tar.value)
    const files = await sqliteFilesIn(stream)
    if (result().sha256 !== cut.copied[at]?.sha256)
      return refused('copy_differs', "The copy of the lab's data is not what the lab held.")
    return ok(files)
  }
  const mounted = new Map<number, readonly string[]>()
  const bases = [...trees.values()].map(({ base }) => base)
  for (const [at, base] of bases.entries()) {
    const found = await verified(at, base)
    if (isErr(found)) return found
    mounted.set(at, found.value)
  }
  const body = { ...app.config, Image: appPart.image, HostConfig: { NetworkMode: 'none' } }
  const made = await shop.container(owner, 'files', body)
  if (isErr(made)) return made
  const files = made.value
  const own = await ownSqliteFiles(engine, files, signal)
  if (isErr(own)) return own
  const { databases, leftOut } = databasesOf(app, appPart.mounts, own.value, mounted)
  const sqlite = databases.map(({ name, tree, path }) => ({
    name,
    at:
      tree === null
        ? { container: files, path }
        : { container: keeper, path: `${keptFolder(tree)}/${bases[tree]}${path}` },
  })) satisfies SqliteFile[]
  if (login === null && sqlite.length === 0)
    return refused(
      'no_database_on_disk',
      leftOut.length === 0
        ? 'Kovo found no database of the lab on disk. One that is only in memory cannot be copied.'
        : 'Kovo found SQLite files only where an app keeps no data. If one is its database, name it in a setting of the app.',
    )
  if (sqlite.length > 0 && namesUnsafeJournal(app))
    return refused(
      'data_unsafe_to_copy',
      'The app writes its SQLite database without a journal on disk, so there is no safe moment to copy it.',
    )
  const checks = await inReader(
    shop,
    owner,
    signal,
    take => take(sqlite),
    async (reader, file) =>
      mapResult(await engine.exec(reader, sqliteCheckCommand(file), signal), sqliteCheckIn),
  )
  if (isErr(checks)) return checks
  if (checks.value.includes('damaged'))
    return refused(
      'data_unsafe_to_copy',
      'SQLite finds a database file of the lab broken. The app may have been in the middle of a write.',
    )
  const database: FrozenDatabase =
    login === null
      ? { kind: 'sqlite' }
      : {
          kind: 'server',
          part: partOf(login.server, serverImage),
          login: login.as,
          digest: cut.digest,
        }
  const frozen: Frozen = {
    ...{ owner, recorded, app: appPart, port: recorded.app.port, database, keeper, memoryBytes },
    trees: [...trees.values()].map(({ base }, at) => ({
      base,
      sha256: cut.copied[at]?.sha256 ?? '',
      bytes: cut.copied[at]?.bytes ?? 0,
    })),
  }
  const copiedBytes = cut.copied.reduce((sum, { bytes }) => sum + bytes, 0)
  // The engine's own `/dev` holds no data of anybody's.
  const startsEmpty = app.inMemory.filter(folder => folder !== '/dev')
  const notChecked = sqlite.flatMap(({ name }, at) =>
    checks.value[at] === 'not_checked' ? [name] : [],
  )
  const answer = {
    kind: 'frozen',
    frozen: id,
    pausedMs,
    copiedBytes,
    startsEmpty,
    leftOut,
    notChecked,
  } as const
  return ok({ frozen, answer })
}
