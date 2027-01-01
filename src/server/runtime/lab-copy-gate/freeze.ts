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
import {
  answering,
  flushServer,
  seesEveryDatabase,
  serverDataFolder,
  serverDigest,
  serverEngineOf,
  serverLoginsOf,
  sqliteCheckOf,
  unlessLocked,
} from './databases.ts'
import type { ServerLogin } from './databases.ts'
import { measuring } from './engine.ts'
import { appFolderVolumeOf, containersOf } from './lab-record.ts'
import type { RecordedLab } from './lab-record.ts'
import { isUnder, named, originalOf, runOf, stateOf } from './original.ts'
import type { Original, OriginalMount } from './original.ts'
import { Refused, asList, asRecord, asText } from './refusal.ts'
import { bytesOf, demandDisk, demandMemory } from './room.ts'
import type { Room } from './room.ts'
import { databasesOf, inReader, namesUnsafeJournal, ownSqliteFiles } from './sqlite-files.ts'
import type { AppMount, SqliteFile } from './sqlite-files.ts'
import { sqliteFilesIn } from './tar-files.ts'
import { keptFolder } from './workshop.ts'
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
): Promise<'data' | 'app_folder'> {
  const { Driver, Options } = asRecord(await engine.get(['volumes', volume]))
  const options = asRecord(Options)
  if (Driver === 'local' && volume === appFolderVolumeOf(lab) && bindsFolder(options))
    return 'app_folder'
  if (options.type === 'tmpfs')
    throw new Refused('data_in_memory', 'The lab keeps data in a volume that is only in memory.')
  if (Driver !== 'local' || Object.keys(options).length > 0)
    throw new Refused(
      'data_on_host_path',
      'The lab keeps data in a volume that is a folder of the computer or lies outside it.',
    )
  return 'data'
}

/** Refuses a volume that a container outside the lab writes to, or could at any moment. */
async function checkWriters(
  { engine }: Workshop,
  volume: string,
  lab: ReadonlySet<string>,
): Promise<void> {
  const status = ['running', 'paused', 'restarting']
  const filters = JSON.stringify({ volume: [volume], status })
  const users = asList(await engine.get(['containers', 'json'], { filters })).map(asRecord)
  const writes = (raw: unknown): boolean => {
    const { Name, RW } = asRecord(raw)
    return Name === volume && RW !== false
  }
  if (users.some(user => !lab.has(asText(user.Id)) && asList(user.Mounts).some(writes)))
    throw new Refused(
      'shared_with_another_container',
      'A container outside the lab writes to the data of the lab, so a pause does not hold it still.',
    )
}

/** What a container uses, without the file contents the kernel would give up at once. */
async function memoryOf({ engine }: Workshop, container: string): Promise<number> {
  const query = { stream: 'false', 'one-shot': 'true' }
  const answer = asRecord(await engine.get(['containers', container, 'stats'], query))
  const { usage, stats } = asRecord(answer.memory_stats)
  const { inactive_file: spare } = asRecord(stats)
  if (typeof usage !== 'number') throw new Error('the engine names no memory use of a container')
  return usage - (typeof spare === 'number' ? spare : 0)
}

/** Kovo's Firebase sign-in service in a lab (`packages/cli/src/lab-firebase-names.mjs`, which the server image does not have). */
const FIREBASE_SERVICE = 'kovo-firebase'

/**
 * Why a lab that runs `services` beside its app has no copies. The label only picks the words: the lab is refused either way.
 */
async function otherService({ engine }: Workshop, services: readonly string[]): Promise<Refused> {
  const filters = JSON.stringify({ label: [`com.docker.compose.service=${FIREBASE_SERVICE}`] })
  const found = asList(await engine.get(['containers', 'json'], { filters })).map(asRecord)
  return new Refused(
    'other_service',
    found.some(({ Id }) => services.includes(asText(Id)))
      ? "The lab runs Kovo's Firebase sign-in service, which Kovo cannot copy yet. Without it the app of a copy could check no sign-in."
      : 'The lab runs something beside one app and one database that Kovo can copy.',
  )
}

/** `turns`: called when the lab begins to stand still, and when it goes on. */
export async function freeze(
  shop: Workshop,
  recorded: RecordedLab,
  id: FrozenId,
  room: Room,
  signal: AbortSignal,
  turns: () => void,
): Promise<{ readonly frozen: Frozen; readonly answer: LabCopyAnswer }> {
  const { engine } = shop
  const owner: Owner = { lab: recorded.lab, id }
  const [service, ...more] = recorded.services
  if (more.length > 0) throw await otherService(shop, recorded.services)

  const inspected = async (container: string): Promise<unknown> => {
    const doc = await engine.get(['containers', container, 'json'])
    const { running, paused } = stateOf(doc)
    if (running && !paused) return doc
    throw new Refused('lab_not_running', 'A container of the lab is stopped or paused.')
  }
  const app = originalOf(await inspected(recorded.app.container), 'app')
  const server = service === undefined ? null : originalOf(await inspected(service), 'database')
  const kind = server === null ? null : serverEngineOf(server.env)
  if (server !== null && kind === null) throw await otherService(shop, recorded.services)
  for (const container of recorded.kovo) await inspected(container)

  const originals = server === null ? [app] : [app, server]
  const all = new Set(containersOf(recorded))
  const shared = new Set<string>()
  const trees = new Map<string, { from: { container: string; path: string }; base: string }>()
  for (const original of originals)
    for (const mount of original.mounts) {
      if (mount.kind === 'volume') {
        const kind = await volumeKind(shop, recorded.lab, mount.volume)
        if (kind === 'data') {
          await checkWriters(shop, mount.volume, all)
          shared.add(mount.volume)
        } else if (!mount.readOnly)
          throw new Refused(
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
    let refused: unknown = null
    for (const as of await serverLoginsOf(engine, server, kind, signal)) {
      const ask = () => serverDataFolder(engine, server.id, as, signal)
      let folder: string
      try {
        folder = posix.normalize(await answering(ask, OF_THE_LAB, shop.log, signal))
      } catch (err) {
        signal.throwIfAborted()
        refused = err
        continue
      }
      if (server.inMemory.some(place => isUnder(folder, place)))
        throw new Refused('data_in_memory', 'The database keeps its data only in memory.')
      login = { server, as }
      break
    }
    if (login === null) throw refused
    if (!seesEveryDatabase(login.as))
      throw new Refused(
        'data_not_all_visible',
        'The lab names no database login that sees everything, so Kovo cannot check a copy of it. Name the root password.',
      )
  }
  let memoryBytes = 0
  for (const original of originals) memoryBytes += await memoryOf(shop, original.id)
  // What a copy will ask for. Without it nothing could run on the frozen data, so the lab need not stand still for that.
  demandMemory(room, memoryBytes)
  let diskBytes = 0
  for (const original of originals) {
    const from = [...trees.values()].filter(tree => tree.from.container === original.id)
    const folders = from.map(tree => tree.from.path)
    diskBytes += await bytesOf(shop, owner, original, folders, signal)
  }
  demandDisk(room, diskBytes)

  const volumes: string[] = []
  for (const at of [...trees.keys()].keys()) volumes.push(await shop.volume(owner, `data${at}`))
  const keeper = await shop.keeper(owner, volumes)
  signal.throwIfAborted()

  const before = performance.now()
  turns()
  const standing = shop.whilePaused([...all], signal, async pause => {
    await pause([...all].filter(container => container !== service))
    let digest = ''
    if (login !== null) {
      const { server: from, as } = login
      digest = await answering(
        () =>
          unlessLocked(engine, from.id, as, signal, async within => {
            await flushServer(engine, from.id, as, within)
            return serverDigest(engine, from.id, as, within)
          }),
        OF_THE_LAB,
        shop.log,
        signal,
      )
      await pause([from.id])
    }
    const copying = [...trees.values()].map(({ from }, at) =>
      engine.copyTree(from, { container: keeper, dir: keptFolder(at) }, signal),
    )
    // A database's lock files or an app's cache: something in a container's own files always changed.
    const imaging = originals.map(({ part, id: container }) => shop.imageOf(owner, part, container))
    await Promise.allSettled([...copying, ...imaging])
    const copied = await Promise.all(copying)
    const images = await Promise.all(imaging)
    for (const original of originals) {
      const doc = await engine.get(['containers', original.id, 'json'])
      if (!stateOf(doc).paused || runOf(doc) !== original.run)
        throw new Refused('pause_broken', 'The lab did not stand still while its data was copied.')
    }
    // One may have started since the first look.
    for (const volume of shared) await checkWriters(shop, volume, all)
    return { digest, copied, images }
  })
  const cut = await standing.finally(turns)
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
  const verified = async (at: number, base: string): Promise<string[]> => {
    const tar = await engine.archive(keeper, `${keptFolder(at)}/${base}`, signal)
    const { stream, result } = measuring(tar)
    const files = await sqliteFilesIn(stream)
    if (result().sha256 !== cut.copied[at]?.sha256)
      throw new Refused('copy_differs', "The copy of the lab's data is not what the lab held.")
    return files
  }
  const mounted = new Map<number, readonly string[]>()
  const bases = [...trees.values()].map(({ base }) => base)
  for (const [at, base] of bases.entries()) mounted.set(at, await verified(at, base))
  const body = { ...app.config, Image: appPart.image, HostConfig: { NetworkMode: 'none' } }
  const files = await shop.container(owner, 'files', body)
  const own = await ownSqliteFiles(engine, files, signal)
  const { databases, leftOut } = databasesOf(app, appPart.mounts, own, mounted)
  const sqlite = databases.map(({ name, tree, path }) => ({
    name,
    at:
      tree === null
        ? { container: files, path }
        : { container: keeper, path: `${keptFolder(tree)}/${bases[tree]}${path}` },
  })) satisfies SqliteFile[]
  if (login === null && sqlite.length === 0)
    throw new Refused(
      'no_database_on_disk',
      leftOut.length === 0
        ? 'Kovo found no database of the lab on disk. One that is only in memory cannot be copied.'
        : 'Kovo found SQLite files only where an app keeps no data. If one is its database, name it in a setting of the app.',
    )
  if (sqlite.length > 0 && namesUnsafeJournal(app))
    throw new Refused(
      'data_unsafe_to_copy',
      'The app writes its SQLite database without a journal on disk, so there is no safe moment to copy it.',
    )
  const checks = await inReader(
    shop,
    owner,
    signal,
    take => take(sqlite),
    (reader, file) => sqliteCheckOf(engine, reader, file, signal),
  )
  if (checks.includes('damaged'))
    throw new Refused(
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
  const notChecked = sqlite.flatMap(({ name }, at) => (checks[at] === 'not_checked' ? [name] : []))
  const answer = {
    kind: 'frozen',
    frozen: id,
    pausedMs,
    copiedBytes,
    startsEmpty,
    leftOut,
    notChecked,
  } as const
  return { frozen, answer }
}
