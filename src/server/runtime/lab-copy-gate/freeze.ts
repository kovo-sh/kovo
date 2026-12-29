/**
 * `freeze` (`layer: runtime`): the lab's data as of one moment, copied while every container of the lab stands still.
 *
 *   1. Look at the lab and refuse what cannot be copied whole. Nothing is paused yet.
 *   2. Pause the app and Kovo's own containers. Nobody writes to the database now, so its rows can be counted (one hash
 *      over all of them) and it can write down what it still holds in memory. Then pause the database as well.
 *   3. Copy every mount through the engine, and the files of a container that changed, as an image. Let everything go on.
 *   4. Read the copies back: each must be byte for byte what step 3 read. A copy whose database then answers with
 *      other rows than step 2 counted never counts as one (`copy.ts`).
 */
import { posix } from 'node:path'
import type { FrozenId, LabCopyAnswer } from '../../../domain/lab-copies.ts'
import {
  flushServer,
  serverDataFolder,
  serverDigest,
  serverEngineOf,
  serverLoginOf,
  sqliteFilesIn,
} from './databases.ts'
import type { ServerLogin } from './databases.ts'
import { measuring } from './engine.ts'
import type { RecordedLab } from './lab-record.ts'
import { originalOf, runOf, stateOf } from './original.ts'
import type { Original, OriginalMount, Part } from './original.ts'
import { Refused, asList, asRecord, asText } from './refusal.ts'
import { keptFolder } from './workshop.ts'
import type { Owner, Workshop } from './workshop.ts'

/** One mounted file or folder of the lab, once however many containers mount it. */
interface FrozenTree {
  /** The end of its path: what the engine calls its copy inside the volume. */
  readonly base: string
  readonly sha256: string
}

/** One container of the lab as its copies are started. */
export interface FrozenPart {
  readonly original: Original
  readonly image: string
  readonly mounts: readonly {
    /** Into {@link Frozen.trees}. */
    readonly tree: number
    readonly target: string
    readonly readOnly: boolean
  }[]
}

export type FrozenDatabase =
  | {
      readonly kind: 'server'
      readonly part: FrozenPart
      readonly login: ServerLogin
      /** Over every row it held when it stood still. */
      readonly digest: string
    }
  /** In files of the app's container, by their paths there. */
  | { readonly kind: 'sqlite'; readonly files: readonly string[] }

export interface Frozen {
  readonly owner: Owner
  readonly app: FrozenPart
  readonly port: number
  readonly database: FrozenDatabase
  readonly trees: readonly FrozenTree[]
  /** The container that holds the volume of each tree, by number. */
  readonly keeper: string
  /** What the lab's app and database used when they were frozen: what a copy needs too. */
  readonly memoryBytes: number
}

const treeKey = (original: Original, mount: OriginalMount): string =>
  mount.kind === 'volume'
    ? JSON.stringify([mount.volume, mount.subpath])
    : JSON.stringify([original.id, mount.target])

const isUnder = (path: string, folder: string): boolean =>
  path === folder || path.startsWith(`${folder}/`)

/** Refuses a volume that is no plain folder of the engine, or that a container outside the lab writes to. */
async function checkVolume(
  { engine }: Workshop,
  volume: string,
  lab: ReadonlySet<string>,
): Promise<void> {
  const { Driver, Options } = asRecord(await engine.get(['volumes', volume]))
  const options = asRecord(Options)
  if (options.type === 'tmpfs')
    throw new Refused('data_in_memory', 'The lab keeps data in a volume that is only in memory.')
  if (Driver !== 'local' || Object.keys(options).length > 0)
    throw new Refused(
      'data_on_host_path',
      'The lab keeps data in a volume that is a folder of the computer or lies outside it.',
    )
  const filters = JSON.stringify({ volume: [volume], status: ['running'] })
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

/** Whether anything but the places its mounts sit in changed in a container's own files since it was made. */
async function filesChanged({ engine }: Workshop, { id, mounts, inMemory }: Original) {
  const places = [...mounts.map(mount => mount.target), ...inMemory]
  const changes = asList(await engine.get(['containers', id, 'changes'])).map(asRecord)
  return changes.some(
    ({ Path, Kind }) => Kind === 2 || !places.some(place => isUnder(place, asText(Path))),
  )
}

async function answering<T>(ask: () => Promise<T>, shop: Workshop, signal: AbortSignal) {
  try {
    return await ask()
  } catch (err) {
    signal.throwIfAborted()
    if (err instanceof Refused) throw err
    shop.log('database_not_answering', err)
    throw new Refused(
      'database_not_answering',
      "The lab's database does not answer Kovo's questions with the login the lab gives it.",
    )
  }
}

export async function freeze(
  shop: Workshop,
  recorded: RecordedLab,
  id: FrozenId,
  signal: AbortSignal,
): Promise<{ readonly frozen: Frozen; readonly answer: LabCopyAnswer }> {
  const { engine } = shop
  const owner: Owner = { lab: recorded.lab, id }
  const [service, ...more] = recorded.services
  const other = 'The lab runs something beside one app and one database that Kovo can copy.'
  if (more.length > 0) throw new Refused('other_service', other)

  const inspected = async (container: string): Promise<unknown> => {
    const doc = await engine.get(['containers', container, 'json'])
    const { running, paused } = stateOf(doc)
    if (running && !paused) return doc
    throw new Refused('lab_not_running', 'A container of the lab is stopped or paused.')
  }
  const app = originalOf(await inspected(recorded.app.container), 'app')
  const server = service === undefined ? null : originalOf(await inspected(service), 'database')
  const kind = server === null ? null : serverEngineOf(server.env)
  if (server !== null && kind === null) throw new Refused('other_service', other)
  for (const container of recorded.kovo) await inspected(container)

  const originals = server === null ? [app] : [app, server]
  const all = new Set([recorded.app.container, ...recorded.services, ...recorded.kovo])
  const trees = new Map<string, { from: { container: string; path: string }; base: string }>()
  for (const original of originals)
    for (const mount of original.mounts) {
      if (mount.kind === 'volume') await checkVolume(shop, mount.volume, all)
      const { target } = mount
      const tree = { from: { container: original.id, path: target }, base: posix.basename(target) }
      const key = treeKey(original, mount)
      if (!trees.has(key)) trees.set(key, tree)
    }

  const login =
    server === null || kind === null
      ? null
      : { server, as: await serverLoginOf(engine, server, kind, signal) }
  if (login !== null) {
    const { server: from, as } = login
    const ask = () => serverDataFolder(engine, from.id, as, signal)
    const folder = posix.normalize(await answering(ask, shop, signal))
    if (from.inMemory.some(place => isUnder(folder, place)))
      throw new Refused('data_in_memory', 'The database keeps its data only in memory.')
  }
  let memoryBytes = 0
  for (const original of originals) memoryBytes += await memoryOf(shop, original.id)

  const volumes: string[] = []
  for (const at of [...trees.keys()].keys()) volumes.push(await shop.volume(owner, `data${at}`))
  const keeper = await shop.keeper(owner, volumes)
  signal.throwIfAborted()

  const before = performance.now()
  const cut = await shop.whilePaused([...all], async pause => {
    await pause([...all].filter(container => container !== service))
    let digest = ''
    if (login !== null) {
      const { server: from, as } = login
      digest = await answering(
        async () => {
          await flushServer(engine, from.id, as, signal)
          return serverDigest(engine, from.id, as, signal)
        },
        shop,
        signal,
      )
      await pause([from.id])
    }
    const copying = [...trees.values()].map(({ from }, at) =>
      engine.copyTree(from, { container: keeper, dir: keptFolder(at) }, signal),
    )
    const imaging = originals.map(async original => {
      const { part, id: container, image } = original
      const changed = await filesChanged(shop, original)
      return [part, changed ? await shop.imageOf(owner, part, container) : image] as const
    })
    await Promise.allSettled([...copying, ...imaging])
    const copied = await Promise.all(copying)
    const images = new Map<Part, string>(await Promise.all(imaging))
    for (const original of originals) {
      const doc = await engine.get(['containers', original.id, 'json'])
      if (!stateOf(doc).paused || runOf(doc) !== original.run)
        throw new Refused('pause_broken', 'The lab did not stand still while its data was copied.')
    }
    return { digest, copied, images }
  })
  const pausedMs = Math.round(performance.now() - before)

  const keys = [...trees.keys()]
  const partOf = (original: Original): FrozenPart => ({
    original,
    image: cut.images.get(original.part) ?? original.image,
    mounts: original.mounts.map(mount => ({
      tree: keys.indexOf(treeKey(original, mount)),
      target: mount.target,
      readOnly: mount.kind === 'host_file' || mount.readOnly,
    })),
  })
  const appPart = partOf(app)

  /** Reads one tree back whole: it must be what was read off the lab. Answers the SQLite files in it. */
  const verified = async (at: number, base: string): Promise<string[]> => {
    const tar = await engine.archive(keeper, `${keptFolder(at)}/${base}`, signal)
    const { stream, result } = measuring(tar)
    const files = await sqliteFilesIn(stream)
    if (result().sha256 !== cut.copied[at]?.sha256)
      throw new Refused('copy_differs', "The copy of the lab's data is not what the lab held.")
    return files
  }
  const found: string[][] = []
  for (const [at, { base }] of [...trees.values()].entries()) found.push(await verified(at, base))

  let database: FrozenDatabase
  if (login !== null)
    database = { kind: 'server', part: partOf(login.server), login: login.as, digest: cut.digest }
  else {
    const mounted = appPart.mounts.flatMap(({ tree, target }) => {
      const base = trees.get(keys[tree] ?? '')?.base ?? ''
      return (found[tree] ?? []).map(path => `${target}${path.slice(base.length)}`)
    })
    const body = { ...app.config, Image: appPart.image, HostConfig: { NetworkMode: 'none' } }
    const files = await shop.container(owner, 'files', body)
    const own = await sqliteFilesIn(await engine.rootfs(files, signal))
    database = { kind: 'sqlite', files: [...mounted, ...own.map(path => posix.join('/', path))] }
    if (database.files.length === 0)
      throw new Refused(
        'no_database_on_disk',
        'Kovo found no database of the lab on disk. One that is only in memory cannot be copied.',
      )
  }
  const frozen: Frozen = {
    ...{ owner, app: appPart, port: recorded.app.port, database, keeper, memoryBytes },
    trees: [...trees.values()].map(({ base }, at) => ({
      base,
      sha256: cut.copied[at]?.sha256 ?? '',
    })),
  }
  const copiedBytes = cut.copied.reduce((sum, { bytes }) => sum + bytes, 0)
  return { frozen, answer: { kind: 'frozen', frozen: id, pausedMs, copiedBytes } }
}
