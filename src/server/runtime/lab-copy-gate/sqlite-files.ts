/**
 * The SQLite databases an app keeps in files (`layer: runtime`): where they are, and a reader that opens them. The app's
 * image need not ship a client, and nothing opens the app's own files: they are copied into a container of the gate's own
 * image, where no code of the lab runs.
 */
import { posix } from 'node:path'
import { isSearched, mountHolding, sqliteFilesNamedIn } from '../lab/lab-sqlite-places.ts'
import type { ContainerPlaces } from '../lab/lab-sqlite-places.ts'
import { SQLITE_SIDE_FILES, sqliteFilesIn } from './databases.ts'
import type { Engine } from './engine.ts'
import { isMissing } from './engine.ts'
import type { Original } from './original.ts'
import { asList, asText } from './refusal.ts'
import type { Owner, Workshop } from './workshop.ts'

export interface SqliteFile {
  /** Its path in the app's container. */
  readonly name: string
  /** Where the engine has it: under the same path there, or in frozen data. */
  readonly at: { readonly container: string; readonly path: string }
}

/** One mount of the app's container, with the frozen tree it is a mount of: two mounts of one volume are of one tree. */
export interface AppMount {
  /** Into the trees of the frozen lab (`freeze.ts`). */
  readonly tree: number
  readonly target: string
  readonly readOnly: boolean
}

/** A database of the app: in its own files (`tree` is null), or at `path` below the mounts of a tree. */
export interface AppSqlite {
  /** Its path in the app's container. */
  readonly name: string
  readonly tree: number | null
  /** What follows a mount's target, empty when the mount is the file itself. */
  readonly path: string
}

/** The SQLite files the app's container finds, whole or damaged. */
export interface FoundSqlite {
  readonly databases: readonly AppSqlite[]
  /** The paths of those that are no data of the app: nothing opens them, and they decide nothing. */
  readonly leftOut: readonly string[]
}

/** What follows the name of the archived file or folder itself: the engine calls everything in an archive by that name. */
const belowTop = (path: string): string => {
  const slash = path.indexOf('/')
  return slash < 0 ? '' : path.slice(slash)
}

/**
 * Which of the SQLite files `own` (in the container's own files) and `mounted` (by tree, read through the first mount of
 * it) are databases of the app, by the one rule of the live discovery (`lab/lab-sqlite-places.ts`). Each is named once, by the
 * path the settings of the app name if there are several.
 *
 * The archive of a mount also holds what other mounts put below it, and a container's own files may lie hidden under a
 * mount: a file counts only where the container itself finds it.
 */
export function databasesOf(
  { env, config, inMemory }: Pick<Original, 'env' | 'config' | 'inMemory'>,
  mounts: readonly AppMount[],
  own: readonly string[],
  mounted: ReadonlyMap<number, readonly string[]>,
): FoundSqlite {
  const workdir = asText(config.WorkingDir) || '/'
  const places: ContainerPlaces = {
    workdir,
    mounts: mounts.map(({ target, readOnly }) => ({ destination: target, writable: !readOnly })),
    ram: { tmpfs: inMemory, shm: 'absent' },
  }
  const named = new Set(sqliteFilesNamedIn(env, workdir))
  const isOfApp = (name: string): boolean => named.has(name) || isSearched(name, places)

  const databases: AppSqlite[] = []
  const leftOut: string[] = []
  /** `names`: every path the container finds the file at. */
  const sort = (names: readonly string[], tree: number | null, path: string): void => {
    const ofApp = names.filter(isOfApp)
    const [anywhere] = names
    const name = ofApp.find(one => named.has(one)) ?? ofApp[0]
    if (name !== undefined) databases.push({ name, tree, path })
    else if (anywhere !== undefined) leftOut.push(anywhere)
  }
  for (const name of own) if (mountHolding(name, places) === null) sort([name], null, name)
  for (const [tree, files] of mounted) {
    const targets = mounts.filter(mount => mount.tree === tree).map(({ target }) => target)
    const [through = ''] = targets
    for (const path of files.map(belowTop)) {
      if (mountHolding(`${through}${path}`, places) !== through) continue
      const visible = targets.filter(at => mountHolding(`${at}${path}`, places) === at)
      sort(
        visible.map(at => `${at}${path}`),
        tree,
        path,
      )
    }
  }
  return { databases, leftOut }
}

/** The SQLite files in a container's own files, without its mounts. */
export async function ownSqliteFiles(
  engine: Engine,
  container: string,
  signal: AbortSignal,
): Promise<string[]> {
  const found = await sqliteFilesIn(await engine.rootfs(container, signal))
  return found.map(path => posix.join('/', path))
}

/** Every database the app of `container` has in files now. */
export async function sqliteFilesNow(
  engine: Engine,
  container: string,
  { original, mounts }: { readonly original: Original; readonly mounts: readonly AppMount[] },
  signal: AbortSignal,
): Promise<SqliteFile[]> {
  const own = await ownSqliteFiles(engine, container, signal)
  const mounted = new Map<number, readonly string[]>()
  for (const { tree, target } of mounts)
    if (!mounted.has(tree))
      mounted.set(tree, await sqliteFilesIn(await engine.archive(container, target, signal)))
  return databasesOf(original, mounts, own, mounted).databases.map(({ name }) => ({
    ...{ name, at: { container, path: name } },
  }))
}

/**
 * Whether the settings of an app name a journal mode of SQLite under which a write that is cut off leaves a file nobody can
 * put right (`OFF`, `MEMORY`). No file says so, and neither does this when the app sets the mode in its code.
 */
export function namesUnsafeJournal({ env, config }: Pick<Original, 'env' | 'config'>): boolean {
  const settings = [
    ...[...env].map(([key, value]) => `${key}=${value}`),
    ...[config.Entrypoint, config.Cmd].flatMap(asList).map(String),
  ]
  const isLetter = (char: string): boolean => char >= 'a' && char <= 'z'
  return settings.some(setting => {
    const [, ...afterEach] = setting.toLowerCase().split('journal_mode')
    return afterEach.some(after => {
      const chars = [...after]
      const start = chars.findIndex(isLetter)
      const end = chars.findIndex((char, at) => at > start && !isLetter(char))
      const mode = start < 0 ? '' : chars.slice(start, end < 0 ? undefined : end).join('')
      return mode === 'off' || mode === 'memory'
    })
  })
}

/** The home of the helper image's user. Each file gets a folder of its own there. */
const READER_HOME = '/home/node'

/**
 * Runs `ask` on a copy of every file that `load` hands over, each with what SQLite keeps beside it. `ask` gets the reader,
 * the path of the file there and the name the app knows it by.
 */
export async function inReader<T>(
  shop: Workshop,
  owner: Owner,
  signal: AbortSignal,
  load: (take: (files: readonly SqliteFile[]) => Promise<void>) => Promise<unknown>,
  ask: (reader: string, file: string, name: string) => Promise<T>,
): Promise<T[]> {
  const { engine } = shop
  const readers: string[] = []
  const held: { readonly reader: string; readonly file: string; readonly name: string }[] = []
  const take = async (files: readonly SqliteFile[]): Promise<void> => {
    if (files.length === 0) return
    const reader = await shop.idleHelper(owner, 'reader', {})
    readers.push(reader)
    const folders = files.map((_, at) => `${READER_HOME}/${at}`)
    const made = await engine.exec(reader, { cmd: ['mkdir', ...folders], env: [] }, signal)
    if (made.exitCode !== 0) throw new Error(`a reader made no folders (${made.exitCode})`)
    for (const [at, { name, at: from }] of files.entries()) {
      const folder = folders[at] ?? READER_HOME
      for (const side of ['', ...SQLITE_SIDE_FILES])
        try {
          const tar = await engine.archive(from.container, `${from.path}${side}`, signal)
          await engine.unpack(reader, folder, tar, 'container_user', signal)
        } catch (err) {
          if (!isMissing(err) || side === '') throw err
        }
      held.push({ reader, file: posix.join(folder, posix.basename(from.path)), name })
    }
  }
  try {
    await load(take)
    const out: T[] = []
    for (const { reader, file, name } of held) out.push(await ask(reader, file, name))
    return out
  } finally {
    await shop.remove(made => readers.includes(made.name))
  }
}
