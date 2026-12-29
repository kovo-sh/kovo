/**
 * The SQLite databases an app keeps in files (`layer: runtime`): where they are, and a reader that opens them. The app's
 * image need not ship a client, and nothing opens the app's own files: they are copied into a container of the gate's own
 * image, where no code of the lab runs.
 */
import { posix } from 'node:path'
import { SQLITE_SIDE_FILES, sqliteFilesIn } from './databases.ts'
import type { Engine } from './engine.ts'
import { isMissing } from './engine.ts'
import type { Original } from './original.ts'
import { asList } from './refusal.ts'
import type { Owner, Workshop } from './workshop.ts'

export interface SqliteFile {
  /** Its path in the app's container. */
  readonly name: string
  /** Where the engine has it: under the same path there, or in frozen data. */
  readonly at: { readonly container: string; readonly path: string }
}

/** What the engine's archive of `folder` calls `path`, as a path of the container. */
export const pathIn = (folder: string, path: string): string =>
  `${folder}${path.slice(posix.basename(folder).length)}`

/** The SQLite files in a container's own files, without its mounts. */
export async function ownSqliteFiles(
  engine: Engine,
  container: string,
  signal: AbortSignal,
): Promise<string[]> {
  const found = await sqliteFilesIn(await engine.rootfs(container, signal))
  return found.map(path => posix.join('/', path))
}

/** Every SQLite file `container` has now, in its own files and in the `folders` it mounts. */
export async function sqliteFilesNow(
  engine: Engine,
  container: string,
  folders: readonly string[],
  signal: AbortSignal,
): Promise<SqliteFile[]> {
  const names = await ownSqliteFiles(engine, container, signal)
  for (const folder of folders) {
    const found = await sqliteFilesIn(await engine.archive(container, folder, signal))
    names.push(...found.map(path => pathIn(folder, path)))
  }
  return names.map(name => ({ name, at: { container, path: name } }))
}

/**
 * Whether the settings of an app name a journal mode of SQLite under which a write that is cut off leaves a file nobody can
 * put right (`OFF`, `MEMORY`). No file says so, and neither does this when the app sets the mode in its code.
 */
export function namesUnsafeJournal({ env, config }: Original): boolean {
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
