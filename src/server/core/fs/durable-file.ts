/**
 * The one way the server writes a file it cannot do without (the session, the keys, the kill switch): a power cut leaves the
 * old file or the whole new one, never an empty or a cut-off one. The bytes go into a new file beside it and are forced to the
 * disk before the name points at them; then the folder is forced, so that the name itself lasts. `packages/cli/src/durable-write.mjs`
 * does the same for the command line. {@link forceFileSync} and {@link forceToDisk} force what was written, made or removed another way,
 * {@link forceTreeSync} and {@link forceTreeToDisk} many files at once with the folders that name them.
 */
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { open } from 'node:fs/promises'
import { dirname, relative, resolve } from 'node:path'

const OWNER_ONLY = 0o600

/** Put `data` at `path`, in place of what is there. It is on the disk when this returns. */
export function writeFileDurable(
  path: string,
  data: string | Uint8Array,
  mode: number = OWNER_ONLY,
): void {
  place(resolve(path), data, mode, renameSync)
}

/** {@link writeFileDurable} for a file that is not there yet: throws `EEXIST` when it is, also when another process just made it. */
export function createFileDurable(path: string, data: string | Uint8Array): void {
  place(resolve(path), data, OWNER_ONLY, (fresh, target) => {
    linkSync(fresh, target)
    rmSync(fresh)
  })
}

/**
 * {@link writeFileDurable} for files that are there: each keeps its rights and the time of its last write. All of them are written before
 * the first one takes its place, so a disk without room for all leaves every file as it was.
 */
export function rewriteFilesDurable(files: readonly { path: string; body: string }[]): void {
  const written: { readonly fresh: string; readonly path: string }[] = []
  try {
    for (const { path, body } of files) {
      const { atimeMs, mtimeMs, mode } = statSync(path)
      const fresh = writeBeside(path, body, mode & 0o777)
      written.push({ fresh, path })
      utimesSync(fresh, atimeMs / 1000, mtimeMs / 1000)
    }
    for (const { fresh, path } of written) renameSync(fresh, path)
  } catch (error) {
    for (const { fresh } of written) rmSync(fresh, { force: true })
    throw error
  }
  for (const directory of new Set(files.map(({ path }) => dirname(path)))) syncDirectory(directory)
}

function place(
  path: string,
  data: string | Uint8Array,
  mode: number,
  put: (fresh: string, path: string) => void,
): void {
  const directory = dirname(path)
  const firstMade = mkdirSync(directory, { recursive: true, mode: 0o700 })
  const fresh = writeBeside(path, data, mode)
  try {
    put(fresh, path)
  } catch (error) {
    rmSync(fresh, { force: true })
    throw error
  }
  syncDirectory(directory)
  if (firstMade === undefined) return
  for (let made = directory; made.length >= firstMade.length; made = dirname(made))
    syncDirectory(dirname(made))
}

/** `data` in a new file beside `path`, on the disk when this returns with its name. Without room for it nothing is left there. */
function writeBeside(path: string, data: string | Uint8Array, mode: number): string {
  const fresh = `${path}.${randomUUID()}.tmp`
  const fd = openSync(fresh, 'wx', mode)
  try {
    try {
      fchmodSync(fd, mode)
      // Before the bytes: some file systems keep no rights, and then others could read a secret.
      if ((fstatSync(fd).mode & 0o777 & ~mode) !== 0)
        throw new Error(
          `${path} cannot be kept from others: this file system keeps no permissions.`,
        )
      // Not `writeSync`, which may write only a part (a disk that is almost full) without an error.
      writeFileSync(fd, data)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    return fresh
  } catch (error) {
    rmSync(fresh, { force: true })
    throw error
  }
}

const isCode = (error: unknown, codes: readonly string[]): boolean =>
  codes.includes(String((error as NodeJS.ErrnoException).code))

/** What was written to `path` so far is on the disk when this returns. A file that is gone has nothing left to force. */
export function forceFileSync(path: string): void {
  let fd: number
  try {
    fd = openSync(path, 'r+')
  } catch (error) {
    if (isCode(error, ['ENOENT'])) return
    throw error
  }
  try {
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

/** {@link forceFileSync} that lets the rest of the server go on meanwhile; of a folder, what was made and removed in it. */
export async function forceToDisk(path: string, kind: 'file' | 'folder'): Promise<void> {
  try {
    await using handle = await open(path, kind === 'file' ? 'r+' : 'r')
    await handle.sync()
  } catch (error) {
    if (!isCode(error, kind === 'file' ? ['ENOENT'] : NOTHING_TO_FORCE_IN_FOLDER)) throw error
  }
}

/** `files` below `root` are on the disk when this returns, and so are their names: every folder up to `root` is forced too. */
export function forceTreeSync(files: Iterable<string>, root: string): void {
  const all = [...files]
  for (const file of all) forceFileSync(file)
  for (const folder of foldersOf(all, root)) syncDirectory(folder)
}

/** {@link forceTreeSync} that lets the rest of the server go on. Folders go side by side, the files of one folder one by one. */
export async function forceTreeToDisk(files: readonly string[], root: string): Promise<void> {
  const byFolder = Map.groupBy(files, file => dirname(file))
  await Promise.all(
    [...byFolder.values()].map(async inOne => {
      for (const file of inOne) await forceToDisk(file, 'file')
    }),
  )
  for (const folder of foldersOf(files, root)) await forceToDisk(folder, 'folder')
}

/** Every folder on the way from `root` to one of `files`, `root` itself included. */
function foldersOf(files: readonly string[], root: string): ReadonlySet<string> {
  const folders = new Set<string>()
  for (const file of files) {
    let folder = dirname(file)
    while (!folders.has(folder) && !relative(root, folder).startsWith('..')) {
      folders.add(folder)
      folder = dirname(folder)
    }
  }
  return folders
}

/** Some platforms and network file systems cannot force a folder; a rename there is as lasting as it gets. One that is gone holds none. */
const NOTHING_TO_FORCE_IN_FOLDER = ['ENOENT', 'EISDIR', 'EINVAL', 'EPERM'] as const

function syncDirectory(path: string): void {
  let fd: number | null = null
  try {
    fd = openSync(path, 'r')
    fsyncSync(fd)
  } catch (error) {
    if (!isCode(error, NOTHING_TO_FORCE_IN_FOLDER)) throw error
  } finally {
    if (fd !== null) closeSync(fd)
  }
}
