/**
 * The one way the server writes a file it cannot do without (the session, the keys, the kill switch): a power cut leaves the
 * old file or the whole new one, never an empty or a cut-off one. The bytes go into a new file beside it and are forced to the
 * disk before the name points at them; then the folder is forced, so that the name itself lasts. `packages/cli/src/durable-write.mjs`
 * does the same for the command line. {@link forceFileSync} and {@link forceToDisk} force what was written, made or removed another way.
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
  writeFileSync,
} from 'node:fs'
import { open } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'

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

function place(
  path: string,
  data: string | Uint8Array,
  mode: number,
  put: (fresh: string, path: string) => void,
): void {
  const directory = dirname(path)
  const firstMade = mkdirSync(directory, { recursive: true, mode: 0o700 })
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
    if (!isCode(error, kind === 'file' ? ['ENOENT'] : ['ENOENT', ...CANNOT_FORCE_FOLDER]))
      throw error
  }
}

/** Some platforms and network file systems cannot force a folder; a rename there is as lasting as it gets. */
const CANNOT_FORCE_FOLDER = ['EISDIR', 'EINVAL', 'EPERM'] as const

function syncDirectory(path: string): void {
  let fd: number | null = null
  try {
    fd = openSync(path, 'r')
    fsyncSync(fd)
  } catch (error) {
    if (!isCode(error, CANNOT_FORCE_FOLDER)) throw error
  } finally {
    if (fd !== null) closeSync(fd)
  }
}
