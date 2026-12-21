/**
 * atomic-write: the ONE scripts-side whole-file publish primitive (leaf module: node builtins only, zero `src/`
 * imports, so a script test that writes state never drags the server/kernel graph into its import closure).
 *
 * Writes `text` to a fresh same-directory temp file (`<file>.tmp.<pid>.<uuid>`, created exclusively with `mode`,
 * then chmod'ed so the process umask cannot widen or narrow it) and renames it over `file`, so a crash or a
 * concurrent reader never sees a torn file. Missing parent directories are created owner-only (0700).
 *
 * Durable: the temp file is fsynced before the rename and the parent directory after it, so a host crash right after
 * a publish leaves either the old or the new file, never a torn or zero-length one. `writeFileDurable` and
 * `renameDurable` are the two halves, for writers that publish a populated directory (stage files, then rename the
 * directory) instead of a single file.
 */
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  fchmodSync,
  fsyncSync,
  mkdirSync,
  openSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname } from 'node:path'

/** fsync `path` (a file's data, or a directory's entries). */
function fsyncPath(path: string): void {
  const fd = openSync(path, 'r')
  try {
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

/** Create `file` exclusively (EEXIST when present) with exactly `mode`, write `text` and fsync it. */
export function writeFileDurable(file: string, text: string, mode = 0o600): void {
  const fd = openSync(file, 'wx', mode)
  try {
    writeFileSync(fd, text)
    fchmodSync(fd, mode)
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

/** Flush `from` (a staged file, or a staged directory's entries), rename it to `to`, then flush `to`'s parent. */
export function renameDurable(from: string, to: string): void {
  fsyncPath(from)
  renameSync(from, to)
  fsyncPath(dirname(to))
}

export function writeFileAtomic(file: string, text: string, mode = 0o600): void {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const tmp = `${file}.tmp.${process.pid}.${randomUUID()}`
  try {
    writeFileDurable(tmp, text, mode)
    renameDurable(tmp, file)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}
