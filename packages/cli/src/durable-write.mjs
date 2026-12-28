// Crash-durable replace of a small state file: write a same-directory tmp file, fsync it, rename it over the target,
// then fsync the directory so the rename itself survives a power loss. A lost or torn write would otherwise leave a
// state file that reads as something it is not (e.g. a lab record that vanished while the lab still runs).
import { randomUUID } from 'node:crypto'
import { closeSync, fsyncSync, mkdirSync, openSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { replaceFile } from './private-file.mjs'

/**
 * @param {string} path target file @param {string} text contents @param {number} mode file mode of the new file
 */
export function writeFileDurable(path, text, mode) {
  writeDurable(path, text, mode, () => null)
}

/**
 * {@link writeFileDurable} with a modification time of the caller's choice. `mtimeMs` runs right before the rename, so
 * it still sees the file being replaced; null keeps the time of the write.
 * @param {string} path @param {string} text @param {number} mode @param {() => number | null} mtimeMs
 */
export function writeFileDurableDated(path, text, mode, mtimeMs) {
  writeDurable(path, text, mode, mtimeMs)
}

/** @param {string} path @param {string} text @param {number} mode @param {() => number | null} mtimeMs */
function writeDurable(path, text, mode, mtimeMs) {
  const dir = dirname(path)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const tmp = `${path}.${randomUUID()}.tmp`
  try {
    const fd = openSync(tmp, 'w', mode)
    try {
      // Not `writeSync`, which may write only a part (a disk that is almost full) without an error.
      writeFileSync(fd, text)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    const dated = mtimeMs()
    if (dated !== null) {
      // Whole milliseconds, rounded up: a file never looks older than it was.
      const at = new Date(Math.ceil(dated))
      utimesSync(tmp, at, at)
    }
    replaceFile(tmp, path)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
  syncDir(dir)
}

/** fsync a directory entry table; platforms that cannot open a directory (Windows) persist renames on their own. */
function syncDir(dir) {
  let fd
  try {
    fd = openSync(dir, 'r')
  } catch (error) {
    if (process.platform === 'win32') return
    throw error
  }
  try {
    fsyncSync(fd)
  } catch (error) {
    // EINVAL/EISDIR: the filesystem does not support directory fsync; the rename is as durable as it gets there.
    if (error?.code !== 'EINVAL' && error?.code !== 'EISDIR' && error?.code !== 'EPERM') throw error
  } finally {
    closeSync(fd)
  }
}
