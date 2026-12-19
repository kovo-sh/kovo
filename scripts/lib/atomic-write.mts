/**
 * atomic-write: the ONE scripts-side whole-file publish primitive (leaf module: node builtins only, zero `src/`
 * imports, so a script test that writes state never drags the server/kernel graph into its import closure).
 *
 * Writes `text` to a fresh same-directory temp file (`<file>.tmp.<pid>.<uuid>`, created exclusively with `mode`,
 * then chmod'ed so the process umask cannot widen or narrow it) and renames it over `file`, so a crash or a
 * concurrent reader never sees a torn file. Missing parent directories are created owner-only (0700).
 */
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

export function writeFileAtomic(file: string, text: string, mode = 0o600): void {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const tmp = `${file}.tmp.${process.pid}.${randomUUID()}`
  try {
    writeFileSync(tmp, text, { flag: 'wx', mode })
    chmodSync(tmp, mode)
    renameSync(tmp, file)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}
