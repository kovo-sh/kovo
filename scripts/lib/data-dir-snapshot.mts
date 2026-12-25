/**
 * Lock-free, read-only snapshot of a Kovo data dir (shared by `recall-canary` preflight, `arena-race` startup, and
 * `run-cell`): the source dir may be held by a live server (`process-lock.sqlite` under `BEGIN EXCLUSIVE`), so nothing
 * here ever opens a `Store` on it. `kovo.sqlite` is copied through a read-only `VACUUM INTO` (consistent even mid-write
 * under WAL), plus the regular files of `credentials/` at mode 600. `process-lock*`
 * is never read or touched, and the source `kovo.sqlite` stays byte-identical.
 */
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
} from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

export interface DataDirSnapshot {
  /** Owner-only (0700) snapshot dir under the caller's scratch root. */
  readonly dir: string
  /** Remove the whole snapshot (idempotent). */
  readonly cleanup: () => void
}

function copyOwnerOnly(from: string, to: string): void {
  copyFileSync(from, to)
  chmodSync(to, 0o600)
}

/**
 * Ephemeral, owner-only snapshot of `sourceDir` in a fresh `<scratchRoot>/<prefix>XXXXXX` dir. A source without
 * `kovo.sqlite` yields a snapshot without one (callers then resolve an empty profile pool). Fails closed: any copy
 * error removes the partial snapshot and rethrows.
 */
export function snapshotDataDir(
  sourceDir: string,
  scratchRoot: string,
  prefix: string,
): DataDirSnapshot {
  mkdirSync(scratchRoot, { recursive: true, mode: 0o700 })
  const dir = mkdtempSync(join(scratchRoot, prefix))
  chmodSync(dir, 0o700)
  const cleanup = (): void => rmSync(dir, { recursive: true, force: true })
  try {
    const db = join(sourceDir, 'kovo.sqlite')
    if (existsSync(db)) {
      const dest = join(dir, 'kovo.sqlite')
      const src = new DatabaseSync(db, { readOnly: true })
      try {
        src.exec(`VACUUM INTO '${dest.replaceAll("'", "''")}'`)
      } finally {
        src.close()
      }
      chmodSync(dest, 0o600)
    }
    const creds = join(sourceDir, 'credentials')
    if (existsSync(creds)) {
      mkdirSync(join(dir, 'credentials'), { mode: 0o700 })
      for (const e of readdirSync(creds, { withFileTypes: true }))
        if (e.isFile()) copyOwnerOnly(join(creds, e.name), join(dir, 'credentials', e.name))
    }
  } catch (err) {
    cleanup()
    throw err
  }
  return { dir, cleanup }
}
