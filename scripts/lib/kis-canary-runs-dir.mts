/**
 * The ONE resolver for `check-kis-flips`' default input: the most recently modified canary run directory across both
 * roots a canary writes to (`~/runs/org-bench/*-canary*` and `~/.cache/kovo/canaries/*`), or `null` when none exists.
 * A directory that retained a `kovo.sqlite` outranks a newer one that kept only its race reports. `check-kis-flips`
 * fails closed (exit 2) on `null`; the golden-arch scorecard reads `null` as "no KIS data" for its mission tenet
 * instead of blanking the whole tenet. Also hosts {@link runSqliteFiles}, the one walk over a runs directory's databases.
 */
import { lstatSync, readdirSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { SQLITE_NAME } from '../bench-trajectory-digest.mts'

export const hasTable = (db: DatabaseSync, table: string): boolean =>
  db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?").get(table) !==
  undefined

/** Every `kovo.sqlite` below `root` (symlinks are not followed). */
export function* runSqliteFiles(root: string): Generator<string> {
  const pending = [root]
  while (pending.length > 0) {
    const dir = pending.pop()!
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) pending.push(join(dir, entry.name))
      else if (entry.isFile() && entry.name === SQLITE_NAME) yield join(dir, entry.name)
    }
  }
}

const canaryDirsOf = (root: string, isCanary: (name: string) => boolean): string[] =>
  lstatSync(root, { throwIfNoEntry: false })?.isDirectory()
    ? readdirSync(root, { withFileTypes: true })
        .filter(e => e.isDirectory() && isCanary(e.name))
        .map(e => join(root, e.name))
    : []

export function latestCanaryRunsDir(home = homedir()): string | null {
  const dirs = [
    ...canaryDirsOf(join(home, 'runs', 'org-bench'), name => name.includes('-canary')),
    ...canaryDirsOf(join(home, '.cache', 'kovo', 'canaries'), () => true),
  ]
    .map(p => ({ p, m: statSync(p).mtimeMs }))
    .sort((a, b) => b.m - a.m || a.p.localeCompare(b.p))
    .map(d => d.p)
  return dirs.find(d => !runSqliteFiles(d).next().done) ?? dirs[0] ?? null
}
