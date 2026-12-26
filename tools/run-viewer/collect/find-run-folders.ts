/** Finds the run folders below a root, however deep a benchmark put them. Only reads folder listings. */
import { lstatSync, readdirSync } from 'node:fs'
import { basename, dirname, join, relative, sep } from 'node:path'
import { CLEANED_MARKER } from './redact-copy.ts'

const RUN_DB = 'kovo.sqlite'

/** Never entered below a root, nor is any folder whose name starts with a dot: large, not runs, or holding logins. */
const SKIPPED_DIRS: ReadonlySet<string> = new Set([
  ...['node_modules', 'credentials', 'worktrees', 'repo', 'src', 'checkout', 'checkouts'],
  ...['dist', 'build', 'scratch', 'artifacts', 'sessions', 'transcripts'],
])
/** Folders that only give a benchmark its layout, so their names say nothing about the run. */
const LAYOUT_DIRS: ReadonlySet<string> = new Set([
  ...['cells', 'work', 'out', 'data', 'store', 'white_box', 'black_box', 'agentic'],
])

export type FoundFolder =
  /** `source` is the folder with the result files: the parent when the database is in `data/`. */
  | { readonly kind: 'run'; readonly source: string; readonly dataDir: string }
  | { readonly kind: 'unreadable'; readonly path: string; readonly error: unknown }

/**
 * Every run folder in `root`, itself included. Nothing below a run database is looked at, links are not followed, and a
 * folder in `visited` is not entered again. Copies the collect command made are passed over: they are no source.
 */
export function* findRunFolders(root: string, visited: Set<string>): Generator<FoundFolder> {
  yield* walk(root, root, visited)
}

function* walk(dir: string, root: string, visited: Set<string>): Generator<FoundFolder> {
  const children: string[] = []
  try {
    const { dev, ino } = lstatSync(dir, { bigint: true })
    const identity = `${dev}:${ino}`
    if (visited.has(identity)) return
    visited.add(identity)
    const entries = readdirSync(dir, { withFileTypes: true })
    const hasFile = (name: string) => entries.some(entry => entry.name === name && entry.isFile())
    if (hasFile(CLEANED_MARKER)) return
    if (hasFile(RUN_DB)) {
      const source = dir !== root && basename(dir) === 'data' ? dirname(dir) : dir
      yield { kind: 'run', source, dataDir: dir }
      return
    }
    for (const entry of entries)
      if (entry.isDirectory() && !entry.name.startsWith('.') && !SKIPPED_DIRS.has(entry.name))
        children.push(entry.name)
  } catch (error) {
    yield { kind: 'unreadable', path: dir, error }
    return
  }
  for (const name of children.sort()) yield* walk(join(dir, name), root, visited)
}

/**
 * The benchmark and app a run's place below `root` suggests: the first and the last folder name that is not mere layout.
 * With one such name, the root is the benchmark. A root that is a run folder itself says neither.
 */
export function labelsFromPath(root: string, source: string) {
  const names = relative(root, source)
    .split(sep)
    .filter(name => name !== '' && !LAYOUT_DIRS.has(name))
  const app = names.at(-1)
  if (app === undefined) return { benchmark: null, app: null }
  return { benchmark: names.length > 1 ? names[0]! : basename(root), app }
}
