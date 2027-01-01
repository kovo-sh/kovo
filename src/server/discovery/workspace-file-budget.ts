/**
 * Prioritized, bounded workspace file selection for the StaticWorkspaceSnapshot repo walker.
 *
 * A lexicographic DFS that stops at a global file cap starves sibling packages of a large monorepo: a
 * 13k-file `packages/<web-client>` tree exhausted a 10k cap before `packages/<server>` was ever listed, so
 * the Program Graph saw zero backend routes (`astRoutes: 0`, `code_slices_attached: 0`). Selection is
 * therefore two-phase and deterministic:
 *   1. enumerate (readdir + lstat only, no content reads) up to a bounded enumeration ceiling;
 *   2. select up to `maxFiles` round-robin across workspace packages (the nearest ancestor directory that
 *      holds a package manifest), lexicographic inside each package. No name vocabulary ranks files; what
 *      the budget does not keep is reported as `deferred`.
 */
import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'
import { isIgnored, parseGitignore, type IgnoreScope } from './route-ir/walker.ts'

const NO_FOLLOW = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0
const NON_BLOCK = (fsConstants as { O_NONBLOCK?: number }).O_NONBLOCK ?? 0

export interface WorkspaceFileEntry {
  readonly rel: string
  readonly full: string
  readonly name: string
  readonly size: number
  /** Workspace package root (nearest ancestor holding a package manifest; `''` = workspace root). */
  readonly lane: string
}

export interface EnumerateWorkspaceFilesOptions {
  /** Ceiling on eligible files enumerated (stat-only). Hitting it sets `enumerationCapped`. */
  readonly maxEntries: number
  /** Return false to skip (never descend into) a directory. `depth` is the child directory depth (root children = 1). */
  readonly includeDir?: (name: string, depth: number, rel: string) => boolean
  /** Return false to skip a regular file entirely (not counted as observed). */
  readonly includeFile?: (name: string, rel: string, size: number) => boolean
  /** Invoked once per listed directory; may throw to abort the walk. */
  readonly checkAbort?: () => void
}

export interface EnumeratedWorkspaceFiles {
  readonly entries: WorkspaceFileEntry[]
  readonly enumerationCapped: boolean
  /** Cause-coded counts of directories, entries, or `.gitignore` files the walk could not read (never silent). */
  readonly unreadable: Readonly<Record<string, number>>
}

export interface SelectedWorkspaceFiles {
  /** Selected entries in read-priority order (fair-share across packages). */
  readonly selected: WorkspaceFileEntry[]
  /** Eligible files observed by enumeration (>= `selected.length`). */
  readonly observed: number
  readonly deferred: number
}

/** Enumeration ceiling scaled to the file budget, bounded so a hostile tree cannot stat forever. */
export const WORKSPACE_ENUMERATION_MULTIPLIER = 8
export const WORKSPACE_ENUMERATION_MIN = 50_000
export const WORKSPACE_ENUMERATION_MAX = 200_000

export function workspaceEnumerationCeiling(maxFiles: number): number {
  const scaled = Math.max(maxFiles * WORKSPACE_ENUMERATION_MULTIPLIER, WORKSPACE_ENUMERATION_MIN)
  return Math.max(maxFiles, Math.min(scaled, WORKSPACE_ENUMERATION_MAX))
}

const PACKAGE_MANIFEST_NAMES: Readonly<Record<string, true>> = {
  'package.json': true, 'pyproject.toml': true, 'setup.py': true, 'go.mod': true, 'pom.xml': true, 'build.gradle': true,
  'build.gradle.kts': true,
  'pipfile': true, 'gemfile': true, 'cargo.toml': true, 'composer.json': true, 'mix.exs': true,
}

function isUnderRoot(rootReal: string, candidate: string): boolean {
  const rel = relative(rootReal, realpathSync(candidate))
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

export const fsErrorCode = (error: unknown): string => (error as NodeJS.ErrnoException | null)?.code ?? 'unknown'

type GitignoreRead = { kind: 'rules'; rules: IgnoreScope['rules'] } | { kind: 'unreadable'; cause: string }

/**
 * Read a directory's `.gitignore` only when it is a regular file: opened no-follow and non-blocking, then fstat-checked
 * on the open descriptor, so a symlink (to a host file or device) or a FIFO is never followed, parsed, or blocked on.
 */
function readGitignoreRules(path: string): GitignoreRead {
  let fd: number | undefined
  try {
    fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW | NON_BLOCK)
    if (!fstatSync(fd).isFile()) return { kind: 'unreadable', cause: 'gitignore_not_regular' }
    return { kind: 'rules', rules: parseGitignore(readFileSync(fd, 'utf8')) }
  } catch (error) {
    return { kind: 'unreadable', cause: `gitignore_${fsErrorCode(error)}` }
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

/**
 * Lexicographic DFS over `rootReal` collecting eligible regular files (never following symlinks, never
 * escaping the root). Honours nested regular-file `.gitignore`s (the repo's own declaration of generated /
 * vendored trees); an unreadable or non-regular `.gitignore` adds no scope and the directory is still walked.
 * Every unreadable directory, entry, or `.gitignore` is counted by cause in `unreadable`. Reads no other content.
 */
export function enumerateWorkspaceFiles(rootReal: string, options: EnumerateWorkspaceFilesOptions): EnumeratedWorkspaceFiles {
  const maxEntries = Math.max(1, Math.floor(options.maxEntries))
  const entries: WorkspaceFileEntry[] = []
  type Frame = { dir: string; depth: number; lane: string; scopes: readonly IgnoreScope[] }
  const stack: Frame[] = [{ dir: rootReal, depth: 0, lane: '', scopes: [] }]
  const unreadable = new Map<string, number>()
  const noteUnreadable = (cause: string): void => { unreadable.set(cause, (unreadable.get(cause) ?? 0) + 1) }
  const done = (enumerationCapped: boolean): EnumeratedWorkspaceFiles => ({
    entries, enumerationCapped, unreadable: Object.fromEntries(unreadable),
  })
  let dirsListed = 0
  while (stack.length > 0) {
    options.checkAbort?.()
    const current = stack.pop()!
    const dirRel = current.depth === 0 ? '' : relative(rootReal, current.dir).split(sep).join('/')
    let names: string[]
    let scopes = current.scopes
    try {
      names = readdirSync(current.dir).sort()
    } catch (error) {
      noteUnreadable(`dir_${fsErrorCode(error)}`)
      continue
    }
    if (names.includes('.gitignore')) {
      const read = readGitignoreRules(join(current.dir, '.gitignore'))
      if (read.kind === 'rules') scopes = [...scopes, { base: dirRel, rules: read.rules }]
      else noteUnreadable(read.cause)
    }
    dirsListed += 1
    const lane = names.some(name => Object.hasOwn(PACKAGE_MANIFEST_NAMES, name.toLowerCase())) ? dirRel : current.lane
    const subdirs: Frame[] = []
    for (const name of names) {
      const full = join(current.dir, name)
      const rel = dirRel ? `${dirRel}/${name}` : name
      let st
      try {
        st = lstatSync(full)
      } catch (error) {
        noteUnreadable(`entry_${fsErrorCode(error)}`)
        continue
      }
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        const depth = current.depth + 1
        if (options.includeDir && !options.includeDir(name, depth, rel)) continue
        if (isIgnored(scopes, rel, true)) continue
        try {
          if (!isUnderRoot(rootReal, full)) continue
        } catch (error) {
          noteUnreadable(`realpath_${fsErrorCode(error)}`)
          continue
        }
        subdirs.push({ dir: full, depth, lane, scopes })
        continue
      }
      if (!st.isFile() || isIgnored(scopes, rel, false)) continue
      if (options.includeFile && !options.includeFile(name, rel, st.size)) continue
      if (entries.length >= maxEntries) return done(true)
      entries.push({ rel, full, name, size: st.size, lane })
    }
    // Push in reverse so stack pops visit subdirectories lexicographically.
    for (let i = subdirs.length - 1; i >= 0; i -= 1) stack.push(subdirs[i]!)
    if (dirsListed >= maxEntries) return done(stack.length > 0)
  }
  return done(false)
}

/**
 * Pick up to `maxFiles` entries: a fair-share round-robin across workspace packages (manifest-rooted lanes) so one
 * oversized package cannot starve its siblings; lexicographic enumeration order inside each lane. No file-name or
 * framework vocabulary ranks entries. Deterministic for a given input order; the remainder is reported as `deferred`.
 */
export function selectWorkspaceFiles(entries: readonly WorkspaceFileEntry[], maxFiles: number): SelectedWorkspaceFiles {
  const budget = Math.max(0, Math.floor(maxFiles))
  const lanes = new Map<string, WorkspaceFileEntry[]>()
  for (const entry of entries) {
    const bucket = lanes.get(entry.lane)
    if (bucket) bucket.push(entry)
    else lanes.set(entry.lane, [entry])
  }
  const queues = [...lanes.values()]
  const selected: WorkspaceFileEntry[] = []
  for (let round = 0; selected.length < budget; round += 1) {
    let took = false
    for (const queue of queues) {
      if (selected.length >= budget) break
      const next = queue[round]
      if (next === undefined) continue
      selected.push(next)
      took = true
    }
    if (!took) break
  }
  return { selected, observed: entries.length, deferred: entries.length - selected.length }
}
