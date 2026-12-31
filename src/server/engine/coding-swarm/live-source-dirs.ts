/**
 * The checkout's live source directories: the `<total>` of the Root's `anchored_dirs=<n>/<total>`. Universal repo facts
 * only: a directory counts when a file directly inside it holds at least one live code line (`LEXICAL_SPAN_LIVENESS`, read
 * through the same jail that verifies anchors). The checkout itself is walked, so it needs no `.git`.
 */
import { readdirSync, type Dirent } from 'node:fs'
import { join, posix } from 'node:path'
import { LEXICAL_SPAN_LIVENESS } from '../../verify/policy-corroboration/lexical-liveness.ts'
import { loadJailedSourceLines } from '../source-tools.ts'
import { assertNever } from './seam-contracts.ts'

export type LiveSourceDirs =
  | { readonly kind: 'black_box' }
  | { readonly kind: 'listed'; readonly dirs: ReadonlySet<string> }
  /** The walk reached no regular file: an empty or unreadable checkout. */
  | { readonly kind: 'untracked' }

/** Anchored directories over the live ones (`total` is `null` when the walk reached no file). */
export interface AnchoredDirShare {
  readonly anchored: number
  readonly total: number | null
  /** The live directories no verified anchor names, sorted and unclipped (`null` when the walk reached no file). */
  readonly unvisited: readonly string[] | null
}

/** The repo-relative directory holding `path` (`./`: the repo root). */
export const dirOf = (path: string): string => {
  const dir = posix.dirname(path)
  return dir === '.' ? './' : `${dir}/`
}

function hasLiveLine(repoRoot: string, path: string): boolean {
  const source = loadJailedSourceLines(repoRoot, path)
  return source.ok && LEXICAL_SPAN_LIVENESS.liveLines(path, source.lines.join('\n')).includes(true)
}

/**
 * Read the checkout once, at run start; each directory is read only up to its first live file. The walk judges no name but
 * `.git` (git's own metadata: a directory, or a worktree's pointer file) and enters no symlink, so it never leaves the root.
 */
export function readLiveSourceDirs(
  repoRoot: string | null,
  counter: (name: string) => void,
): LiveSourceDirs {
  if (repoRoot === null) return { kind: 'black_box' }
  const dirs = new Set<string>()
  let sawFile = false
  const pending = ['']
  for (let at = pending.pop(); at !== undefined; at = pending.pop()) {
    let entries: Dirent[]
    try {
      entries = readdirSync(join(repoRoot, at), { withFileTypes: true })
    } catch {
      counter('root.live_source_dirs.dir_unreadable')
      continue
    }
    for (const entry of entries) {
      if (entry.name === '.git') continue
      const path = `${at}${entry.name}`
      if (entry.isDirectory()) pending.push(`${path}/`)
      else if (entry.isFile()) {
        sawFile = true
        const dir = dirOf(path)
        if (!dirs.has(dir) && hasLiveLine(repoRoot, path)) dirs.add(dir)
      }
    }
  }
  if (!sawFile) {
    counter('root.live_source_dirs.nothing_tracked')
    return { kind: 'untracked' }
  }
  return { kind: 'listed', dirs }
}

/** An anchor outside the live directories (a prose-only one) is no share of them. */
export function anchoredDirShareOf(
  anchored: readonly string[],
  live: LiveSourceDirs,
): AnchoredDirShare {
  switch (live.kind) {
    case 'black_box':
      return { anchored: anchored.length, total: 0, unvisited: [] }
    case 'listed': {
      const named = new Set(anchored)
      return {
        anchored: anchored.filter(d => live.dirs.has(d)).length,
        total: live.dirs.size,
        unvisited: [...live.dirs].filter(d => !named.has(d)).sort(),
      }
    }
    case 'untracked':
      return { anchored: anchored.length, total: null, unvisited: null }
    default:
      return assertNever(live, 'LiveSourceDirs')
  }
}

/**
 * `unvisited` rolled up to the topmost directories with no anchor anywhere below them, sorted: a service nobody opened is
 * one row, and a tree somebody did open names only its unopened branches. No name is judged and none is lost: a directory
 * that holds an anchored one further down (the repo root too) stands for its own files alone.
 */
export function unvisitedRootsOf(
  anchored: readonly string[],
  unvisited: readonly string[],
): readonly string[] {
  const opened = new Set(anchored.flatMap(lineageOf))
  return [...new Set(unvisited.map(dir => lineageOf(dir).find(d => !opened.has(d)) ?? dir))].sort()
}

/** The {@link unvisitedRootsOf} of a run (`null`: no file in the checkout). */
export function unvisitedSourceDirsOf(
  anchored: readonly string[],
  live: LiveSourceDirs,
): readonly string[] | null {
  const { unvisited } = anchoredDirShareOf(anchored, live)
  return unvisited === null ? null : unvisitedRootsOf(anchored, unvisited)
}

/** `a/b/` as `a/`, `a/b/`; the repo root is its own only entry, since every directory lies below it. */
const lineageOf = (dir: string): string[] => {
  if (dir === './') return [dir]
  const segments = dir.split('/').slice(0, -1)
  return segments.map((_, i) => `${segments.slice(0, i + 1).join('/')}/`)
}

/** `anchored_dirs=<n>/<total>` (`/unknown`: no file in the checkout). */
export const renderAnchoredDirs = ({ anchored, total }: AnchoredDirShare): string =>
  `anchored_dirs=${anchored}/${total ?? 'unknown'}`
