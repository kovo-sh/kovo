/**
 * The checkout's live source directories: the `<total>` of the Root's `anchored_dirs=<n>/<total>`. Universal repo facts
 * only: a directory counts when git tracks a file directly inside it that holds at least one live code line
 * (`LEXICAL_SPAN_LIVENESS`, read through the same jail that verifies anchors). No directory name is ever judged.
 */
import { posix } from 'node:path'
import { gitRun } from '../../verify/policy-corroboration/intake-pin.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../verify/policy-corroboration/lexical-liveness.ts'
import { loadJailedSourceLines } from '../source-tools.ts'
import { assertNever } from './seam-contracts.ts'

export type LiveSourceDirs =
  | { readonly kind: 'black_box' }
  | { readonly kind: 'listed'; readonly dirs: ReadonlySet<string> }
  /** The checkout is no readable git work tree, or git tracks nothing in it. */
  | { readonly kind: 'untracked' }

/** Anchored directories over the live ones (`total` is `null` when git cannot say). */
export interface AnchoredDirShare {
  readonly anchored: number
  readonly total: number | null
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

/** Read the checkout once, at run start; each directory is read only up to its first live file. */
export function readLiveSourceDirs(
  repoRoot: string | null,
  counter: (name: string) => void,
): LiveSourceDirs {
  if (repoRoot === null) return { kind: 'black_box' }
  let listing: string
  try {
    // An untrusted checkout's config must name no monitor command.
    const args = ['-C', repoRoot, '-c', 'core.fsmonitor=false', 'ls-files', '-z', '--cached']
    listing = gitRun(args).toString('utf8')
  } catch {
    counter('root.live_source_dirs.git_unreadable')
    return { kind: 'untracked' }
  }
  const tracked = listing.split('\0').filter(p => p !== '')
  if (tracked.length === 0) {
    counter('root.live_source_dirs.nothing_tracked')
    return { kind: 'untracked' }
  }
  const dirs = new Set<string>()
  for (const path of tracked) {
    const dir = dirOf(path)
    if (!dirs.has(dir) && hasLiveLine(repoRoot, path)) dirs.add(dir)
  }
  return { kind: 'listed', dirs }
}

/** An anchor outside the live directories (an untracked or prose-only one) is no share of them. */
export function anchoredDirShareOf(
  anchored: readonly string[],
  live: LiveSourceDirs,
): AnchoredDirShare {
  switch (live.kind) {
    case 'black_box':
      return { anchored: anchored.length, total: 0 }
    case 'listed':
      return { anchored: anchored.filter(d => live.dirs.has(d)).length, total: live.dirs.size }
    case 'untracked':
      return { anchored: anchored.length, total: null }
    default:
      return assertNever(live, 'LiveSourceDirs')
  }
}

/** `anchored_dirs=<n>/<total>` (`/unknown`: no git listing). */
export const renderAnchoredDirs = ({ anchored, total }: AnchoredDirShare): string =>
  `anchored_dirs=${anchored}/${total ?? 'unknown'}`
