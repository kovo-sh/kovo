/**
 * The gate base of the Bitter-Lesson heuristic counts (`scripts/check-bl-heuristic-ratchet.mts`,
 * `scripts/bitter-lesson-factory.mts`): the scan root at the merge base, scanned with the running checkout's scanner.
 *
 * Base commit: the merge base of HEAD and `KOVO_GATE_BASE_REF` (else `origin/main`). A gated tree is composed on its
 * base, so there the merge base IS that ref; on a branch main has moved past, main's own later cuts are not the branch's
 * growth. When HEAD is itself the merge base (main, or a checkout of a landed commit) the base is HEAD's first parent.
 *
 * Fails closed as `no_base` (never an empty allowance, never a pass): not a git checkout, a shallow clone (a truncated
 * history can hide the real merge base), an unresolvable ref, no common ancestor, a root commit, a base without the
 * scan root, or a missing / unreadable base blob.
 *
 * Cost: at most four git processes (`rev-parse`, `merge-base`, `ls-tree`, one `cat-file --batch`). A base file whose
 * blob is byte-identical to the current file at the same path reuses its scan, so only changed files are parsed again.
 */
import { type BlFileScan, type BlSource, isBlScannedPath, scanBlSources } from './bl-audit-debt.mts'
import { GateGitReadError, gateGitRead } from './gate-git.mts'
import { catFileBlobs } from './kernel-post-review-scan.ts'
import { gitBlobOid } from './static-program-cache.mts'

const DEFAULT_BASE_REF = 'origin/main'

export interface BlBase {
  readonly commit: string
  /** How `commit` was chosen, for messages. */
  readonly why: string
  readonly files: readonly BlFileScan[]
}
export type BlBaseLoad =
  | { readonly kind: 'ok'; readonly base: BlBase }
  | { readonly kind: 'no_base'; readonly reason: string }

class NoBase extends Error {}

/** A git read whose failure means "no base", with what was being resolved. */
function read(cwd: string, args: readonly string[], what: string): string {
  try {
    return gateGitRead(cwd, args)
  } catch (err) {
    if (err instanceof GateGitReadError) throw new NoBase(`${what} (${err.message})`)
    throw err
  }
}

function resolveBaseCommit(cwd: string, ref: string): Pick<BlBase, 'commit' | 'why'> {
  // `HEAD^@` lists HEAD's parents (first parent first) and prints nothing for a root commit.
  const probe = ['rev-parse', '--is-shallow-repository', 'HEAD', 'HEAD^@']
  const [shallow, head = '', parent] = read(cwd, probe, `${cwd} has no readable HEAD commit`)
    .trim()
    .split('\n')
  if (shallow !== 'false')
    throw new NoBase('shallow clone: fetch the full history (`git fetch --unshallow`)')
  const mergeBase = read(
    cwd,
    ['merge-base', '--end-of-options', ref, 'HEAD'],
    `no merge base of HEAD and ${ref}: fetch it, or set KOVO_GATE_BASE_REF`,
  ).trim()
  if (mergeBase !== head) return { commit: mergeBase, why: `merge base of HEAD and ${ref}` }
  if (parent === undefined)
    throw new NoBase(`HEAD ${head.slice(0, 12)} is the merge base with ${ref} and has no parent`)
  return { commit: parent, why: `HEAD~1: HEAD is the merge base with ${ref}` }
}

/** `[scan-root-relative path, blob oid]` of every scanned file at `commit`. */
function listBase(cwd: string, commit: string, rootLabel: string): (readonly [string, string])[] {
  const at = `${commit.slice(0, 12)}:${rootLabel}`
  const listing = read(
    cwd,
    ['ls-tree', '-r', '-z', commit, '--', rootLabel],
    `cannot list base ${at}`,
  )
  if (listing === '') throw new NoBase(`base ${at} does not exist`)
  const prefix = rootLabel === '.' ? '' : `${rootLabel}/`
  return listing.split('\0').flatMap(entry => {
    // `<mode> <type> <oid>\t<path>`; regular files only, like the worktree walk (no symlinks, no submodules).
    const tab = entry.indexOf('\t')
    const [mode = '', , oid = ''] = entry.slice(0, tab).split(' ')
    const file = entry.slice(tab + 1 + prefix.length)
    return mode.startsWith('100') && isBlScannedPath(file) ? [[file, oid] as const] : []
  })
}

function scanBase(
  cwd: string,
  commit: string,
  rootLabel: string,
  sources: readonly BlSource[],
  scanned: readonly BlFileScan[],
): BlFileScan[] {
  const texts = new Map(sources.map(s => [s.file, s.text]))
  const scans = new Map(scanned.map(f => [f.file, f]))
  const same: BlFileScan[] = []
  const changed: (readonly [string, string])[] = []
  for (const [file, oid] of listBase(cwd, commit, rootLabel)) {
    const text = texts.get(file)
    const scan = scans.get(file)
    if (text !== undefined && scan !== undefined && gitBlobOid(text) === oid) same.push(scan)
    else changed.push([file, oid])
  }
  const blobs = catFileBlobs(
    cwd,
    changed.map(([, oid]) => oid),
  )
  const old = changed.map(([file, oid], i): BlSource => {
    const text = blobs[i]
    if (typeof text !== 'string')
      throw new NoBase(`base file ${rootLabel}/${file} (blob ${oid}) is missing or unreadable`)
    return { file, text }
  })
  return [...same, ...scanBlSources(old)]
}

/** The scan of `rootLabel` (relative to `cwd`) at the gate base; `scanned` is the current scan of `sources`. */
export function loadBlBase(o: {
  readonly cwd: string
  readonly rootLabel: string
  readonly sources: readonly BlSource[]
  readonly scanned: readonly BlFileScan[]
  readonly env: Readonly<Record<string, string | undefined>>
}): BlBaseLoad {
  try {
    const at = resolveBaseCommit(o.cwd, o.env.KOVO_GATE_BASE_REF?.trim() || DEFAULT_BASE_REF)
    const files = scanBase(o.cwd, at.commit, o.rootLabel, o.sources, o.scanned)
    return { kind: 'ok', base: { ...at, files } }
  } catch (err) {
    if (err instanceof NoBase || err instanceof GateGitReadError)
      return { kind: 'no_base', reason: `cannot resolve the base tree: ${err.message}` }
    throw err
  }
}
