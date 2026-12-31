/**
 * The base tree a gate compares the checkout with: `RepoInvariantContext.base()` (`scripts/check-repo-invariants.mts`)
 * and the Bitter-Lesson heuristic counts (`scripts/lib/bl-base-scan.mts`).
 *
 * Base commit: the merge base of HEAD and `KOVO_GATE_BASE_REF` (else `origin/main`). A gated tree is composed on its
 * base, so there the merge base IS that ref; on a branch main has moved past, main's own later changes are not the
 * branch's. When HEAD is itself the merge base (main, or a checkout of a landed commit) the base is HEAD's first parent.
 *
 * Fails closed as `no_base` (never an empty base, never a pass): not a git checkout, a shallow clone (a truncated
 * history can hide the real merge base), an unresolvable ref, no common ancestor, a root commit, a base without the
 * listed directory, or a missing / unreadable base blob.
 *
 * Cost: at most four git processes (`rev-parse`, `merge-base`, `ls-tree`, one `cat-file --batch`), and base text is read
 * only for files whose current bytes differ.
 */
import { catFileBlobs, GateGitReadError, gateGitRead } from './gate-git.mts'
import { gitBlobOid } from './static-program-cache.mts'

const DEFAULT_BASE_REF = 'origin/main'

export interface BaseTree {
  readonly commit: string
  /** How `commit` was chosen, for messages. */
  readonly why: string
  /** Every listed file the base holds. */
  readonly paths: ReadonlySet<string>
  /** Base text of each of `paths` whose current text differs or is gone. */
  readonly old: ReadonlyMap<string, string>
}
export type BaseTreeLoad =
  | { readonly kind: 'ok'; readonly base: BaseTree }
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

function resolveBaseCommit(cwd: string, ref: string): Pick<BaseTree, 'commit' | 'why'> {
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

/** `[path relative to dir, blob oid]` of every file under `dir` at `commit` that `keep` accepts. */
function listBase(
  cwd: string,
  commit: string,
  dir: string,
  keep: (file: string) => boolean,
): (readonly [string, string])[] {
  const at = `${commit.slice(0, 12)}:${dir}`
  const listing = read(cwd, ['ls-tree', '-r', '-z', commit, '--', dir], `cannot list base ${at}`)
  if (listing === '') throw new NoBase(`base ${at} does not exist`)
  const prefix = dir === '.' ? '' : `${dir}/`
  return listing.split('\0').flatMap(entry => {
    // `<mode> <type> <oid>\t<path>`; regular files only, like the worktree walk (no symlinks, no submodules).
    const tab = entry.indexOf('\t')
    const [mode = '', , oid = ''] = entry.slice(0, tab).split(' ')
    const file = entry.slice(tab + 1 + prefix.length)
    return mode.startsWith('100') && keep(file) ? [[file, oid] as const] : []
  })
}

/**
 * The base of the files under `dir` (relative to `cwd`; `.` is the whole tree) that `keep` accepts. `keep`, `now` (the
 * current text, `null` when the file is gone) and the result all name files relative to `dir`.
 */
export function loadBaseTree(o: {
  readonly cwd: string
  readonly dir: string
  readonly env: Readonly<Record<string, string | undefined>>
  readonly keep: (file: string) => boolean
  readonly now: (file: string) => string | null
}): BaseTreeLoad {
  try {
    const at = resolveBaseCommit(o.cwd, o.env.KOVO_GATE_BASE_REF?.trim() || DEFAULT_BASE_REF)
    const listed = listBase(o.cwd, at.commit, o.dir, o.keep)
    const changed = listed.filter(([file, oid]) => {
      const text = o.now(file)
      return text === null || gitBlobOid(text) !== oid
    })
    const blobs = catFileBlobs(
      o.cwd,
      changed.map(([, oid]) => oid),
    )
    const old = changed.map(([file, oid], i): [string, string] => {
      const text = blobs[i]
      if (typeof text !== 'string')
        throw new NoBase(`base file ${o.dir}/${file} (blob ${oid}) is missing or unreadable`)
      return [file, text]
    })
    const paths = new Set(listed.map(([file]) => file))
    return { kind: 'ok', base: { ...at, paths, old: new Map(old) } }
  } catch (err) {
    if (err instanceof NoBase || err instanceof GateGitReadError)
      return { kind: 'no_base', reason: `cannot resolve the base tree: ${err.message}` }
    throw err
  }
}
