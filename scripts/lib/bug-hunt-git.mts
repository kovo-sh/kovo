/**
 * The git facts the audit gates share (bug-hunt-gate.mjs, next-council-gate.mjs, the FN hunt): production changes of a
 * range, and the files other worktrees hold dirty.
 */
import { existsSync, realpathSync } from 'node:fs'
import { createRequire } from 'node:module'
import { homedir } from 'node:os'
import { isAbsolute, join, relative, resolve } from 'node:path'

const { git } = createRequire(import.meta.url)('./fingerprint-ledger.mjs') as {
  git(repo: string, args: readonly string[]): string
  git(repo: string, args: readonly string[], allowFail: true): string | null
}

/** Production paths only: test dirs and `*.test.*` files never count toward the diff gate. */
export const PRODUCTION_PATHSPEC = Object.freeze([
  ...['src', 'scripts', 'packages', 'worker', ':(exclude)tests'],
  ...[':(exclude,glob)**/tests/**', ':(exclude,glob)**/*.test.*'],
])
const MAX_LEASE_FILES = 400 // kovo-cap: render:lane=bug-hunt-active-leases (a longer list says so: activeLeaseFilesTruncated)

export interface ActiveLeases {
  readonly activeLeaseFiles: string[]
  readonly activeLeaseFilesTruncated: boolean
  readonly skippedHostWorktrees: number
  readonly worktrees: readonly {
    readonly path: string
    readonly branch: string | null
    readonly dirty: number
  }[]
}

/**
 * Per-file changed LOC (added + deleted) for production paths in `range`. `-z` keeps paths unquoted;
 * renames report the destination path; binary files count 0.
 */
export function changedFileLoc(repo: string, range: string): { file: string; loc: number }[] {
  const out = git(repo, ['diff', '--numstat', '-z', range, '--', ...PRODUCTION_PATHSPEC])
  const tokens = out.split('\0')
  const files: { file: string; loc: number }[] = []
  for (let i = 0; i < tokens.length; i++) {
    const m = /^(\d+|-)\t(\d+|-)\t(.*)$/s.exec(tokens[i]!)
    if (!m) continue
    let file = m[3]!
    if (file === '') {
      file = tokens[i + 2] ?? ''
      i += 2
    }
    const loc = [m[1], m[2]].reduce((n: number, v) => n + (v === '-' ? 0 : Number(v)), 0)
    if (file) files.push({ file, loc })
  }
  return files
}

export function computeDelta(repo: string, baseSha: string) {
  const range = `${baseSha}..HEAD`
  const revs = git(repo, ['rev-list', '--no-merges', range, '--', ...PRODUCTION_PATHSPEC])
  const loc = changedFileLoc(repo, range).reduce((n, f) => n + f.loc, 0)
  return { range, nonTestCommits: revs.split('\n').filter(Boolean).length, nonTestChangedLoc: loc }
}

const unquote = (p: string) => p.replace(/^.* -> /, '').replace(/^"|"$/g, '')
const porcelainPaths = (out: string) =>
  out.split('\n').flatMap(l => (l.length > 3 ? [unquote(l.slice(3))] : []))

const realOrSelf = (p: string) => {
  try {
    return realpathSync(p)
  } catch {
    return resolve(p) // not created yet: nothing can live inside it, so the lexical path is exact
  }
}
/** `${KOVO_CACHE_DIR:-~/.cache/kovo}/tmp`: where the host checks out its own detached gate/review worktrees. */
const hostTmpRoot = (env: NodeJS.ProcessEnv) =>
  realOrSelf(join(env.KOVO_CACHE_DIR?.trim() || join(homedir(), '.cache', 'kovo'), 'tmp'))
const isInside = (path: string, root: string) => {
  const rel = relative(root, realOrSelf(path))
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel)
}

/**
 * Dirty files across every non-main worktree, so auto-fix dispatch never collides with a lease. Host-owned
 * temp worktrees (detached AND under `${KOVO_CACHE_DIR}/tmp`: warm gate slots, merge manifests, post-merge
 * reviews) are not agent leases and are skipped; the count stays visible in `skippedHostWorktrees`. Every
 * branch-carrying worktree is kept wherever it lives.
 */
export function activeLeases(repo: string, env: NodeJS.ProcessEnv = process.env): ActiveLeases {
  const blocks = (git(repo, ['worktree', 'list', '--porcelain'], true) ?? '').split('\n\n')
  const tmpRoot = hostTmpRoot(env)
  const files = new Set<string>()
  const worktrees: ActiveLeases['worktrees'][number][] = []
  let skippedHostWorktrees = 0
  blocks.forEach((block, idx) => {
    const lines = block.split('\n')
    const path = lines.find(l => l.startsWith('worktree '))?.slice(9)
    const branch = lines.find(l => l.startsWith('branch '))?.slice(18) ?? null
    const skip = lines.includes('bare') || lines.some(l => l.startsWith('prunable'))
    if (idx === 0 || !path || skip || branch === 'main' || !existsSync(path)) return
    if (branch === null && lines.includes('detached') && isInside(path, tmpRoot)) {
      skippedHostWorktrees += 1
      return
    }
    const status = git(path, ['status', '--porcelain', '--untracked-files=all'], true)
    const dirty = status === null ? [] : porcelainPaths(status)
    if (dirty.length) worktrees.push({ path, branch, dirty: dirty.length })
    for (const f of dirty) files.add(f)
  })
  const sorted = [...files].sort()
  return {
    activeLeaseFiles: sorted.slice(0, MAX_LEASE_FILES),
    activeLeaseFilesTruncated: sorted.length > MAX_LEASE_FILES,
    skippedHostWorktrees,
    worktrees,
  }
}
