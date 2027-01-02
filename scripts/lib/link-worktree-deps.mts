/**
 * link-worktree-deps: the ONE way a local worktree borrows its source checkout's dependency trees
 * (wt-new.sh, merge-stream.sh gate/warm-slot worktrees, merge-batch.mjs gate worktrees).
 *
 * Each requested `<rel>` (default `node_modules` + `worker/node_modules`) becomes a symlink to the REAL path of
 * `<source>/<rel>`, and the shared `<git-common-dir>/info/exclude` always carries the worktree-local entries
 * (the dependency links, the `.kovo/` tsc/state dir, the dispatcher's `.kovo-handoff.json`) so none of them is ever
 * `git add`-able or untracked noise. Per-link state: `linked` (ours, pointing at the source), `present` (a real
 * directory/file the worktree owns), `absent` (no source tree, or no parent dir in the worktree), `conflict`
 * (a symlink to some other tree; left untouched). A failing symlink/exclude write throws (callers fail loudly).
 *
 * Self-heal: a `<source>/<dep>/node_modules` SYMLINK is always poison (a past `ln -s` into an already-linked dir
 * plants it; it loops or dangles into a dead `/tmp/kovo-remote-*` tree and ELOOPs every recursive walker), so it is
 * unlinked with a one-line stderr warning before linking. Real directories are never touched. A `<wt>/<rel>` that
 * resolves to (or inside) the source tree itself (same checkout) is `present` and never gets a link.
 *
 * CLI: node scripts/lib/link-worktree-deps.mts --source <checkout> --wt <worktree> [<rel>...]
 *      prints `<rel>=<state>` pairs on one line.
 */
import { execFileSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  symlinkSync,
  unlinkSync,
} from 'node:fs'
import { basename, dirname, join, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'

/** Whether `checkout` has no npm packages at all (a merge host for good): no gate, build or npm tool can run in it. */
export const hostPackagesMissing = (checkout: string): boolean =>
  !existsSync(join(checkout, 'node_modules'))

export const WORKTREE_DEP_LINKS = Object.freeze(['node_modules', 'worker/node_modules'])
/** Worktree-local paths excluded via the shared info/exclude (anchored, one per line). */
const WORKTREE_EXCLUDES = Object.freeze([
  '/node_modules',
  '/worker/node_modules',
  '/.kovo/',
  '/.kovo-handoff.json',
])
type LinkState = 'linked' | 'present' | 'absent' | 'conflict'

function realOrEmpty(p: string): string {
  try {
    return realpathSync(p)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return '' // dangling link
    throw err
  }
}

/** Unlink a poisoned `<depReal>/node_modules` symlink (self-loop or dangling); real directories stay untouched. */
function pruneNestedDepLink(depReal: string): void {
  const nested = join(depReal, 'node_modules')
  if (!lstatSync(nested, { throwIfNoEntry: false })?.isSymbolicLink()) return
  const target = readlinkSync(nested)
  unlinkSync(nested)
  process.stderr.write(
    `link-worktree-deps: pruned poisoned nested symlink ${nested} -> ${target}\n`,
  )
}

function linkOne(source: string, wt: string, rel: string): LinkState {
  const src = join(source, rel)
  const dst = join(wt, rel)
  if (!existsSync(src)) return 'absent'
  const srcReal = realpathSync(src)
  if (basename(rel) === 'node_modules') pruneNestedDepLink(srcReal)
  const dstParentReal = realOrEmpty(dirname(dst))
  if (!dstParentReal) return 'absent'
  const dstResolved = join(dstParentReal, basename(dst))
  if (dstResolved === srcReal || dstResolved.startsWith(srcReal + sep)) return 'present'
  const st = lstatSync(dst, { throwIfNoEntry: false })
  if (st?.isSymbolicLink()) return realOrEmpty(dst) === srcReal ? 'linked' : 'conflict'
  if (st) return 'present'
  symlinkSync(srcReal, dst)
  return 'linked'
}

/** Idempotently append the worktree-local excludes to `<commonDir>/info/exclude`. */
function ensureWorktreeExcludes(commonDir: string): void {
  const file = join(commonDir, 'info', 'exclude')
  mkdirSync(dirname(file), { recursive: true })
  const text = existsSync(file) ? readFileSync(file, 'utf8') : ''
  const have = new Set(text.split('\n'))
  const missing = WORKTREE_EXCLUDES.filter(e => !have.has(e))
  if (missing.length === 0) return
  appendFileSync(file, `${text && !text.endsWith('\n') ? '\n' : ''}${missing.join('\n')}\n`)
}

/** Link `rels` of `source` into worktree `wt` and enforce the shared excludes. Returns each link's state. */
export function linkWorktreeDeps(
  source: string,
  wt: string,
  rels: readonly string[] = WORKTREE_DEP_LINKS,
): Record<string, LinkState> {
  const commonDir = execFileSync(
    'git',
    ['-C', wt, 'rev-parse', '--path-format=absolute', '--git-common-dir'],
    {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  ).trim()
  ensureWorktreeExcludes(commonDir)
  return Object.fromEntries(rels.map(rel => [rel, linkOne(source, wt, rel)]))
}

function main(argv: string[]): number {
  let source = ''
  let wt = ''
  const rels: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--source') source = argv[++i] ?? ''
    else if (a === '--wt') wt = argv[++i] ?? ''
    else rels.push(a)
  }
  if (!source || !wt)
    throw new Error('usage: link-worktree-deps.mts --source <checkout> --wt <worktree> [<rel>...]')
  const states = linkWorktreeDeps(
    resolve(source),
    resolve(wt),
    rels.length ? rels : WORKTREE_DEP_LINKS,
  )
  process.stdout.write(
    `${Object.entries(states)
      .map(([rel, s]) => `${rel}=${s}`)
      .join(' ')}\n`,
  )
  return 0
}

// realpath: node resolves a symlinked entry script, so import.meta.url never names the link itself.
// argv[1] is a plain argument (not a script) under `node -e` importers, so only realpath an existing path.
const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`link-worktree-deps: ${(err as Error).message}\n`)
    process.exitCode = 2
  }
}
