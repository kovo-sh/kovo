/**
 * Host-dependency preflight of the whole-tree pre-enqueue check (`checkMergedTree`), run before tsc: every package
 * directory whose `node_modules` the gate links into each scratch worktree (link-worktree-deps.mts
 * `WORKTREE_DEP_LINKS`: the root and worker/) must have every dependency its package.json declares installed.
 *
 * Failure class (2026-12-15, new coordinator host): worker/node_modules was never installed, so the merged tree's
 * tsc failed TS2307 on a dependency worker/package.json declares; the bounce probed main ALONE, main failed the same
 * way, and auto-repair deferred every row as a red main. A missing install is a host fault, never a red main or a
 * branch bounce: it fails as the typed `host-deps` reason whose every detail line starts
 * `PRE_ENQUEUE_HOST_DEPS_MISSING dir=<package dir>`, and the main-alone probe (kovo-dispatch-dag-repair.mts) treats it as
 * a host fault (kovo-dispatch-red-main.mts `recordHostDepsMissing`).
 *
 * Outcomes split by cause (QA 8222489f9): the borrowed node_modules mirror MAIN's lockfile, so a dependency the
 * branch adds or changes (its package.json spec or package-lock.json entry differs from the gate base
 * `KOVO_GATE_BASE_REF`, else `main`) is no host gap. Only a missing dependency whose declaration equals main's is
 * PRE_ENQUEUE_HOST_DEPS_MISSING. A package dir whose dependency manifest the branch changed is installed from the
 * BRANCH lockfile into the check's own disposable worktree (the borrowed link is unlinked, never written through)
 * by the ONE sandboxed installer (pool-sync-deps.mts `REMOTE_NPM_CI_SH`: sandbox-dev npm ci, ~/.npmrc policy
 * intact), and the check continues. That install runs only on a pool node (`KOVO_POOL_REMOTE=1`): on the merge
 * host, or when the dir's node_modules is not a borrowed link, the check fails typed instead
 * (PRE_ENQUEUE_BRANCH_DEPS_UNPLACED / _UNISOLATED / _INSTALL_FAILED), never touching a shared tree.
 *
 * Root auto-heal (c111-support-codemod): a merge that lands a root dependency syncs pool nodes with a DETACHED
 * `npm ci` (sync-remote-main.mjs), so a check minutes later can borrow a root node_modules that still lags main's
 * lockfile. A root host gap therefore runs the ONE root repair (pool-sync-deps.mts `repairRootDeps`) ONCE against the
 * checkout owning the borrowed root node_modules: it waits on the shared `<git-dir>/kovo-sync-npm.lock` (an in-flight
 * sync install converges the tree), installs only on repairable stamp / sentinel / node_modules drift, and refuses
 * lockfile drift. One PRE_ENQUEUE_HOST_DEPS_AUTOHEAL line (stderr) reports it, the gap is re-verified once, and a
 * gap that survives fails PRE_ENQUEUE_HOST_DEPS_MISSING carrying the repair's diagnostic (never a retry loop). That
 * repair `npm ci` mutates a shared tree, so it shares the branch install's gate: only on a pool node
 * (`KOVO_POOL_REMOTE=1`); on the merge host the gap fails typed with a `not attempted` diagnostic.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, lstatSync, readFileSync, realpathSync, unlinkSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { WORKTREE_DEP_LINKS } from './link-worktree-deps.mts'
import { declaredRootPackages, REMOTE_NPM_CI_SH, repairRootDeps } from './pool-sync-deps.mts'
import type { PreEnqueueFailReason, PreEnqueueFailure } from './pre-enqueue-check.mts'

/** Detail / firstError token of a host-dependency gap (the `host-deps` pre-enqueue reason). */
export const PRE_ENQUEUE_HOST_DEPS_MISSING = 'PRE_ENQUEUE_HOST_DEPS_MISSING'
/** A branch-changed dependency manifest checked off a pool node: the merge host never installs. */
export const PRE_ENQUEUE_BRANCH_DEPS_UNPLACED = 'PRE_ENQUEUE_BRANCH_DEPS_UNPLACED'
/** The dir's node_modules is a real directory (not a borrowed link): installing could write a shared tree. */
export const PRE_ENQUEUE_BRANCH_DEPS_UNISOLATED = 'PRE_ENQUEUE_BRANCH_DEPS_UNISOLATED'
/** The isolated branch-lockfile install failed, or left a declared dependency missing. */
export const PRE_ENQUEUE_BRANCH_DEPS_INSTALL_FAILED = 'PRE_ENQUEUE_BRANCH_DEPS_INSTALL_FAILED'
/** Progress line (stderr) of a completed isolated branch-lockfile install. */
export const PRE_ENQUEUE_BRANCH_DEPS_INSTALLED = 'PRE_ENQUEUE_BRANCH_DEPS_INSTALLED'
/** Progress line (stderr) of the one root host-gap repair attempt (`repairRootDeps`) and its re-verification. */
export const PRE_ENQUEUE_HOST_DEPS_AUTOHEAL = 'PRE_ENQUEUE_HOST_DEPS_AUTOHEAL'
/** `PreEnqueueFailReason` of a host-dependency gap: a host fault, never auto-repaired. */
export const HOST_DEPS_REASON = 'host-deps' satisfies PreEnqueueFailReason

/** One sandboxed `npm ci` of a package dir (the remote check's own timeout bounds it too). */
const BRANCH_DEPS_INSTALL_TIMEOUT_MS = 15 * 60_000 // kovo-cap: physical:BRANCH_DEPS_NPM_CI_TIMEOUT
/** npm output buffered from the install (only its tail is reported). */
const INSTALL_MAX_BUFFER = 64 << 20 // kovo-cap: physical:BRANCH_DEPS_NPM_CI_OUTPUT_BYTES
const INSTALL_TAIL_LINES = 12
/** A git blob read into memory (lockfiles are ~0.2 MB; spawnSync defaults to 1 MiB). */
const GIT_BLOB_MAX_BYTES = 256 * 1024 * 1024 // kovo-cap: physical:BASE_LOCKFILE_BLOB_BYTES
const LOCK_FILE = 'package-lock.json'
const DEP_FIELDS = ['dependencies', 'devDependencies'] as const

type Env = NodeJS.ProcessEnv
type Json = Record<string, unknown>
/** A package dir's dependency manifest: declared specs + lockfile `packages` entries (root entry excluded). */
interface Manifest {
  readonly specs: ReadonlyMap<string, string>
  readonly lock: Json
}
/** One package directory (worktree-relative, `.` = root) and its gate-relevant dependency state. */
interface DirState {
  readonly dir: string
  readonly link: string
  readonly declared: number
  /** Missing declared deps whose declaration equals the base's: the host's own gap. */
  readonly hostMissing: readonly string[]
  /** The branch changed this dir's dependency manifest: it is gated on an isolated branch-lockfile install. */
  readonly changed: boolean
}

const asObject = (v: unknown): Json =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : {}
const parse = (text: string | null): Json => (text === null ? {} : asObject(JSON.parse(text)))

function manifestOf(pkgText: string | null, lockText: string | null): Manifest {
  const pkg = parse(pkgText)
  const specs = new Map<string, string>()
  for (const field of DEP_FIELDS)
    for (const [name, spec] of Object.entries(asObject(pkg[field])))
      if (!specs.has(name)) specs.set(name, JSON.stringify(spec))
  const { '': _root, ...lock } = asObject(parse(lockText).packages)
  return { specs, lock }
}

const lockEntry = (m: Manifest, name: string): string =>
  JSON.stringify(m.lock[`node_modules/${name}`] ?? null)
/** `name`'s declaration (spec + lock entry) differs between the base and the merged tree. */
const branchChanged = (base: Manifest, tree: Manifest, name: string): boolean =>
  base.specs.get(name) !== tree.specs.get(name) || lockEntry(base, name) !== lockEntry(tree, name)
const sortedJson = (o: Json): string =>
  JSON.stringify(
    Object.keys(o)
      .sort()
      .map(k => [k, o[k]]),
  )
const manifestChanged = (base: Manifest, tree: Manifest): boolean =>
  sortedJson(Object.fromEntries(base.specs)) !== sortedJson(Object.fromEntries(tree.specs)) ||
  sortedJson(base.lock) !== sortedJson(tree.lock)

const git = (wt: string, args: readonly string[]) =>
  spawnSync('git', ['-C', wt, ...args], { encoding: 'utf8', maxBuffer: GIT_BLOB_MAX_BYTES })

/** The gate base commit of `wt` (`KOVO_GATE_BASE_REF`, else `main`), or null when it does not resolve. */
function resolveBase(wt: string, env: Env): string | null {
  const ref = env.KOVO_GATE_BASE_REF || 'main'
  const r = git(wt, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  return r.status === 0 ? r.stdout.trim() : null
}

/** `rel` at `base` (null when the path is absent there). */
function baseFile(wt: string, base: string, rel: string): string | null {
  const ls = git(wt, ['ls-tree', '--name-only', base, '--', rel])
  if (ls.status !== 0) throw new Error(`git ls-tree ${base} -- ${rel} failed in ${wt}`)
  if (!ls.stdout.trim()) return null
  const blob = git(wt, ['cat-file', 'blob', `${base}:${rel}`])
  if (blob.status !== 0) throw new Error(`git cat-file ${base}:${rel} failed in ${wt}`)
  return blob.stdout
}

const treeFile = (path: string): string | null =>
  existsSync(path) ? readFileSync(path, 'utf8') : null
const installed = (wt: string, link: string, name: string): boolean =>
  existsSync(join(wt, link, name, 'package.json'))

/** Every package dir of `wt` that declares dependencies, classified against `base` (null base: nothing is branch-changed). */
function dirStates(wt: string, base: string | null): DirState[] {
  const states: DirState[] = []
  for (const link of WORKTREE_DEP_LINKS) {
    const dir = dirname(link)
    const pkgJson = join(wt, dir, 'package.json')
    if (!existsSync(pkgJson)) continue // no package here: nothing declared, nothing to install
    const tree = manifestOf(readFileSync(pkgJson, 'utf8'), treeFile(join(wt, dir, LOCK_FILE)))
    const rel = (f: string) => (dir === '.' ? f : `${dir}/${f}`)
    const baseManifest =
      base === null
        ? tree
        : manifestOf(baseFile(wt, base, rel('package.json')), baseFile(wt, base, rel(LOCK_FILE)))
    const names = [...tree.specs.keys()].sort()
    const missing = names.filter(name => !installed(wt, link, name))
    const hostMissing = missing.filter(name => !branchChanged(baseManifest, tree, name))
    const changed = manifestChanged(baseManifest, tree)
    if (hostMissing.length || changed)
      states.push({ dir, link, declared: names.length, hostMissing, changed })
  }
  return states
}

const failure = (lines: readonly string[], dirs: readonly string[]): PreEnqueueFailure => ({
  reason: HOST_DEPS_REASON,
  detail: lines.join('\n'),
  failedFiles: dirs.map(d => join(d, 'package.json')),
  firstError: lines[0] ?? '',
})

const tail = (text: string): string =>
  text
    .split('\n')
    .map(l => l.trimEnd())
    .filter(Boolean)
    .slice(-INSTALL_TAIL_LINES)
    .join(' | ')

/** Install `s.dir` from the branch lockfile into `wt`'s own tree; null on success, else the failure line. */
function installIsolated(wt: string, s: DirState, env: Env): string | null {
  const at = join(wt, s.link)
  const st = lstatSync(at, { throwIfNoEntry: false })
  if (st && !st.isSymbolicLink())
    return (
      `${PRE_ENQUEUE_BRANCH_DEPS_UNISOLATED} dir=${s.dir}: ${s.link} is a real directory, not a borrowed link; ` +
      'refusing to install the branch lockfile into a tree this check does not own'
    )
  if (!existsSync(join(wt, s.dir, LOCK_FILE)))
    return `${PRE_ENQUEUE_BRANCH_DEPS_INSTALL_FAILED} dir=${s.dir}: no ${LOCK_FILE} to install from`
  if (st) unlinkSync(at) // drops only the borrowed symlink; the shared target is never written
  const { NODE_TEST_CONTEXT: _ctx, ...childEnv } = env
  const r = spawnSync('sh', ['-c', REMOTE_NPM_CI_SH], {
    cwd: join(wt, s.dir),
    env: childEnv,
    encoding: 'utf8',
    timeout: BRANCH_DEPS_INSTALL_TIMEOUT_MS,
    killSignal: 'SIGKILL',
    maxBuffer: INSTALL_MAX_BUFFER,
  })
  if (r.status !== 0) {
    const why = r.error?.message ?? (r.signal ? `signal ${r.signal}` : `exit ${r.status}`)
    return `${PRE_ENQUEUE_BRANCH_DEPS_INSTALL_FAILED} dir=${s.dir} (${why}): ${tail(`${r.stdout}\n${r.stderr}`)}`
  }
  const names = [...manifestOf(treeFile(join(wt, s.dir, 'package.json')), null).specs.keys()]
  const still = names.filter(name => !installed(wt, s.link, name)).sort()
  if (still.length)
    return `${PRE_ENQUEUE_BRANCH_DEPS_INSTALL_FAILED} dir=${s.dir}: still missing after npm ci (${still.join(', ')})`
  process.stderr.write(
    `${PRE_ENQUEUE_BRANCH_DEPS_INSTALLED} dir=${s.dir} declared=${s.declared} ` +
      '(branch lockfile, isolated in this check worktree)\n',
  )
  return null
}

const ROOT_DIR = '.'
const errText = (e: unknown): string => (e instanceof Error ? e.message : String(e))

/**
 * One `repairRootDeps` run on the checkout owning `wt`'s borrowed root node_modules (the link's real parent; a
 * dangling link throws). Its `npm ci` mutates that shared checkout, so like the branch-lockfile install it runs only
 * on a pool node (`KOVO_POOL_REMOTE=1`), never on the merge host. Returns the diagnostic carried by a surviving gap's
 * failure line.
 */
function autoHealRootDeps(wt: string, env: Env): string {
  if (env.KOVO_POOL_REMOTE !== '1')
    return 'not attempted: the root repair runs npm ci only on a pool node, never on the merge host'
  const at = join(wt, 'node_modules')
  if (!lstatSync(at, { throwIfNoEntry: false })?.isSymbolicLink())
    return 'not attempted: root node_modules is not a borrowed link (no source checkout to repair)'
  const repoDir = dirname(realpathSync(at))
  const r = repairRootDeps({
    repoDir,
    expectedHash: null,
    requiredSentinels: declaredRootPackages(repoDir),
  })
  const after = r.after.status === 'pass' ? 'pass' : `${r.after.reason}`
  return `checkout=${repoDir} action=${r.action} parity=${after} error=${r.error ?? 'none'}`
}

/** `autoHealRootDeps`, any throw (dangling link, git, fs) folded into the diagnostic: the gap still fails closed. */
function tryAutoHealRootDeps(wt: string, env: Env): string {
  try {
    return autoHealRootDeps(wt, env)
  } catch (e) {
    return `failed: ${errText(e)}`
  }
}

/**
 * The typed `host-deps` failure of `wt` (one detail line per package directory), else null when the check may
 * continue: everything installed, or every branch-changed package dir installed in isolation on this pool node.
 */
export function hostDepsFailure(wt: string): PreEnqueueFailure | null {
  const env = process.env
  const base = resolveBase(wt, env)
  const rootGap = (all: readonly DirState[]) =>
    all.some(s => s.dir === ROOT_DIR && s.hostMissing.length)
  let states = dirStates(wt, base)
  let heal: string | null = null
  if (rootGap(states)) {
    heal = tryAutoHealRootDeps(wt, env)
    states = dirStates(wt, base) // the single re-verification
    const outcome = rootGap(states) ? 'still-missing' : 'healed'
    process.stderr.write(`${PRE_ENQUEUE_HOST_DEPS_AUTOHEAL} dir=${ROOT_DIR} ${outcome} ${heal}\n`)
  }
  const gaps = states.filter(s => s.hostMissing.length)
  if (gaps.length) {
    const lines = gaps.map(
      g =>
        `${PRE_ENQUEUE_HOST_DEPS_MISSING} dir=${g.dir} missing=${g.hostMissing.length}/${g.declared} ` +
        `(${g.hostMissing.join(', ')}): install this host's dependencies (npm ci in ${g.dir}); ` +
        'a host fault, not a red main or a branch bounce' +
        (g.dir === ROOT_DIR && heal !== null ? ` (autoheal: ${heal})` : ''),
    )
    return failure(
      lines,
      gaps.map(g => g.dir),
    )
  }
  const changed = states.filter(s => s.changed)
  if (!changed.length) return null
  if (env.KOVO_POOL_REMOTE !== '1') {
    const lines = changed.map(
      s =>
        `${PRE_ENQUEUE_BRANCH_DEPS_UNPLACED} dir=${s.dir}: the branch changes this dir's dependencies; ` +
        'its isolated branch-lockfile install runs only on a pool node, never on the merge host',
    )
    return failure(
      lines,
      changed.map(s => s.dir),
    )
  }
  const failed: { dir: string; line: string }[] = []
  for (const s of changed) {
    const line = installIsolated(wt, s, env)
    if (line) failed.push({ dir: s.dir, line })
  }
  return failed.length
    ? failure(
        failed.map(f => f.line),
        failed.map(f => f.dir),
      )
    : null
}
