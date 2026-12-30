/**
 * The run's intake pin: the ONE commit every Tier 2 citation resolves at and the attorney's `/repos` mount is exported
 * from, so the source a model reads is byte for byte the source its citations are checked against.
 *
 * - A root that IS a git toplevel whose working tree equals its `HEAD` commit pins that commit in its own object store
 *   (`repo_git`).
 * - Any other tree is sealed at intake as one deterministic commit in a fresh bare store under the caller's
 *   `snapshotParent` (`intake_snapshot`): a checkout with uncommitted or untracked files (the scan ran against those
 *   bytes, not against `HEAD`), a `.git`-less local `--repo` intake, an unborn `HEAD`, or a directory nested inside some
 *   unrelated parent checkout.
 * - A git repository nested in the tree (the repos of a multi-repo mount, an embedded clone, a checked-out submodule) is
 *   sealed as regular files under its relative path, by its own index and ignore rules, at any depth. A submodule with
 *   no files on disk stays a gitlink, listed in `PinnedRepo.unmaterialized`: it is never exported as an empty directory.
 *
 * Sealing is lazy and off the event loop: the Tier 2 Judged pass pins when it is about to run (a run that never reaches
 * it never walks the tree), every `git` child runs asynchronously, and the pass's registered wall
 * (`resolveTier2JudgedWallMs`) aborts a seal still running at the wall (the pass is then skipped, `repo_unpinned`).
 *
 * The working tree and the repository's own files are never written. The comparison with `HEAD` runs in the fresh store
 * over a copy of the repository's index (unchanged files are matched by stat, not re-read) with the repository's objects
 * as alternates, and never reads the repository's config: an untrusted checkout can name no filter or monitor command.
 */
import type { Phase2AbortSignal } from '../../core/lifecycle/phase-signals.ts'
import { execFileSync } from 'node:child_process'
import { addAbortListener } from 'node:events'
import {
  appendFileSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { devNull } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { StringDecoder } from 'node:string_decoder'
import { TIER2_CITED_BLOB_MAX_BYTES } from '../../core/budgets/run-safety-budgets-llm.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { spawnDisposable } from '../../runtime/disposable-handles.ts'

/**
 * Where the pinned intake commit lives: the repo's own object store (`repo_git`), or a bare store sealed from the
 * working tree at intake (`intake_snapshot`, owned by the pin and deleted by `releaseRepoIntake`).
 */
export type IntakeObjectStore = 'repo_git' | 'intake_snapshot'

/** What the pinned tree holds at a citable path: a regular file, or a submodule whose files were not on disk at intake. */
export type PinnedEntry =
  | { readonly kind: 'blob' }
  | { readonly kind: 'unmaterialized_gitlink'; readonly path: string }

/** The run's repo root, the object store holding its intake commit, and that commit. */
export interface PinnedRepo {
  readonly root: string
  readonly gitDir: string
  readonly store: IntakeObjectStore
  readonly intakeHeadSha: string
  /** Every submodule of the pinned tree with no files on disk at intake (`path` is relative to `root`). */
  readonly unmaterialized: readonly Extract<PinnedEntry, { kind: 'unmaterialized_gitlink' }>[]
  /** Host directory for sealed stores and exported trees (never inside an attorney-writable mount). */
  readonly snapshotParent: string
}

export type RepoIntakePin =
  | { readonly kind: 'pinned'; readonly repo: PinnedRepo }
  | { readonly kind: 'unpinned'; readonly detail: string }

const isObjectId = (s: string): boolean =>
  (s.length === 40 || s.length === 64) &&
  [...s].every(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))

/** The tree and index mode of a gitlink (a submodule or embedded repository recorded as a commit id). */
const GITLINK_MODE = '160000'

/** The caller's env minus every inherited `GIT_*` (a hook's `GIT_DIR` / `GIT_INDEX_FILE` must never redirect a read). */
function gitEnv(extra: Readonly<Record<string, string>>): NodeJS.ProcessEnv {
  const inherited = Object.entries(runtimeConfigEnv()).filter(([k]) => !k.startsWith('GIT_'))
  return { ...Object.fromEntries(inherited), ...extra }
}
/** Sealing runs with no system / global config: an untrusted tree's `.gitattributes` can name no configured filter. */
const ISOLATED_CONFIG = { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: devNull }

export const gitRun = (
  args: readonly string[],
  extra: Readonly<Record<string, string>> = {},
): Buffer =>
  execFileSync('git', args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: TIER2_CITED_BLOB_MAX_BYTES,
    env: gitEnv(extra),
  })

/**
 * `gitRun` as an async child: a whole-tree seal never blocks the server event loop. The child is its own process group,
 * reaped when it settles or `signal` aborts it (the Judged pass's registered wall); stdin is closed, an error thrown by
 * `onStdout` fails the run, and a cut failure stderr says so.
 */
async function streamGit(
  args: readonly string[],
  extra: Readonly<Record<string, string>>,
  signal: AbortSignal,
  onStdout: (chunk: Buffer) => void,
): Promise<void> {
  signal.throwIfAborted()
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, 'git', args, {
    env: gitEnv(extra),
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const err: Buffer[] = []
  let errBytes = 0
  await new Promise<void>((resolveRun, rejectRun) => {
    teardown.use(addAbortListener(signal, () => rejectRun(signal.reason)))
    child.stdout?.on('data', (chunk: Buffer) => {
      try {
        onStdout(chunk)
      } catch (cause) {
        rejectRun(cause)
      }
    })
    child.stderr?.on('data', (chunk: Buffer) => {
      errBytes += chunk.length
      if (errBytes <= TIER2_CITED_BLOB_MAX_BYTES) err.push(chunk)
    })
    child.once('error', rejectRun)
    child.once('close', (code, exitSignal) => {
      if (code === 0) return resolveRun()
      const status = code === null ? `signal ${exitSignal ?? 'unknown'}` : `exit ${code}`
      const cut =
        errBytes > TIER2_CITED_BLOB_MAX_BYTES
          ? ` [stderr cut at ${TIER2_CITED_BLOB_MAX_BYTES} bytes]`
          : ''
      rejectRun(
        new Error(`git failed (${status}): ${Buffer.concat(err).toString('utf8').trim()}${cut}`),
      )
    })
  })
}

/** `streamGit`'s whole stdout; past `TIER2_CITED_BLOB_MAX_BYTES` it fails closed (as `gitRun`'s `maxBuffer`). */
async function gitRunAsync(
  args: readonly string[],
  extra: Readonly<Record<string, string>>,
  signal: AbortSignal,
): Promise<string> {
  const out: Buffer[] = []
  let outBytes = 0
  await streamGit(args, extra, signal, chunk => {
    outBytes += chunk.length
    if (outBytes > TIER2_CITED_BLOB_MAX_BYTES)
      throw new Error(`git ${args.join(' ')}: stdout past ${TIER2_CITED_BLOB_MAX_BYTES} bytes`)
    out.push(chunk)
  })
  return Buffer.concat(out).toString('utf8')
}

/** The NUL-ended stdout records `keep` accepts, filtered as they stream: a listing of a large tree is never held whole. */
async function gitRecords(
  args: readonly string[],
  extra: Readonly<Record<string, string>>,
  signal: AbortSignal,
  keep: (record: string) => boolean,
): Promise<readonly string[]> {
  const kept: string[] = []
  const decoder = new StringDecoder('utf8')
  let open = ''
  await streamGit(args, extra, signal, chunk => {
    const records = (open + decoder.write(chunk)).split('\0')
    open = records.pop()!
    for (const record of records) if (keep(record)) kept.push(record)
  })
  return kept
}

const objectIdOf = (id: string, what: string): string => {
  if (!isObjectId(id)) throw new Error(`${what} returned a non-object id (${id.length} chars)`)
  return id
}

/** A git toplevel with a `HEAD` commit: what its working tree is compared with. */
interface Checkout {
  readonly gitDir: string
  readonly objectFormat: string
  readonly objectsDir: string
  readonly indexFile: string
  readonly excludeFile: string
  readonly headCommit: string
  readonly headTree: string
}

/** `root` is its own git toplevel with a resolvable `HEAD` commit -> that checkout; else `null`. */
async function checkoutOf(root: string, signal: AbortSignal): Promise<Checkout | null> {
  let top: string
  try {
    top = (await gitRunAsync(['-C', root, 'rev-parse', '--show-toplevel'], {}, signal)).trim()
  } catch (err) {
    if (signal.aborted) throw err
    return null // not inside any work tree
  }
  // A tree nested inside an unrelated parent checkout must never pin the parent's HEAD (paths are toplevel-relative).
  if (realpathSync(top) !== realpathSync(root)) return null
  const query = ['--show-object-format', '--path-format=absolute', '--absolute-git-dir']
  for (const path of ['objects', 'index', 'info/exclude']) query.push('--git-path', path)
  let out: string
  try {
    const args = ['-C', root, 'rev-parse', ...query, 'HEAD^{commit}', 'HEAD^{tree}']
    out = await gitRunAsync(args, {}, signal)
  } catch (err) {
    if (signal.aborted) throw err
    return null // unborn HEAD: seal the tree as it stands
  }
  const [objectFormat, gitDir, objectsDir, indexFile, excludeFile, commit, tree] = out.split('\n')
  return {
    gitDir: gitDir!,
    objectFormat: objectFormat!,
    objectsDir: objectsDir!,
    indexFile: indexFile!,
    excludeFile: excludeFile!,
    headCommit: objectIdOf(commit ?? '', 'rev-parse HEAD^{commit}'),
    headTree: objectIdOf(tree ?? '', 'rev-parse HEAD^{tree}'),
  }
}

/** A fresh bare store reading `alternate`'s objects; every path keeps its raw bytes (no eol, ident or filter rewrite). */
function initStore(gitDir: string, objectFormat: string, alternate: string | null): void {
  const format = `--object-format=${objectFormat}`
  gitRun(['init', '--bare', '--quiet', '--template=', format, gitDir], ISOLATED_CONFIG)
  writeStoreConfig(gitDir, alternate)
}

/** Raw-bytes attributes plus `alternate` as the store's first object alternate. */
function writeStoreConfig(gitDir: string, alternate: string | null): void {
  mkdirSync(join(gitDir, 'info'), { recursive: true })
  const raw = '* -text -ident !eol !filter !working-tree-encoding\n'
  writeFileSync(join(gitDir, 'info', 'attributes'), raw)
  if (alternate !== null) addAlternate(gitDir, alternate)
}

/** The store also reads the objects in `objectsDir`. */
function addAlternate(gitDir: string, objectsDir: string): void {
  appendFileSync(join(gitDir, 'objects', 'info', 'alternates'), `${objectsDir}\n`)
}

/** `initStore` for the async seal (same layout, every `git` child off the event loop). */
async function initStoreAsync(
  gitDir: string,
  objectFormat: string,
  alternate: string | null,
  signal: AbortSignal,
): Promise<void> {
  const args = [
    'init',
    '--bare',
    '--quiet',
    '--template=',
    `--object-format=${objectFormat}`,
    gitDir,
  ]
  await gitRunAsync(args, ISOLATED_CONFIG, signal)
  writeStoreConfig(gitDir, alternate)
}

/** Copy the checkout's index (and a split index's shared part) with an mtime no later than its own. */
function copyIndex(checkout: Checkout, gitDir: string, indexFile: string): void {
  if (!existsSync(checkout.indexFile)) return
  const from = dirname(checkout.indexFile)
  for (const name of readdirSync(from))
    if (name.startsWith('sharedindex.')) copyFileSync(join(from, name), join(gitDir, name))
  copyFileSync(checkout.indexFile, indexFile)
  // git re-reads a file as new as its index: a later copy time would hide an edit made just after the index write.
  const seconds = Math.floor(statSync(checkout.indexFile).mtimeMs / 1000)
  utimesSync(indexFile, seconds, seconds)
}

/** The fresh store one pin seals into: `gitDir`, its object format, and the wall that aborts the seal. */
interface SealStore {
  readonly gitDir: string
  readonly objectFormat: string
  readonly signal: AbortSignal
}

/** One sealed directory: its tree id and its submodules with no files on disk (paths relative to that directory). */
interface SealedDir {
  readonly tree: string
  readonly unmaterialized: readonly string[]
}

/** What stands on disk where a directory's index or listing names a nested repository. */
function nestedRepoState(path: string): 'files' | 'no_files' | 'not_a_directory' {
  const stat = lstatSync(path, { throwIfNoEntry: false })
  if (stat === undefined) return 'no_files'
  if (!stat.isDirectory()) return 'not_a_directory'
  return readdirSync(path).every(name => name === '.git') ? 'no_files' : 'files'
}

/** Seal `dir`'s working tree as one tree of `store`, every nested repository expanded in place by its own rules. */
async function sealDir(
  store: SealStore,
  dir: string,
  checkout: Checkout | null,
): Promise<SealedDir> {
  const { gitDir, signal } = store
  const indexFile = join(mkdtempSync(join(gitDir, 'intake-index-')), 'index')
  if (checkout !== null) copyIndex(checkout, gitDir, indexFile)
  const env = { ...ISOLATED_CONFIG, GIT_INDEX_FILE: indexFile }
  const argv = (args: readonly string[]): readonly string[] => [
    ...['-C', dir, '--git-dir', gitDir, '--work-tree', dir],
    ...['-c', 'core.autocrlf=false', '-c', 'core.symlinks=true', ...args],
  ]
  const at = async (...args: string[]): Promise<string> =>
    (await gitRunAsync(argv(args), env, signal)).trim()
  // The store's one exclude file is `dir`'s own while git lists or adds `dir` (sealing a nested repository swaps it).
  const useOwnExcludes = (): void => {
    const excludes = join(gitDir, 'info', 'exclude')
    rmSync(excludes, { force: true })
    if (checkout !== null && existsSync(checkout.excludeFile))
      copyFileSync(checkout.excludeFile, excludes)
  }

  useOwnExcludes()
  const staged = await gitRecords(argv(['ls-files', '--stage', '-z']), env, signal, record =>
    record.startsWith(`${GITLINK_MODE} `),
  )
  const gitlinks = new Set(staged.map(record => record.slice(record.indexOf('\t') + 1)))
  // git lists an untracked nested repository as `<path>/` and never looks inside it.
  const untracked = await gitRecords(
    argv(['ls-files', '--others', '--exclude-standard', '-z']),
    env,
    signal,
    record => record.endsWith('/'),
  )
  const unmaterialized: string[] = []
  const nested: { readonly path: string; readonly tree: string }[] = []
  const notAdded: string[] = []
  for (const path of new Set([...gitlinks, ...untracked.map(record => record.slice(0, -1))])) {
    const state = nestedRepoState(join(dir, path))
    if (state === 'not_a_directory') continue // replaced by a file or symlink: added as what it is now
    notAdded.push(`:(exclude,literal)${path}`)
    if (state === 'no_files') {
      if (gitlinks.has(path)) unmaterialized.push(path)
      continue
    }
    const nestedDir = join(dir, path)
    const own = await checkoutOf(nestedDir, signal)
    if (own !== null && own.objectFormat !== store.objectFormat)
      throw new Error(
        `nested repository ${path} is ${own.objectFormat}, the intake store ${store.objectFormat}`,
      )
    if (own !== null) addAlternate(gitDir, own.objectsDir)
    const sealed = await sealDir(store, nestedDir, own)
    nested.push({ path, tree: sealed.tree })
    unmaterialized.push(...sealed.unmaterialized.map(inner => `${path}/${inner}`))
    if (gitlinks.has(path)) await at('update-index', '--force-remove', '--', path)
  }
  useOwnExcludes()
  await at('add', '--all', '--', '.', ...notAdded)
  for (const { path, tree } of nested) await at('read-tree', `--prefix=${path}/`, tree)
  const tree = objectIdOf(await at('write-tree', '--missing-ok'), 'write-tree')
  return { tree, unmaterialized }
}

/** Pin `root`: its own `HEAD` when the working tree equals it, else the tree sealed as one deterministic commit. */
async function pinTree(
  root: string,
  snapshotParent: string,
  signal: AbortSignal,
): Promise<PinnedRepo> {
  const checkout = await checkoutOf(root, signal)
  mkdirSync(snapshotParent, { recursive: true })
  const gitDir = mkdtempSync(join(snapshotParent, 'intake-git-pin-'))
  const discard = (): void => rmSync(gitDir, { recursive: true, force: true })
  try {
    const objectFormat = checkout?.objectFormat ?? 'sha1'
    await initStoreAsync(gitDir, objectFormat, checkout?.objectsDir ?? null, signal)
    const sealed = await sealDir({ gitDir, objectFormat, signal }, root, checkout)
    const unmaterialized = sealed.unmaterialized.map(
      path => ({ kind: 'unmaterialized_gitlink', path }) as const,
    )
    if (checkout !== null && sealed.tree === checkout.headTree) {
      discard()
      const { gitDir: own, headCommit: intakeHeadSha } = checkout
      return { root, gitDir: own, store: 'repo_git', intakeHeadSha, unmaterialized, snapshotParent }
    }
    const ident = { NAME: 'kovo', EMAIL: 'kovo@localhost', DATE: '@0 +0000' }
    const commit = await gitRunAsync(
      ['--git-dir', gitDir, 'commit-tree', sealed.tree, '-m', 'kovo intake snapshot'],
      {
        ...ISOLATED_CONFIG,
        GIT_AUTHOR_NAME: ident.NAME,
        GIT_AUTHOR_EMAIL: ident.EMAIL,
        GIT_AUTHOR_DATE: ident.DATE,
        GIT_COMMITTER_NAME: ident.NAME,
        GIT_COMMITTER_EMAIL: ident.EMAIL,
        GIT_COMMITTER_DATE: ident.DATE,
      },
      signal,
    )
    const intakeHeadSha = objectIdOf(commit.trim(), 'commit-tree')
    const store = 'intake_snapshot'
    return { root, gitDir, store, intakeHeadSha, unmaterialized, snapshotParent }
  } catch (err) {
    discard()
    throw err
  }
}

/**
 * Pin `root`'s intake commit (SHA-1 or SHA-256 object format). `snapshotParent` must lie outside `root` and any
 * attorney-writable mount. Any failure, or `signal` aborting the seal, is `unpinned` (fail closed: the Judged pass is
 * skipped, never run against the live tree; a partly sealed store is deleted).
 */
export async function pinRepoIntake(
  root: string,
  snapshotParent: string,
  signal: Phase2AbortSignal,
): Promise<RepoIntakePin> {
  try {
    const repo = await pinTree(realpathSync(resolve(root)), resolve(snapshotParent), signal)
    return { kind: 'pinned', repo }
  } catch (err) {
    return { kind: 'unpinned', detail: err instanceof Error ? err.message : String(err) }
  }
}

/** Delete a pin's sealed `intake_snapshot` store (a `repo_git` pin owns nothing); call only after the Judged pass. */
export function releaseRepoIntake(pin: RepoIntakePin): void {
  if (pin.kind === 'pinned' && pin.repo.store === 'intake_snapshot')
    rmSync(pin.repo.gitDir, { recursive: true, force: true })
}

/**
 * What the pinned commit holds at `path`; `null` when that is no regular file and no unmaterialized submodule covers the
 * path (absent, a directory, or a symlink). Throws when git cannot read the commit.
 */
export function pinnedEntryAt(repo: PinnedRepo, path: string): PinnedEntry | null {
  const args = ['--git-dir', repo.gitDir, 'ls-tree', '-z', repo.intakeHeadSha, '--', path]
  const entry = gitRun(args).toString('utf8')
  const [meta, name] = (entry.endsWith('\0') ? entry.slice(0, -1) : entry).split('\t')
  const [mode, type] = (meta ?? '').split(' ')
  if (name === path && type === 'blob' && (mode === '100644' || mode === '100755'))
    return { kind: 'blob' }
  return repo.unmaterialized.find(g => path === g.path || path.startsWith(`${g.path}/`)) ?? null
}

/** The pinned commit's files on disk, for the attorney's `/repos` mount. */
export interface PinnedTree {
  readonly dir: string
  readonly release: () => void
}

/**
 * Export the pinned commit's files into a fresh directory: the exact bytes citations resolve against, whatever happened
 * to the live checkout since intake. An unmaterialized submodule is left out, never an empty directory that reads as
 * "this submodule holds nothing"; citing a path in it is rejected by name. Throws when the commit cannot be exported (no attorney is bound).
 */
export function exportPinnedTree(repo: PinnedRepo): PinnedTree {
  const objects = ['rev-parse', '--show-object-format', '--path-format=absolute']
  const [format, objectsDir] = gitRun([
    '--git-dir',
    repo.gitDir,
    ...objects,
    '--git-path',
    'objects',
  ])
    .toString('utf8')
    .split('\n')
  mkdirSync(repo.snapshotParent, { recursive: true })
  const base = mkdtempSync(join(repo.snapshotParent, 'intake-tree-'))
  const release = (): void => rmSync(base, { recursive: true, force: true })
  try {
    const store = join(base, 'store')
    const dir = join(base, 'repo')
    mkdirSync(dir)
    initStore(store, format!, objectsDir!)
    const at = (...args: string[]): Buffer =>
      gitRun(['--git-dir', store, '--work-tree', dir, '-c', 'core.symlinks=true', ...args], {
        ...ISOLATED_CONFIG,
        GIT_INDEX_FILE: join(store, 'index'),
      })
    at('read-tree', repo.intakeHeadSha)
    const absent = repo.unmaterialized.map(gitlink => gitlink.path)
    if (absent.length > 0) at('update-index', '--force-remove', '--', ...absent)
    at('checkout-index', '--all', '--quiet', `--prefix=${dir}/`)
    rmSync(store, { recursive: true, force: true })
    return { dir, release }
  } catch (err) {
    release()
    throw err
  }
}
