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
  copyFileSync,
  existsSync,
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
import { TIER2_CITED_BLOB_MAX_BYTES } from '../../core/budgets/run-safety-budgets-llm.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { spawnDisposable } from '../../runtime/disposable-handles.ts'

/**
 * Where the pinned intake commit lives: the repo's own object store (`repo_git`), or a bare store sealed from the
 * working tree at intake (`intake_snapshot`, owned by the pin and deleted by `releaseRepoIntake`).
 */
export type IntakeObjectStore = 'repo_git' | 'intake_snapshot'

/** The run's repo root, the object store holding its intake commit, and that commit. */
export interface PinnedRepo {
  readonly root: string
  readonly gitDir: string
  readonly store: IntakeObjectStore
  readonly intakeHeadSha: string
  /** Host directory for sealed stores and exported trees (never inside an attorney-writable mount). */
  readonly snapshotParent: string
}

export type RepoIntakePin =
  | { readonly kind: 'pinned'; readonly repo: PinnedRepo }
  | { readonly kind: 'unpinned'; readonly detail: string }

const isObjectId = (s: string): boolean =>
  (s.length === 40 || s.length === 64) &&
  [...s].every(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))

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
 * reaped when it settles or `signal` aborts it (the Judged pass's registered wall); stdin is closed, stdout past
 * `TIER2_CITED_BLOB_MAX_BYTES` fails closed (as `gitRun`'s `maxBuffer`), and a cut failure stderr says so.
 */
async function gitRunAsync(
  args: readonly string[],
  extra: Readonly<Record<string, string>>,
  signal: AbortSignal,
): Promise<string> {
  signal.throwIfAborted()
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, 'git', args, {
    env: gitEnv(extra),
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const out: Buffer[] = []
  let outBytes = 0
  const err: Buffer[] = []
  let errBytes = 0
  return await new Promise<string>((resolveRun, rejectRun) => {
    teardown.use(addAbortListener(signal, () => rejectRun(signal.reason)))
    child.stdout?.on('data', (chunk: Buffer) => {
      outBytes += chunk.length
      if (outBytes <= TIER2_CITED_BLOB_MAX_BYTES) out.push(chunk)
      else
        rejectRun(
          new Error(`git ${args.join(' ')}: stdout past ${TIER2_CITED_BLOB_MAX_BYTES} bytes`),
        )
    })
    child.stderr?.on('data', (chunk: Buffer) => {
      errBytes += chunk.length
      if (errBytes <= TIER2_CITED_BLOB_MAX_BYTES) err.push(chunk)
    })
    child.once('error', rejectRun)
    child.once('close', (code, exitSignal) => {
      if (code === 0) return resolveRun(Buffer.concat(out).toString('utf8'))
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

/** Raw-bytes attributes plus `alternate` as the store's one object alternate. */
function writeStoreConfig(gitDir: string, alternate: string | null): void {
  mkdirSync(join(gitDir, 'info'), { recursive: true })
  const raw = '* -text -ident !eol !filter !working-tree-encoding\n'
  writeFileSync(join(gitDir, 'info', 'attributes'), raw)
  if (alternate !== null)
    writeFileSync(join(gitDir, 'objects', 'info', 'alternates'), `${alternate}\n`)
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
    const format = checkout?.objectFormat ?? 'sha1'
    await initStoreAsync(gitDir, format, checkout?.objectsDir ?? null, signal)
    const at = async (
      args: readonly string[],
      extra: Readonly<Record<string, string>> = {},
    ): Promise<string> => {
      const argv = ['--git-dir', gitDir, '--work-tree', root, ...args]
      return (await gitRunAsync(argv, { ...ISOLATED_CONFIG, ...extra }, signal)).trim()
    }
    const indexFile = join(gitDir, 'intake-index')
    if (checkout !== null) {
      copyIndex(checkout, gitDir, indexFile)
      if (existsSync(checkout.excludeFile))
        copyFileSync(checkout.excludeFile, join(gitDir, 'info', 'exclude'))
    }
    const index = { GIT_INDEX_FILE: indexFile }
    await at(
      ['-c', 'core.autocrlf=false', '-c', 'core.symlinks=true', 'add', '--all', '--', '.'],
      index,
    )
    const tree = objectIdOf(await at(['write-tree', '--missing-ok'], index), 'write-tree')
    if (checkout !== null && tree === checkout.headTree) {
      discard()
      const { gitDir: own, headCommit } = checkout
      return { root, gitDir: own, store: 'repo_git', intakeHeadSha: headCommit, snapshotParent }
    }
    const ident = { NAME: 'kovo', EMAIL: 'kovo@localhost', DATE: '@0 +0000' }
    const commit = await at(['commit-tree', tree, '-m', 'kovo intake snapshot'], {
      GIT_AUTHOR_NAME: ident.NAME,
      GIT_AUTHOR_EMAIL: ident.EMAIL,
      GIT_AUTHOR_DATE: ident.DATE,
      GIT_COMMITTER_NAME: ident.NAME,
      GIT_COMMITTER_EMAIL: ident.EMAIL,
      GIT_COMMITTER_DATE: ident.DATE,
    })
    const intakeHeadSha = objectIdOf(commit, 'commit-tree')
    return { root, gitDir, store: 'intake_snapshot', intakeHeadSha, snapshotParent }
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

/** The pinned commit's files on disk, for the attorney's `/repos` mount. */
export interface PinnedTree {
  readonly dir: string
  readonly release: () => void
}

/**
 * Export the pinned commit's files into a fresh directory: the exact bytes citations resolve against, whatever happened
 * to the live checkout since intake. Throws when the commit cannot be exported (no attorney is bound).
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
    at('checkout-index', '--all', '--quiet', `--prefix=${dir}/`)
    rmSync(store, { recursive: true, force: true })
    return { dir, release }
  } catch (err) {
    release()
    throw err
  }
}
