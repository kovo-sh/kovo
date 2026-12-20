/**
 * Host citation resolution for the Tier 2 Judged pass: every `(path, startLine, endLine)` a Defense-Attorney cites is
 * resolved strictly from the git object store at the run's pinned intake commit — `git show <intakeHeadSha>:<path>` —
 * never from the live working tree. A dirty-tree edit, an untracked file, or a commit made after intake (`HEAD` moving
 * mid-call) can therefore never verify a citation: only source that existed at intake does.
 *
 * - `path` is a repo-relative POSIX path, jailed lexically (no absolute path, `..` segment, backslash, NUL, or secret
 *   workspace file) and then required to be a regular-file blob in the intake tree (`git ls-tree`: symlinks, gitlinks
 *   and trees fail closed).
 * - At least one non-blank cited line must be executable under the injected `SourceLiveness` grammar (the app layer
 *   wires the universal lexical grammar, `lexical-liveness.ts`); inline or leading comments inside a
 *   live block are allowed, while a pure comment, blank, docstring-interior or prose-document span fails closed as
 *   `prose_only`.
 * - A verified span carries `(commitSha, fileSha256, spanSha256)`: SHA-256 of the blob bytes and of lines
 *   `startLine..endLine` (1-based, inclusive) joined with `\n`.
 * - Intake object store: a root that IS a git toplevel with a `HEAD` commit pins that commit in its own object store
 *   (`repo_git`); any other tree (a `.git`-less local `--repo` intake, or a directory nested inside some unrelated
 *   parent checkout) is sealed at intake into a fresh bare object store under the caller's `snapshotParent` (strictly
 *   outside the mounted workspace) as one deterministic commit (`intake_snapshot`). Either way every later read goes
 *   through `git --git-dir <gitDir> show <intakeHeadSha>:<path>`, so post-intake edits never verify.
 */
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { devNull } from 'node:os'
import { join, posix, resolve } from 'node:path'
import { TIER2_CITED_BLOB_MAX_BYTES } from '../../core/budgets/run-safety-budgets-llm.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { isSecretWorkspacePath } from '../../core/fs/secret-workspace-path.ts'

/** Per-line executable flags of one whole file (index `i` = line `i + 1`). */
export interface SourceLiveness {
  readonly liveLines: (path: string, text: string) => readonly boolean[]
}

/** What an attorney cites: a repo-relative path and a 1-based inclusive line range. */
export interface SpanCitation {
  readonly path: string
  readonly startLine: number
  readonly endLine: number
}

/** One host-verified cited span, pinned to the intake commit. */
export interface CitedSpan {
  readonly spanId: string
  readonly path: string
  readonly startLine: number
  readonly endLine: number
  readonly commitSha: string
  readonly fileSha256: string
  readonly spanSha256: string
  readonly text: string
}

/**
 * Where the pinned intake commit lives: the repo's own object store (`repo_git`), or a bare store sealed from a
 * `.git`-less tree at intake (`intake_snapshot`, owned by the pin and deleted by `releaseRepoIntake`).
 */
export type IntakeObjectStore = 'repo_git' | 'intake_snapshot'

/** The run's repo root, the object store holding its intake commit, and that commit. */
export interface PinnedRepo {
  readonly root: string
  readonly gitDir: string
  readonly store: IntakeObjectStore
  readonly intakeHeadSha: string
}

export type RepoIntakePin =
  | { readonly kind: 'pinned'; readonly repo: PinnedRepo }
  | { readonly kind: 'unpinned'; readonly detail: string }

export type SpanRejectReason =
  | 'path_escape'
  | 'not_a_committed_file'
  | 'blob_over_ceiling'
  | 'line_range'
  | 'prose_only'

export type SpanVerification =
  | { readonly kind: 'verified'; readonly span: CitedSpan }
  | {
      readonly kind: 'rejected'
      readonly citation: SpanCitation
      readonly reason: Exclude<SpanRejectReason, 'line_range'>
    }
  | {
      readonly kind: 'rejected'
      readonly citation: SpanCitation
      readonly reason: 'line_range'
      /** The committed file's line count (`wc -l` semantics: a trailing newline ends the last line). */
      readonly fileLineCount: number
    }

const sha256Hex = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex')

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

const gitRun = (args: readonly string[], extra: Readonly<Record<string, string>> = {}): Buffer =>
  execFileSync('git', args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: TIER2_CITED_BLOB_MAX_BYTES,
    env: gitEnv(extra),
  })

const objectIdOf = (out: Buffer, what: string): string => {
  const id = out.toString('utf8').trim()
  if (!isObjectId(id)) throw new Error(`${what} returned a non-object id (${id.length} chars)`)
  return id
}

/** `root` is its own git toplevel with a resolvable `HEAD` commit -> that repo's store; else `null`. */
function repoGitPin(root: string): PinnedRepo | null {
  let top: string
  try {
    top = gitRun(['-C', root, 'rev-parse', '--show-toplevel']).toString('utf8').trim()
  } catch {
    return null // not inside any work tree
  }
  // A tree nested inside an unrelated parent checkout must never pin the parent's HEAD (paths are toplevel-relative).
  if (realpathSync(top) !== realpathSync(root)) return null
  try {
    const gitDir = gitRun(['-C', root, 'rev-parse', '--absolute-git-dir']).toString('utf8').trim()
    const sha = objectIdOf(
      gitRun(['-C', root, 'rev-parse', '--verify', 'HEAD^{commit}']),
      'rev-parse',
    )
    return { root, gitDir, store: 'repo_git', intakeHeadSha: sha }
  } catch {
    return null // unborn HEAD: seal the tree as it stands
  }
}

/** Seal `root` as one deterministic commit in a fresh bare store under `snapshotParent` (the tree is never written). */
function snapshotPin(root: string, snapshotParent: string): PinnedRepo {
  mkdirSync(snapshotParent, { recursive: true })
  const gitDir = mkdtempSync(join(snapshotParent, 'intake-git-pin-'))
  try {
    const at = (args: readonly string[], extra: Readonly<Record<string, string>> = {}): Buffer =>
      gitRun(['--git-dir', gitDir, '--work-tree', root, ...args], { ...ISOLATED_CONFIG, ...extra })
    gitRun(['init', '--bare', '--quiet', '--template=', gitDir], ISOLATED_CONFIG)
    const index = { GIT_INDEX_FILE: join(gitDir, 'intake-index') }
    at(['-c', 'core.autocrlf=false', '-c', 'core.symlinks=true', 'add', '--all', '--', '.'], index)
    const tree = objectIdOf(at(['write-tree'], index), 'write-tree')
    const ident = { NAME: 'kovo', EMAIL: 'kovo@localhost', DATE: '@0 +0000' }
    const commit = objectIdOf(
      at(['commit-tree', tree, '-m', 'kovo intake snapshot'], {
        GIT_AUTHOR_NAME: ident.NAME,
        GIT_AUTHOR_EMAIL: ident.EMAIL,
        GIT_AUTHOR_DATE: ident.DATE,
        GIT_COMMITTER_NAME: ident.NAME,
        GIT_COMMITTER_EMAIL: ident.EMAIL,
        GIT_COMMITTER_DATE: ident.DATE,
      }),
      'commit-tree',
    )
    return { root, gitDir, store: 'intake_snapshot', intakeHeadSha: commit }
  } catch (err) {
    rmSync(gitDir, { recursive: true, force: true })
    throw err
  }
}

/**
 * Pin `root`'s intake commit (SHA-1 or SHA-256 object format): its own `HEAD` when `root` is a git toplevel, else a
 * sealed snapshot of the tree under `snapshotParent` (must lie outside any attorney-writable mount). Any failure is
 * `unpinned` (fail closed: the Judged pass is skipped, never run against the live tree).
 */
export function pinRepoIntake(root: string, snapshotParent: string): RepoIntakePin {
  try {
    const abs = realpathSync(resolve(root))
    const repo = repoGitPin(abs) ?? snapshotPin(abs, resolve(snapshotParent))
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

const git = (repo: PinnedRepo, args: readonly string[]): Buffer =>
  gitRun(['--git-dir', repo.gitDir, ...args])

/** The lexical jail: a normalized repo-relative POSIX path, else `null` (escape / secret / malformed). */
function jailedPath(path: string): string | null {
  if (path === '' || path.includes('\0') || path.includes('\\') || posix.isAbsolute(path))
    return null
  const normalized = posix.normalize(path)
  if (normalized !== path || normalized === '.' || normalized.split('/').includes('..')) return null
  return isSecretWorkspacePath(normalized) ? null : normalized
}

type BlobRead =
  | { readonly kind: 'read'; readonly bytes: Buffer }
  | { readonly kind: 'rejected'; readonly reason: 'not_a_committed_file' | 'blob_over_ceiling' }

/** The committed regular-file blob at `<intakeHeadSha>:<path>` (never the working tree). */
function readCommittedBlob(repo: PinnedRepo, path: string): BlobRead {
  let entry: string
  try {
    entry = git(repo, ['ls-tree', '-z', repo.intakeHeadSha, '--', path]).toString('utf8')
  } catch {
    return { kind: 'rejected', reason: 'not_a_committed_file' }
  }
  const [meta, name] = (entry.endsWith('\0') ? entry.slice(0, -1) : entry).split('\t')
  const [mode, type] = (meta ?? '').split(' ')
  if (name !== path || type !== 'blob' || (mode !== '100644' && mode !== '100755'))
    return { kind: 'rejected', reason: 'not_a_committed_file' }
  try {
    return {
      kind: 'read',
      bytes: git(repo, ['show', '--no-textconv', `${repo.intakeHeadSha}:${path}`]),
    }
  } catch (err) {
    const over = (err as NodeJS.ErrnoException).code === 'ENOBUFS'
    return { kind: 'rejected', reason: over ? 'blob_over_ceiling' : 'not_a_committed_file' }
  }
}

function verifyOne(
  liveness: SourceLiveness,
  repo: PinnedRepo,
  cite: SpanCitation,
  index: number,
): SpanVerification {
  const reject = (reason: Exclude<SpanRejectReason, 'line_range'>): SpanVerification => ({
    kind: 'rejected',
    citation: cite,
    reason,
  })
  const path = jailedPath(cite.path)
  if (path === null) return reject('path_escape')
  const blob = readCommittedBlob(repo, path)
  if (blob.kind === 'rejected') return reject(blob.reason)
  const text = blob.bytes.toString('utf8')
  const lines = text.split('\n')
  const { startLine, endLine } = cite
  const inRange =
    Number.isSafeInteger(startLine) &&
    Number.isSafeInteger(endLine) &&
    startLine >= 1 &&
    endLine >= startLine &&
    endLine <= lines.length
  if (!inRange)
    return {
      kind: 'rejected',
      citation: cite,
      reason: 'line_range',
      fileLineCount: text.endsWith('\n') ? lines.length - 1 : lines.length,
    }
  const live = liveness.liveLines(path, text)
  let executable = 0
  for (let i = startLine - 1; i < endLine; i++) {
    if ((lines[i] ?? '').trim() !== '' && live[i] === true) executable += 1
  }
  if (executable === 0) return reject('prose_only')
  const spanText = lines.slice(startLine - 1, endLine).join('\n')
  return {
    kind: 'verified',
    span: {
      spanId: `c${index + 1}`,
      path,
      startLine,
      endLine,
      commitSha: repo.intakeHeadSha,
      fileSha256: sha256Hex(blob.bytes),
      spanSha256: sha256Hex(spanText),
      text: spanText,
    },
  }
}

/** Resolve every citation against the pinned intake commit (one verification per citation, in order). */
export function verifyCitedSpans(
  liveness: SourceLiveness,
  repo: PinnedRepo,
  citations: readonly SpanCitation[],
): readonly SpanVerification[] {
  return citations.map((cite, i) => verifyOne(liveness, repo, cite, i))
}
