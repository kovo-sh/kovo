/**
 * Host citation resolution for the Tier 2 Judged pass: every `(path, startLine, endLine)` a Defense-Attorney cites is
 * resolved strictly from the git object store at the run's pinned intake commit — `git show <intakeHeadSha>:<path>` —
 * never from the live working tree. A dirty-tree edit, an untracked file, or a commit made after intake (`HEAD` moving
 * mid-call) can therefore never verify a citation: only source that existed at intake does.
 *
 * - `path` is a repo-relative POSIX path, jailed lexically (no absolute path, `..` segment, backslash, NUL, or secret
 *   workspace file) and then required to be a regular-file blob in the intake tree (`git ls-tree`: symlinks and
 *   trees fail closed, and a path in a submodule with no files at intake is rejected as `unmaterialized_gitlink`).
 * - At least one non-blank cited line must be executable under the injected `SourceLiveness` grammar (the app layer
 *   wires the universal lexical grammar, `lexical-liveness.ts`); inline or leading comments inside a
 *   live block are allowed, while a pure comment, blank, docstring-interior or prose-document span fails closed as
 *   `prose_only`.
 * - A verified span carries `(commitSha, fileSha256, spanSha256)`: SHA-256 of the blob bytes and of lines
 *   `startLine..endLine` (1-based, inclusive) joined with `\n`.
 * - `maskedSpanText` is a verified span with every comment and docstring masked: the only form a second model
 *   conversation reads (`span-claim-check.ts`), so prose in the cited source never argues to that check.
 * - A committed blob is read from git once per pin (`blobsOfPin`); every citation is still checked in full.
 * - The pin itself (a clean checkout's `HEAD`, or a sealed snapshot of any other tree) is `intake-pin.ts`.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { parseRepoRelativePath, type RepoRelativePath } from '../../core/path/repo-relative-path.ts'
import { gitRun, pinnedEntryAt, type PinnedEntry, type PinnedRepo } from './intake-pin.ts'

export {
  pinRepoIntake,
  releaseRepoIntake,
  type PinnedRepo,
  type RepoIntakePin,
} from './intake-pin.ts'

/** What replaces non-executable source text (comments, docstrings) in `SourceLiveness.maskedLines`. */
export const MASKED_SOURCE_MARK = '[masked]'

/** What tags a shown line-leading `#[`: an attribute in some grammars, a comment in others (never a live line). */
export const ATTRIBUTE_OR_COMMENT_MARK = '[attribute or comment]'

/** What tags a line holding text of a multi-line string literal that is part of an expression (data, never code). */
export const STRING_LITERAL_MARK = '[string literal]'

/** One liveness grammar over one whole file (index `i` = line `i + 1` in both views). */
export interface SourceLiveness {
  /** Whether each line holds executable source. */
  readonly liveLines: (path: string, text: string) => readonly boolean[]
  /**
   * Each line's executable text; a line that lost comment or docstring text ends with `MASKED_SOURCE_MARK`, and a shown
   * line-leading `#[` carries `ATTRIBUTE_OR_COMMENT_MARK` (in Rust it is plain code, untagged). A line of a multi-line
   * string literal inside an expression is shown whole and carries `STRING_LITERAL_MARK`.
   */
  readonly maskedLines: (path: string, text: string) => readonly string[]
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
  readonly path: RepoRelativePath
  readonly startLine: number
  readonly endLine: number
  readonly commitSha: string
  readonly fileSha256: string
  readonly spanSha256: string
  readonly text: string
}

export type SpanRejectReason =
  | 'path_escape'
  | 'not_a_committed_file'
  | 'unmaterialized_gitlink'
  | 'blob_over_ceiling'
  | 'line_range'
  | 'prose_only'

export type SpanVerification =
  | {
      readonly kind: 'verified'
      readonly span: CitedSpan
      /** The span's lines without comments, docstrings or any host mark: what the cited code itself says. */
      readonly executableText: string
    }
  | {
      readonly kind: 'rejected'
      readonly citation: SpanCitation
      readonly reason: Exclude<SpanRejectReason, 'line_range' | 'unmaterialized_gitlink'>
    }
  | {
      readonly kind: 'rejected'
      readonly citation: SpanCitation
      readonly reason: 'unmaterialized_gitlink'
      /** The submodule that covers the cited path. */
      readonly gitlinkPath: string
    }
  | {
      readonly kind: 'rejected'
      readonly citation: SpanCitation
      readonly reason: 'line_range'
      /** The committed file's line count (`wc -l` semantics: a trailing newline ends the last line). */
      readonly fileLineCount: number
    }

type RejectedSpan = Extract<SpanVerification, { kind: 'rejected' }>

/** One rejected citation as a reviewer's tool result names it: `path:start-end`, the reason and how to fix it. */
export function rejectedSpanText(check: RejectedSpan): string {
  const { path, startLine, endLine } = check.citation
  const at = `${path}:${startLine}-${endLine}`
  switch (check.reason) {
    case 'line_range':
      return `${at}: line_range (${path} has ${check.fileLineCount} lines at the intake commit)`
    case 'not_a_committed_file':
      return `${at}: not_a_committed_file (no regular file at this path in the intake commit)`
    case 'unmaterialized_gitlink':
      return `${at}: unmaterialized_gitlink (${check.gitlinkPath} is a submodule whose files were not checked out at intake)`
    case 'path_escape':
      return `${at}: path_escape (path must be repo-relative, normalized, without "..")`
    case 'blob_over_ceiling':
      return `${at}: blob_over_ceiling (the file is too large to cite)`
    case 'prose_only':
      return `${at}: prose_only (the span holds no executable source line: comments, blanks or prose only)`
    default:
      return assertNever(check, 'RejectedSpan')
  }
}

const sha256Hex = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex')

const git = (repo: PinnedRepo, args: readonly string[]): Buffer =>
  gitRun(['--git-dir', repo.gitDir, ...args])

/** `source`: the commit's own tree names no such regular file (`commit`), or a git call failed (`git_fault`). */
type BlobRead =
  | { readonly kind: 'read'; readonly bytes: Buffer }
  | {
      readonly kind: 'rejected'
      readonly reason: 'not_a_committed_file' | 'blob_over_ceiling'
      readonly source: 'commit' | 'git_fault'
    }
  | {
      readonly kind: 'rejected'
      readonly reason: 'unmaterialized_gitlink'
      readonly gitlinkPath: string
      readonly source: 'commit'
    }

/** The committed regular-file blob at `<intakeHeadSha>:<path>`, read from git (never the working tree). */
function readBlobFromGit(repo: PinnedRepo, path: RepoRelativePath): BlobRead {
  let entry: PinnedEntry | null
  try {
    entry = pinnedEntryAt(repo, path)
  } catch {
    return { kind: 'rejected', reason: 'not_a_committed_file', source: 'git_fault' }
  }
  if (entry === null) return { kind: 'rejected', reason: 'not_a_committed_file', source: 'commit' }
  switch (entry.kind) {
    case 'unmaterialized_gitlink':
      return { kind: 'rejected', reason: entry.kind, gitlinkPath: entry.path, source: 'commit' }
    case 'blob':
      break
    default:
      return assertNever(entry, 'PinnedEntry')
  }
  try {
    return {
      kind: 'read',
      bytes: git(repo, ['show', '--no-textconv', `${repo.intakeHeadSha}:${path}`]),
    }
  } catch (err) {
    const over = (err as NodeJS.ErrnoException).code === 'ENOBUFS'
    const reason = over ? 'blob_over_ceiling' : 'not_a_committed_file'
    return { kind: 'rejected', reason, source: 'git_fault' }
  }
}

/**
 * The blobs already read through one pin object (one run's intake), by git dir, commit and path: a commit's content
 * never changes. Held weakly, so they are freed with the pin and never outlive its run.
 */
const blobsOfPin = new WeakMap<PinnedRepo, Map<string, BlobRead>>()

/**
 * `readBlobFromGit`, once per pin and path. A path the commit's own tree does not hold is as immutable as a blob, so its
 * rejection is kept too; a rejection by a failed git call never is: its cause may be transient.
 */
function readCommittedBlob(repo: PinnedRepo, path: RepoRelativePath): BlobRead {
  const blobs = blobsOfPin.get(repo) ?? new Map<string, BlobRead>()
  blobsOfPin.set(repo, blobs)
  const key = [repo.gitDir, repo.intakeHeadSha, path].join('\0')
  const known = blobs.get(key)
  if (known !== undefined) return known
  const blob = readBlobFromGit(repo, path)
  if (blob.kind === 'read' || blob.source === 'commit') blobs.set(key, blob)
  return blob
}

const HOST_MARKS = [MASKED_SOURCE_MARK, ATTRIBUTE_OR_COMMENT_MARK, STRING_LITERAL_MARK]

/** `maskedLines` of a range without the marks the host appends: a mark is no word of the cited source. */
const executableTextOf = (
  liveness: SourceLiveness,
  path: RepoRelativePath,
  text: string,
  { startLine, endLine }: SpanCitation,
): string =>
  HOST_MARKS.reduce(
    (shown, mark) => shown.replaceAll(mark, ''),
    liveness
      .maskedLines(path, text)
      .slice(startLine - 1, endLine)
      .join('\n'),
  )

function verifyOne(
  liveness: SourceLiveness,
  repo: PinnedRepo,
  cite: SpanCitation,
  index: number,
): SpanVerification {
  const reject = (
    reason: Exclude<SpanRejectReason, 'line_range' | 'unmaterialized_gitlink'>,
  ): SpanVerification => ({
    kind: 'rejected',
    citation: cite,
    reason,
  })
  const parsed = parseRepoRelativePath(cite.path)
  if (parsed.kind !== 'ok') return reject('path_escape')
  const { path } = parsed
  const blob = readCommittedBlob(repo, path)
  if (blob.kind === 'rejected') {
    if (blob.reason !== 'unmaterialized_gitlink') return reject(blob.reason)
    const { reason, gitlinkPath } = blob
    return { kind: 'rejected', citation: cite, reason, gitlinkPath }
  }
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
    executableText: executableTextOf(liveness, path, text, cite),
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

/** A verified span's lines with every non-executable part masked (read again at the pinned commit; throws if gone). */
export function maskedSpanText(
  liveness: SourceLiveness,
  repo: PinnedRepo,
  span: Pick<CitedSpan, 'path' | 'startLine' | 'endLine'>,
): string {
  const blob = readCommittedBlob(repo, span.path)
  if (blob.kind === 'rejected') throw new Error(`cited span unreadable: ${blob.reason}`)
  const lines = liveness.maskedLines(span.path, blob.bytes.toString('utf8'))
  return lines.slice(span.startLine - 1, span.endLine).join('\n')
}
