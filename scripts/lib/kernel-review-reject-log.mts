/**
 * Canonical R3-05 rejection artifacts (COORD-AUTOMATION-PRIMITIVES b). Every `KERNEL_REVIEW_REJECT` an independent
 * kernel reviewer returns is persisted atomically to `<state root>/review-rejects/<stream>-<shortSha>.md` (state root:
 * `$KOVO_STATE_DIR`, default `$HOME/.config/kovo`)
 * (dir 0700, file 0600): the full rejection text, the structured counterexample, branch and HEAD SHA. The dispatch log
 * gets `KERNEL_REVIEW_REJECT_PATH job=<id> path=<file>` and the failure detail `reject_path=<file>`, so a retry brief or
 * an operator reads the exact counterexample in one step instead of hunting worker logs. A write failure is reported
 * (`KERNEL_REVIEW_REJECT_PATH_WRITE_FAILED`), never thrown: the review already failed closed.
 */

import {
  chmodSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import type { RejectNote } from './kernel-review-prompts.mts'
import {
  boundRejection,
  KERNEL_REVIEW_REJECT,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
} from './kovo-dispatch-repair-brief.mts'
import type { SessionVerdict } from './kovo-dispatch-review-commit.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

const REVIEW_REJECTS_DIRNAME = 'review-rejects'
const SHORT_SHA_CHARS = 12
/** The head segment of an artifact whose branch HEAD git could not resolve. */
const UNKNOWN_HEAD = 'unknown-head'

export interface ReviewRejectRecord {
  readonly stream: string
  readonly branch: string
  /** The branch HEAD the reviewer rejected; null when git could not resolve it. */
  readonly head: string | null
  readonly reviewerModel: string
  /** The host failure detail (`reviewer rejected: ...`). */
  readonly detail: string
  /** The bounded excerpt the author revision brief received. */
  readonly excerpt: string
  /** The reviewer session's stdout (the full rejection text starts at its KERNEL_REVIEW_REJECT marker). */
  readonly stdout: string
  readonly verdict: SessionVerdict
}

type ReviewRejectWrite =
  | { readonly kind: 'written'; readonly path: string }
  | { readonly kind: 'failed'; readonly error: string }

const safeSegment = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, '_') || '_'

/** The canonical artifact path for one rejected head. */
function reviewRejectPath(stream: string, head: string | null, dir: string): string {
  const short = head ? safeSegment(head.slice(0, SHORT_SHA_CHARS)) : UNKNOWN_HEAD
  return join(dir, `${safeSegment(stream)}-${short}.md`)
}

/** The stream segment of an artifact file name (the inverse of `reviewRejectPath`); null for any other file. */
function reviewRejectStream(name: string): string | null {
  if (!name.endsWith('.md')) return null
  const stem = name.slice(0, -'.md'.length)
  // The unresolved-head segment holds a dash itself, so the last dash does not end the stream there.
  const at = stem.endsWith(`-${UNKNOWN_HEAD}`)
    ? stem.length - UNKNOWN_HEAD.length - 1
    : stem.lastIndexOf('-')
  return at > 0 ? stem.slice(0, at) : null
}

/** The unbounded rejection text: stdout from the first marker line, else the host excerpt. */
function fullRejectionText(rec: ReviewRejectRecord): string {
  const lines = rec.stdout.split('\n')
  const at = lines.findIndex(l => l.trimStart().startsWith(KERNEL_REVIEW_REJECT))
  return at < 0 ? rec.excerpt : lines.slice(at).join('\n').trim()
}

/** The artifact markdown (deterministic: the exact bytes the tests pin). */
function renderReviewReject(rec: ReviewRejectRecord): string {
  const v = rec.verdict.kind === 'verdict' ? rec.verdict.verdict : null
  const counterexample = v?.verdict === 'reject' ? (v.counterexample ?? '(none)') : '(none)'
  return [
    `# ${KERNEL_REVIEW_REJECT} ${rec.stream}`,
    '',
    `- stream: ${rec.stream}`,
    `- branch: ${rec.branch}`,
    `- head: ${rec.head ?? 'unknown'}`,
    `- reviewer: ${rec.reviewerModel}`,
    `- bypass case: ${v?.bypassCaseId ?? '(none)'}`,
    `- detail: ${rec.detail}`,
    '',
    '## Reviewer counterexample',
    '',
    counterexample,
    '',
    '## Full rejection text',
    '',
    fullRejectionText(rec),
    '',
  ].join('\n')
}

/** Atomically write the artifact (tmp + rename in the 0700 dir, file 0600). */
function writeReviewReject(rec: ReviewRejectRecord, dir: string): ReviewRejectWrite {
  const path = reviewRejectPath(rec.stream, rec.head, dir)
  const tmp = `${path}.${process.pid}.tmp`
  let staged = false
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)
    staged = true
    writeFileSync(tmp, renderReviewReject(rec), { mode: 0o600, flag: 'w' })
    chmodSync(tmp, 0o600)
    renameSync(tmp, path)
    return { kind: 'written', path }
  } catch (err) {
    if (staged) rmSync(tmp, { force: true }) // the dir exists: only a half-written tmp can remain
    const e = err as NodeJS.ErrnoException
    return { kind: 'failed', error: `${e.code ?? 'error'}: ${e.message}` }
  }
}

/**
 * The artifact dir: `<state root>/review-rejects` (`resolveKovoStateDir`: `$KOVO_STATE_DIR`, else
 * `$HOME/.config/kovo`). A `node --test` run (`NODE_TEST_CONTEXT` in `env` or the process) without an explicit
 * `KOVO_STATE_DIR` never writes the operator's real state root: null.
 */
export function reviewRejectsDir(env: NodeJS.ProcessEnv): string | null {
  const testRun = Boolean(env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT)
  if (testRun && !env.KOVO_STATE_DIR?.trim()) return null
  return join(resolveKovoStateDir(env), REVIEW_REJECTS_DIRNAME)
}

/**
 * Persist one rejection, log its structured line, and return the failure detail carrying `reject_path=<file>` (the
 * unchanged detail when the write failed or `dir` is null; the log line names why).
 */
export function persistReviewReject(
  rec: ReviewRejectRecord,
  say: (line: string) => void,
  dir: string | null,
): string {
  if (dir === null) {
    say(`[kovo-dispatch] KERNEL_REVIEW_REJECT_PATH_SKIPPED job=${rec.stream} reason=test_context`)
    return rec.detail
  }
  const out = writeReviewReject(rec, dir)
  if (out.kind === 'failed') {
    const why = JSON.stringify(out.error)
    say(`[kovo-dispatch] KERNEL_REVIEW_REJECT_PATH_WRITE_FAILED job=${rec.stream} error=${why}`)
    return rec.detail
  }
  say(`[kovo-dispatch] KERNEL_REVIEW_REJECT_PATH job=${rec.stream} path=${out.path}`)
  return `${rec.detail} reject_path=${out.path}`
}

/** The saved rejections of the streams `isOurs` accepts, oldest first. No dir = none; any other read fault throws. */
export function savedRejects(dir: string, isOurs: (stream: string) => boolean): RejectNote[] {
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  return names
    .filter(name => {
      const stream = reviewRejectStream(name)
      return stream !== null && isOurs(stream)
    })
    .map(name => ({ name, at: statSync(join(dir, name)).mtimeMs }))
    .sort((a, b) => a.at - b.at || a.name.localeCompare(b.name))
    .map(({ name }) => ({ name, text: readFileSync(join(dir, name), 'utf8').trim() }))
}

/**
 * A trailing rerun marker: `-r2`, `-p3`, `-v2`, `-pass2`, `-retry`, `-retry2`. Reruns count from 2 and stay below 100, so a
 * priority (`-p0`, `-p1`) and the `-r305` of an R3-05 stream are part of the name.
 */
const RERUN_SUFFIX = /-(?:(?:r|p|v|pass|retry)(?:[2-9]|[1-9]\d)|retry)$/

/** The change a stream works on: its name without any trailing rerun markers (`foo-p2-r3` -> `foo`). */
export function changeFamily(stream: string): string {
  const base = stream.replace(RERUN_SUFFIX, '')
  return base === stream || base === '' ? stream : changeFamily(base)
}

/**
 * Every saved rejection of the change `stream` works on, reruns included, oldest first, each bounded to
 * KERNEL_REVIEW_REJECT_EXCERPT_BYTES. A read fault is reported and yields none: the repair still has its current excerpt.
 */
export function changeRejectNotes(
  stream: string,
  say: (line: string) => void,
  dir: string | null,
): RejectNote[] {
  if (dir === null) return []
  const family = changeFamily(safeSegment(stream))
  try {
    return savedRejects(dir, s => changeFamily(s) === family).map(({ name, text }) => {
      let cut = ''
      const kept = boundRejection(text, bytes => {
        cut = `\n(the first ${KERNEL_REVIEW_REJECT_EXCERPT_BYTES} of ${bytes} bytes)`
        say(
          `[kovo-dispatch] KERNEL_REVIEW_REJECT_NOTE_TRUNCATED job=${stream} note=${name} bytes=${bytes} kept=${KERNEL_REVIEW_REJECT_EXCERPT_BYTES}`,
        )
      })
      return { name, text: kept + cut }
    })
  } catch (err) {
    const why = JSON.stringify((err as Error).message)
    say(`[kovo-dispatch] KERNEL_REVIEW_REJECT_NOTES_READ_FAILED job=${stream} error=${why}`)
    return []
  }
}
