/**
 * Per-commit git trailer values over a `git log` range, parsed with the one trailer grammar
 * (`kernel-post-review.ts` `trailerValues`: every trailer-only paragraph counts).
 *
 * Never use `git log --format=%(trailers:...)` for attestation: git parses ONLY the last message paragraph, so
 * `Author-model: x\n\nCo-Authored-By: ...` (a separate trailing co-author paragraph) reads as no `Author-model`.
 * The subject is excluded (`%b`), so a trailer-shaped subject line never attests anything.
 */
import { trailerValues } from './kernel-post-review.ts'

/** `git log` args emitting one NUL-terminated `<sha>\n<body>` record per commit (bodies cannot contain NUL). */
export const COMMIT_BODY_LOG_ARGS: readonly string[] = ['-z', '--format=%H%n%b']

export type CommitTrailers = { readonly sha: string; readonly values: readonly string[] }

const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/

/**
 * Parses `git log ${COMMIT_BODY_LOG_ARGS}` output into the `<key>:` trailer values of each commit (log order).
 * Returns null when any record lacks a leading commit sha (fail closed: callers treat it as an unreadable log).
 */
export function parseCommitTrailerLog(stdout: string, key: string): CommitTrailers[] | null {
  const out: CommitTrailers[] = []
  for (const record of stdout.split('\0')) {
    const rec = record.replace(/^\n+/, '')
    if (rec.trim() === '') continue
    const nl = rec.indexOf('\n')
    const sha = nl === -1 ? rec : rec.slice(0, nl)
    if (!SHA_RE.test(sha)) return null
    out.push({ sha, values: trailerValues(nl === -1 ? '' : rec.slice(nl + 1), key) })
  }
  return out
}
