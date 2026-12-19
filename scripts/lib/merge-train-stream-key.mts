/**
 * The ONE merge-train stream key derivation, shared by every producer that enqueues a ticket (merge-stream
 * landing, kovo-dispatch, the queue CLI) and by the orphan-repair sweep that re-dispatches a failed ticket.
 *
 * A kovo-dispatch branch is `agents/<stream>`; the train keys the ticket by `<stream>`, the same name
 * `kovo-dispatch --stream` / a `--dag` job's `stream` takes. Keying a ticket by its raw branch (`agents/foo`)
 * splits ownership checks from live dispatchers and makes the orphan repair manifest undispatchable.
 */
import { createHash } from 'node:crypto'

/** kovo-dispatch's branch namespace (kovo-dispatch `BRANCH_PREFIX`). */
export const STREAM_BRANCH_PREFIX = 'agents/'
/** kovo-dispatch's stream grammar (kovo-dispatch `STREAM_RE`; parity pinned by a real-process test). */
export const DISPATCH_STREAM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

/** Canonical stream key for a branch or an already-keyed stream: `agents/<x>` -> `<x>`; anything else as-is. */
export function streamKeyOf(branchOrStream: string): string {
  const s = String(branchOrStream)
  return s.startsWith(STREAM_BRANCH_PREFIX) ? s.slice(STREAM_BRANCH_PREFIX.length) : s
}

/**
 * The stream a repair dispatch for this ticket must use, or a reason it cannot be dispatched: the canonical key
 * must satisfy kovo-dispatch's grammar AND name this exact branch (`agents/<key>`), else a repair would be
 * rejected by kovo-dispatch or land on a different branch.
 */
export function dispatchStreamOf(entry: {
  readonly branch: string
  readonly stream: string
}):
  | { readonly ok: true; readonly stream: string }
  | { readonly ok: false; readonly reason: string } {
  const stream = streamKeyOf(entry.stream || entry.branch)
  if (!DISPATCH_STREAM_RE.test(stream))
    return { ok: false, reason: `stream ${JSON.stringify(stream)} is not a kovo-dispatch stream` }
  if (`${STREAM_BRANCH_PREFIX}${stream}` !== entry.branch)
    return { ok: false, reason: `branch ${entry.branch} is not ${STREAM_BRANCH_PREFIX}${stream}` }
  return { ok: true, stream }
}

/**
 * The ONE bound for a derived stream: `slug` such that `<prefix><slug><suffix>` passes `DISPATCH_STREAM_RE` —
 * verbatim when it fits, else the longest fitting head of `slug` (trailing separators trimmed) plus `-<sha256 12 hex
 * of the full slug>`, so two long slugs sharing a prefix stay distinct and the result is deterministic. `suffix`
 * reserves room for a stream the caller derives later (e.g. a widened retry's `-w`). Throws when even the bare
 * digest cannot fit (an over-long prefix/suffix is a caller bug, not a runtime condition).
 */
export function compactStreamSlug(prefix: string, slug: string, suffix = ''): string {
  const fits = (s: string): boolean => DISPATCH_STREAM_RE.test(`${prefix}${s}${suffix}`)
  if (fits(slug)) return slug
  const digest = createHash('sha256').update(slug).digest('hex').slice(0, 12)
  for (let keep = slug.length - 1; keep > 0; keep--) {
    const head = slug.slice(0, keep).replace(/[^A-Za-z0-9]+$/, '')
    if (head && fits(`${head}-${digest}`)) return `${head}-${digest}`
  }
  if (fits(digest)) return digest
  throw new Error(`compactStreamSlug: ${prefix}…${suffix} leaves no room for a dispatchable stream`)
}
