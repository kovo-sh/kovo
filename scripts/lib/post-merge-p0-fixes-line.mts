/** `Fixes-post-merge:` commit-message lines (post-merge-p0-dispatch.mts `closeLandedFixes` binds landed fixes by them). */
import { parseP0Id } from './post-merge-p0-id.mts'

/**
 * One `Fixes-post-merge: <id>[, <id>...]` line, anchored at line start (case-sensitive key). Matched per message
 * line rather than via `%(trailers)`: git only parses the LAST paragraph, so a Fixes line followed by a separate
 * `Co-Authored-By` paragraph would otherwise never close its finding. Every token must parse as a P0 id of either
 * family (`parseP0Id`: `pmr-<12 hex>` or `kernel-<review-id>-p0-<digest or legacy n>`); a line carrying any other token is prose.
 */
const FIXES_LINE_RE = /^Fixes-post-merge:[ \t]*(\S.*)$/

/** Deduped finding ids named by `Fixes-post-merge:` lines anywhere in one commit message. */
export function parseFixesPostMergeIds(message: string): string[] {
  const ids = new Set<string>()
  for (const raw of message.split('\n')) {
    const m = FIXES_LINE_RE.exec(raw.trim())
    if (!m) continue
    const tokens = m[1]!.split(/[ \t,]+/).filter(Boolean)
    const parsed = tokens.flatMap(t => parseP0Id(t)?.id ?? [])
    if (!tokens.length || parsed.length !== tokens.length) continue
    for (const id of parsed) ids.add(id)
  }
  return [...ids]
}
