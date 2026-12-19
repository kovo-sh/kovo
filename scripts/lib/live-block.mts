/**
 * Fenced AUTO:LIVE block + plan-archive grammar shared by `scripts/sync-priorities.mjs` (live-status writer) and
 * `scripts/plans.mjs` (curated priorities renderer). Leaf module: no imports, so `plans.mjs` never loads the
 * sync-priorities graph.
 */
export const LIVE_START = '<!-- AUTO:LIVE-START -->'
export const LIVE_END = '<!-- AUTO:LIVE-END -->'

/** A `Status: <closed>` line closes a plan section (same grammar as parallel-pulse + next-council-ledger). */
export const CLOSED_STATUS_RE =
  /^\s*status\s*:\s*\**\s*(done|closed|complete|completed|superseded|abandoned|cancell?ed)\b/i

export const ARCHIVE_TITLE = '# Kovo Priorities Archive'

/** True when `text` carries a complete LIVE-START ... LIVE-END fenced block. */
export function hasLiveMarkers(text: string | null | undefined): boolean {
  const s = String(text ?? '').indexOf(LIVE_START)
  return s >= 0 && String(text ?? '').indexOf(LIVE_END, s + LIVE_START.length) >= 0
}

/** Remove a legacy fenced AUTO:LIVE block (and its surrounding blank lines) from curated text. */
export function stripLiveBlock(text: string | null | undefined): string {
  const src = String(text ?? '')
  if (!hasLiveMarkers(src)) return src
  const s = src.indexOf(LIVE_START)
  const e = src.indexOf(LIVE_END, s + LIVE_START.length) + LIVE_END.length
  const head = src.slice(0, s).replace(/\s+$/, '')
  const tail = src.slice(e).replace(/^\s+/, '')
  return head && tail ? `${head}\n\n${tail}` : head || tail
}
