/**
 * Post-review closure check of `scripts/kernel-review-loop.mjs`: the `check-kernel-review.ts --list-pending --json`
 * backlog scan must list the review CLOSED at HEAD.
 *
 * Incident (2026-12-20): the full-history scan grew past `runProcess`'s in-memory OUTPUT_TAIL_BYTES, the tail lost the
 * opening `{`, and an APPROVED closer was reported "without a parseable scan" and marked exhausted. The scan is read
 * whole from the log file `runProcess` tees every byte into; the in-memory tail stays for human-readable excerpts only.
 */
import { readFileSync, rmSync } from 'node:fs'

type ScanEntry = { readonly reviewId?: unknown; readonly closeFailures?: unknown }

/** Remove a stale teed log so the next `runProcess({ logPath })` starts it empty (it appends). */
export function resetTeedLog(logPath: string): void {
  rmSync(logPath, { force: true })
}

/**
 * Full teed output of a finished run; '' when the child wrote nothing (`runProcess` creates the file on first write).
 * Every gate that parses a list or document from a child reads it here, never from the in-memory tail.
 */
export function readTeedLog(logPath: string): string {
  try {
    return readFileSync(logPath, 'utf8')
  } catch (err) {
    if (typeof err === 'object' && err !== null && 'code' in err && err.code === 'ENOENT') return ''
    throw err
  }
}

/**
 * Closure failures for `reviewId` from the scan teed to `logPath` by a run that exited `code` (`[]` = CLOSED at HEAD).
 * Fails closed: a non-zero exit, no `{` line, unparseable JSON or missing `closed`/`open` arrays all report failure.
 */
export function closureScanFailures({
  logPath,
  code,
  label,
  reviewId,
}: {
  readonly logPath: string
  readonly code: number
  readonly label: string
  readonly reviewId: string
}): string[] {
  const text = readTeedLog(logPath)
  const start = text.search(/^\{$/m)
  let scan: { closed?: unknown; open?: unknown; window?: unknown } | null = null
  try {
    scan = start >= 0 ? JSON.parse(text.slice(start)) : null
  } catch {
    scan = null
  }
  if (code !== 0 || !scan || !Array.isArray(scan.closed) || !Array.isArray(scan.open)) {
    return [`${label} exited ${code} without a parseable scan (closure unverified)`]
  }
  if ((scan.closed as ScanEntry[]).some(e => e?.reviewId === reviewId)) return []
  const open = (scan.open as ScanEntry[]).find(e => e?.reviewId === reviewId)
  if (!open)
    return [
      `post-review ${reviewId} is not pending in the scanned history (${String(scan.window)})`,
    ]
  const why = (Array.isArray(open.closeFailures) ? open.closeFailures : []).slice(0, 2).join(' | ')
  return [`post-review ${reviewId} is still OPEN at HEAD${why ? `: ${why}` : ''}`]
}
