/**
 * Shared child-listing FK-reference walk for the Mode 3 (`secondary_fk_write`) witness (layer `verify`, selection only):
 * unique FK values carried by direct collection-array rows of a listing, bounded by `SECONDARY_FK_SCAN_BUDGETS` with
 * structured truncation telemetry. Every ownership / partition binding and veto stays in the untouched kernel.
 */
import { SECONDARY_FK_SCAN_BUDGETS } from '../../run-safety-budgets.ts'
import { ID_KEY_RE, isValidBaselineId, snakeKey } from './live-tenancy-baseline-helpers.ts'

// @syntactic-regex: identifier grammar — trailing singular/plural id suffix of a snake FK key (`tag_ids` -> `tag`).
const FK_ID_SUFFIX_RE = /_(?:ids?|uuid)$/
/** Host telemetry counter emitted whenever a secondary-FK listing walk hits a registered scan ceiling. */
export const SECONDARY_FK_SCAN_TRUNCATED_COUNTER = 'verify.secondary_fk.body_scan_truncated'
export type ScanTruncatedSink = (counter: typeof SECONDARY_FK_SCAN_TRUNCATED_COUNTER) => void
/** One structured counter per plan / resolve call: many clipped walks over one transcript never flood run events. */
export function onceScanTruncatedSink(
  sink: ScanTruncatedSink | undefined,
): ScanTruncatedSink | undefined {
  let fired = false
  return sink
    ? counter => {
        if (fired) return
        fired = true
        sink(counter)
      }
    : undefined
}

type Rec = Record<string, unknown>

/**
 * C5-P2 FK-reference anchor (apps with no parent-collection route, e.g. no `GET /teams`): unique valid scalar values of
 * `fkField`'s relation key (`team_id` / `teamId` / `team`) on DIRECT collection-array rows of a listing (`GET /tasks`).
 * Selection only — ownership/partition proof (victim-only + distinct attacker FK on the same field) stays in the kernel.
 * A listing nested past `SECONDARY_FK_SCAN_BUDGETS.maxListingDepth`, or holding more than `limit` (default
 * `maxListingRefs`) unique refs, notifies `onScanTruncated` once (never silent).
 */
export function extractChildFkRefValues(
  node: unknown,
  fkField: string,
  opts: { readonly limit?: number; readonly onScanTruncated?: ScanTruncatedSink | undefined } = {},
): string[] {
  const limit = opts.limit ?? SECONDARY_FK_SCAN_BUDGETS.maxListingRefs
  const leaf = snakeKey(fkField.split('.').pop() ?? ''),
    stem = leaf.replace(FK_ID_SUFFIX_RE, '')
  if (!stem || ID_KEY_RE.test(stem.replace(/_/g, ''))) return []
  const keys: ReadonlySet<string> = new Set([leaf, stem, `${stem}_id`]),
    out: string[] = [],
    outSet = new Set<string>(),
    visitedNodes = new WeakSet<object>()
  let truncated = false
  const walk = (cur: unknown, depth: number): void => {
    if (!cur || typeof cur !== 'object' || visitedNodes.has(cur)) return
    if (out.length >= limit || depth > SECONDARY_FK_SCAN_BUDGETS.maxListingDepth) {
      truncated = true
      return
    }
    visitedNodes.add(cur)
    if (!Array.isArray(cur)) {
      for (const v of Object.values(cur as Rec)) walk(v, depth + 1)
      return
    }
    for (const row of cur) {
      if (Array.isArray(row)) {
        walk(row, depth + 1)
        continue
      }
      if (!row || typeof row !== 'object') continue
      for (const [k, v] of Object.entries(row as Rec)) {
        const val = typeof v === 'string' || typeof v === 'number' ? String(v).trim() : ''
        if (!keys.has(snakeKey(k)) || !isValidBaselineId(val) || outSet.has(val)) continue
        if (out.length >= limit) {
          truncated = true
          continue
        }
        outSet.add(val)
        out.push(val)
      }
    }
  }
  walk(node, 0)
  if (truncated) opts.onScanTruncated?.(SECONDARY_FK_SCAN_TRUNCATED_COUNTER)
  return out
}
