/** The first failure block of a `node --test` run's output (kovo-dispatch-auto-merge.mts, the isolated retry). */
import { clipBytes } from './kovo-dispatch-compact-output.mts'

/** The spec reporter's closing section, and the `test at <file>:<line>:<col>` row that heads each of its failures. */
const FAILING_SECTION_RE = /^✖ failing tests:/
const SPEC_BLOCK_RE = /^test at /
/** A TAP failure row and the end of its YAML block. */
const TAP_FAIL_RE = /^\s*not ok\b/
const TAP_END_RE = /^\s*\.\.\.\s*$/

/**
 * The first failing case as the runner printed it: its name, error and `actual` / `expected` values (each line
 * clipped, blank lines dropped), or null when the output names no failing case (a killed or crashed run).
 */
export function firstNodeTestFailure(output: string): string | null {
  const lines = output.split('\n')
  const section = lines.findIndex(l => FAILING_SECTION_RE.test(l))
  const spec = section < 0 ? -1 : lines.findIndex((l, i) => i > section && SPEC_BLOCK_RE.test(l))
  const start = spec >= 0 ? spec : lines.findIndex(l => TAP_FAIL_RE.test(l))
  if (start < 0) return null
  const endsAt = spec >= 0 ? SPEC_BLOCK_RE : TAP_END_RE
  const end = lines.findIndex((l, i) => i > start && endsAt.test(l))
  return lines
    .slice(start, end < 0 ? undefined : end)
    .filter(l => l.trim())
    .map(l => clipBytes(l))
    .join('\n')
}
