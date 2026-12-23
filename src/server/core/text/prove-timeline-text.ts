/**
 * The ONE plain-text `timeline:` renderer of a settled prove round, shared by the worker-facing `kovo-run --prove`
 * verdict (`engine/coding-swarm/kovo-run-prove-text.ts`) and the Tier 2 Judged case file
 * (`verify/policy-corroboration/case-file.ts`), so both surfaces print byte-identical rows.
 */

/** One `timeline:` row; `diverged` carries the raw Round-1 / Round-2 statuses of the first diverged step. */
export interface ProveTimelineRow {
  readonly step: number
  readonly exchangeId: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly diverged: {
    readonly r1Status: number | null
    readonly r2Status: number | null
  } | null
}

function timelineLine(r: ProveTimelineRow): string {
  const mark =
    r.diverged === null
      ? ''
      : ` diverged r1=${r.diverged.r1Status ?? '-'} r2=${r.diverged.r2Status ?? '-'}`
  return `  #${r.step} ${r.exchangeId} ${r.status} ${r.method} ${r.path}${mark}`
}

/** The `timeline:` block (`[]` for an empty timeline: the block is omitted, never printed empty). */
export function renderProveTimelineLines(rows: readonly ProveTimelineRow[]): string[] {
  return renderProveWireTimelineLines(rows, [])
}

/**
 * The same block with each row's wire-trace line (`trace[i]` = step `i + 1`) appended after ` | `, less the step, method,
 * path and status the row already prints. A trace line whose request is not the row's (or that has no row) stays whole.
 */
export function renderProveWireTimelineLines(
  rows: readonly ProveTimelineRow[],
  trace: readonly string[],
): string[] {
  const lines = [
    ...rows.map((r, i) => {
      const wire = trace[i]
      return wire === undefined ? timelineLine(r) : `${timelineLine(r)} | ${wireTailOf(r, wire)}`
    }),
    ...trace.slice(rows.length).map(l => `  ${l}`),
  ]
  return lines.length === 0 ? [] : ['timeline:', ...lines]
}

/** `<persona> [<roleTag>] <media> | sent:... seen:...` of one trace line; the whole line when it names another request. */
function wireTailOf(r: ProveTimelineRow, wire: string): string {
  const step = `#${r.step} `
  const request = ` ${r.method} ${r.path} -> ${r.status} `
  const at = wire.indexOf(request)
  return at < 0 || !wire.startsWith(step)
    ? wire
    : `${wire.slice(step.length, at)} ${wire.slice(at + request.length)}`
}
