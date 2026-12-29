/**
 * The whole schedule of a simulated scan as lines, and the comparison of two runs that must have the same one. Nothing is
 * sorted, filtered or hashed: two runs of a seed agree on every line in its place, and a failure names the first that differs.
 */
import assert from 'node:assert/strict'
import type { SimEvent, SimScan } from './sim-scan.ts'

/** One list of lines per recorded sequence, each in the order it happened. */
export interface Schedule {
  /** Every pick among the timers due at once, and every timer fired. */
  readonly steps: readonly string[]
  readonly targetRequests: readonly string[]
  readonly modelRequests: readonly string[]
  readonly events: readonly string[]
  readonly confirmed: readonly string[]
  readonly trips: readonly string[]
}

/** Lines shown on each side of the first difference. */
const NEIGHBOURS = 4

/** The steps of a close share one event kind: its record says which one it is. */
const eventLine = ({ atMs, kind, detail }: SimEvent): string => {
  const body = (detail['body'] ?? {}) as { readonly kind?: unknown; readonly step?: unknown }
  return [atMs, kind, body.kind, body.step].filter(part => part !== undefined).join(' ')
}

export const scheduleOf = (s: SimScan): Schedule => ({
  steps: s.runtime.trace().map(({ atMs, pick, of }) => `${atMs} pick ${pick} of ${of}`),
  targetRequests: s.targetRequests.map(r => `${r.atMs} ${r.origin} ${r.route}`),
  modelRequests: s.modelRequests.map(r => `${r.atMs} ${r.profileId}`),
  events: s.events.map(eventLine),
  confirmed: s.confirmedRows,
  trips: s.contractTrips,
})

/** The first line `again` has otherwise than `first`, with its neighbours in both (`null`: none). */
function firstDifference(first: readonly string[], again: readonly string[]): string | null {
  const length = Math.max(first.length, again.length)
  let at = 0
  while (at < length && first[at] === again[at]) at += 1
  if (at === length) return null
  const around = (lines: readonly string[]): string => {
    const from = Math.max(0, at - NEIGHBOURS)
    const shown = lines.slice(from, at + NEIGHBOURS + 1)
    if (at >= lines.length) shown.push('(ended)')
    return shown.map((line, i) => `  ${from + i === at ? '>' : ' '} ${from + i} ${line}`).join('\n')
  }
  return `line ${at} differs\n first run:\n${around(first)}\n second run:\n${around(again)}`
}

/** Every line of both schedules is the same, in the same place. */
export function assertSameSchedule(label: string, first: Schedule, again: Schedule): void {
  const differing = (Object.keys(first) as (keyof Schedule)[]).flatMap(part => {
    const difference = firstDifference(first[part], again[part])
    return difference === null ? [] : [`${part}: ${difference}`]
  })
  if (differing.length > 0)
    assert.fail(`${label}: two runs of one seed differ\n${differing.join('\n')}`)
  assert.deepEqual(again, first)
}
