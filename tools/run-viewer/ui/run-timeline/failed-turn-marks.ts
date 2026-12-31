/** Where the yellow marks of failed turns go on an agent's bar. Pure: the table measures its Waterfall column. */
import { barOf } from './model.ts'
import type { RowTime, TimeAxis } from './model.ts'

/** The least a bar, or a mark on it, is drawn in, in pixels. */
export const THINNEST_BAR = 3
/** Marks this close, in pixels, have no room for the line between them. */
const TOUCHING = 1
/** The width of the bars' column before it is measured: its narrowest, 150px, without its padding. */
export const NARROWEST_TRACK = 130

/** The failed turns a row marks, and the time of the agent whose bar they are on. */
export interface FailedTurnMarks {
  readonly turns: readonly { readonly startedAt: number; readonly title: string }[]
  readonly within: RowTime
}

/** One mark, in percent of the bar. `title` has a line for each turn in it. */
export interface BarMark {
  readonly left: number
  readonly width: number
  readonly title: string
}

/** Left to right, all inside the bar. Marks that would touch at this `trackWidth` (in pixels) are one. */
export function barMarksOf(
  { turns, within }: FailedTurnMarks,
  axis: TimeAxis,
  now: number,
  trackWidth: number,
): readonly BarMark[] {
  if (within.kind === 'none') return []
  const pixels = (percent: number) => (percent / 100) * trackWidth
  const bar = barOf(within, axis, now)
  const barLeft = Math.min(pixels(bar.left), trackWidth - THINNEST_BAR)
  const barWidth = Math.max(THINNEST_BAR, pixels(bar.width))
  const merged: { from: number; to: number; titles: string[] }[] = []
  for (const { startedAt, title } of turns.toSorted((a, b) => a.startedAt - b.startedAt)) {
    const at = pixels(barOf({ ...within, startedAt }, axis, now).left) - barLeft
    const from = Math.min(Math.max(0, at), barWidth - THINNEST_BAR)
    const to = from + THINNEST_BAR
    const last = merged.at(-1)
    if (last && from - last.to <= TOUCHING) {
      last.to = to
      last.titles.push(title)
    } else merged.push({ from, to, titles: [title] })
  }
  return merged.map(({ from, to, titles }) => ({
    left: (from / barWidth) * 100,
    width: ((to - from) / barWidth) * 100,
    title: titles.join('\n'),
  }))
}
