/**
 * The page of the runs list being shown, kept up to date without moving a row somebody may be reading: only the top of the
 * first page takes in new runs by itself. Anywhere else the list is asked for as it was, with the number of runs since.
 */
import { useCallback, useEffect, useState } from 'react'
import { type RunsList, runsQuery, type RunsSearch } from '../shared.ts'
import { loadJson } from './use-json.ts'

const REFRESH_MS = 10_000
/** Scrolled no further than this counts as being at the top. */
const TOP_PX = 8

/** The list as it was last seen. */
export interface SeenList {
  readonly search: RunsSearch
  readonly scrollTop: number
  /** The moment the list was shown as of; null until one is shown. */
  readonly asOf: number | null
}

/** Kept while a run is open, for coming back from it. */
let lastSeen: SeenList = { search: {}, scrollTop: 0, asOf: null }
export const lastSeenSearch = (): RunsSearch => lastSeen.search
export const noteSeen = (change: Partial<SeenList>): void => {
  lastSeen = { ...lastSeen, ...change }
}

const isSame = (a: RunsSearch, b: RunsSearch): boolean =>
  runsQuery(a).toString() === runsQuery(b).toString()

/** Where to put the list for `search`: where it was if it is the one last seen, else at its top. */
export const scrollTopFor = (search: RunsSearch, seen = lastSeen): number =>
  isSame(search, seen.search) ? seen.scrollTop : 0

/** What was last seen once the address asks for `search`: another list is left for good, even before the new one is here. */
export function seenOnceAsked(search: RunsSearch, seen: SeenList): SeenList {
  if (isSame(search, seen.search)) return seen
  return { search, scrollTop: 0, asOf: heldAsOf(search, seen) }
}

/** To be told of every address of the list as it is asked for: one that is left again at once is never drawn. */
export const noteAsked = (search: RunsSearch): void => noteSeen(seenOnceAsked(search, lastSeen))

/** Notes how far `listed` is scrolled, unless the address has moved on to another list. */
export const noteScroll = (listed: RunsSearch, scrollTop: number): void => {
  if (isSame(listed, lastSeen.search)) noteSeen({ scrollTop })
}

/** The moment to keep showing the list as of; null: with the newest runs. */
export function heldAsOf(search: RunsSearch, seen = lastSeen): number | null {
  const isSameList = isSame({ ...search, page: 1 }, { ...seen.search, page: 1 })
  const isAtTop = (search.page ?? 1) === 1 && scrollTopFor(search, seen) <= TOP_PX
  return isSameList && !isAtTop ? seen.asOf : null
}

export function runsPath(search: RunsSearch, asOf: number | null): string {
  const query = runsQuery(search)
  if (asOf !== null) query.set('asOf', String(asOf))
  return `/api/runs${query.size > 0 ? `?${query}` : ''}`
}

/** Whether `list` may replace what is shown. Not if it was asked for at the top, and the reader has scrolled down since. */
export function fits(list: RunsList, search: RunsSearch, path: string, seen = lastSeen): boolean {
  const held = heldAsOf(search, seen)
  return held === null || list.asOf === held || path === runsPath(search, held)
}

export type ShownRuns =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly message: string }
  | {
      readonly kind: 'ready'
      readonly list: RunsList
      /** What `list` answers, with the page it really is; the address may be ahead of it. */
      readonly search: RunsSearch
      /** What the address said when `list` was asked for. */
      readonly asked: RunsSearch
      /** Why the newest refresh failed. */
      readonly problem: string | null
    }

/** While another page loads, the one before it stays. `showNewest` takes in the runs that wait. */
export function useRunsList(search: RunsSearch) {
  const [state, setState] = useState<ShownRuns>({ kind: 'loading' })
  const [jumps, setJumps] = useState(0)
  useEffect(
    () =>
      loadJson<RunsList>({
        path: () => runsPath(search, heldAsOf(search)),
        everyMs: REFRESH_MS,
        onData: (list, path) => {
          if (!fits(list, search, path)) return false
          const page = list.page > 1 ? list.page : undefined
          const answered = { ...search, page }
          setState({ kind: 'ready', list, search: answered, asked: search, problem: null })
          return true
        },
        onUnchanged: () =>
          setState(shown =>
            shown.kind === 'ready' && shown.problem !== null ? { ...shown, problem: null } : shown,
          ),
        onProblem: message =>
          setState(shown =>
            shown.kind === 'ready' ? { ...shown, problem: message } : { kind: 'failed', message },
          ),
      }),
    [search, jumps],
  )
  const showNewest = useCallback(() => setJumps(n => n + 1), [])
  return { state, showNewest }
}
