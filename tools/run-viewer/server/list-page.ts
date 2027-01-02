/** One page of the runs list, as its address asks for it: filtered, counted and cut here, so a browser gets only what it shows. */
import {
  FILTER_NAMES,
  filterRuns,
  NOT_RECORDED,
  resultText,
  type RunFacets,
  type RunRow,
  type RunsList,
} from '../shared.ts'
import type { IndexedRuns } from './run-index.ts'

const PAGE_SIZE = 50

/** At least 1; `otherwise` when the address does not give a whole number. */
function numberIn(query: URLSearchParams, name: string, otherwise: number): number {
  const value = Number(query.get(name) ?? otherwise)
  return Number.isSafeInteger(value) ? Math.max(1, value) : otherwise
}

function facetsOf(runs: readonly RunRow[]): RunFacets {
  const values = (of: (run: RunRow) => string | null) =>
    [...new Set(runs.map(run => of(run) ?? NOT_RECORDED))].sort()
  return {
    app: values(run => run.app),
    benchmark: values(run => run.benchmark),
    result: values(resultText),
  }
}

/** A page past the end is the last one. */
export function listPage(
  { runs, asOf: newest, arrivedAt, ...found }: IndexedRuns,
  query: URLSearchParams,
): Omit<RunsList, 'viewerCommit'> {
  const asOf = numberIn(query, 'asOf', newest)
  const isListed = (run: RunRow) => arrivedAt(run) <= asOf
  const filters = Object.fromEntries(FILTER_NAMES.map(name => [name, query.get(name) ?? '']))
  const matching = filterRuns(runs, filters)
  const listed = matching.filter(isListed)
  const total = listed.length
  const pageSize = numberIn(query, 'pageSize', PAGE_SIZE)
  const pageCount = Math.max(1, Math.ceil(total / pageSize))
  const page = Math.min(numberIn(query, 'page', 1), pageCount)
  return {
    ...found,
    runs: listed.slice((page - 1) * pageSize, page * pageSize),
    ...{ page, pageCount, pageSize, total, asOf },
    allRuns: runs.filter(isListed).length,
    newRuns: matching.length - total,
    facets: facetsOf(runs),
  }
}
