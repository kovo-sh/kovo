/** What the viewer's server sends to its pages, and the runs-list rules both the pages and the tests use. */
import { assertNever } from '../../src/shared/run-status.ts'

export const NOT_RECORDED = 'not recorded'

export type RunState =
  /** Its pages can be opened. */
  | { readonly kind: 'open'; readonly running: boolean }
  | { readonly kind: 'older_format' }
  | { readonly kind: 'damaged'; readonly reason: string }
  | { readonly kind: 'not_copied'; readonly reason: string }

/** One line of the runs list. Null: not recorded. */
export interface RunRow {
  /** Unique in the list. */
  readonly key: string
  /** Null when the folder's database could not say which run it holds. */
  readonly runId: string | null
  readonly folder: string
  readonly startedAt: number | null
  readonly benchmark: string | null
  readonly app: string | null
  readonly kovoVersion: string | null
  readonly result: string | null
  readonly costUsd: number | null
  /** The machine it was copied from. */
  readonly from: string | null
  readonly state: RunState
  /** What the benchmark's own report says: whether the run found the planted flaw. Known to the viewer only. */
  readonly plantedFlawFound?: boolean | null
}

/** Whether collecting stopped because the disk holding the copies was down to its floor. */
export interface DiskReserve {
  readonly diskReserveReached: boolean
  readonly freeBytes: number
  readonly minFreeBytes: number
  /** ISO time. */
  readonly checkedAt: string
}

/** The values the runs have, for the filter menus: of every run, not only those on the page. */
export interface RunFacets {
  readonly app: readonly string[]
  readonly benchmark: readonly string[]
  readonly result: readonly string[]
}

/** One page of the runs that match the filters. */
export interface RunsList extends FoundRuns {
  readonly page: number
  readonly pageCount: number
  readonly pageSize: number
  /** Runs that match the filters, on all pages. */
  readonly total: number
  /** Runs without any filter. */
  readonly allRuns: number
  readonly facets: RunFacets
  /** The list is as it was at this moment; asking for the same moment again keeps every row in its place. */
  readonly asOf: number
  /** Matching runs that came in after `asOf`, and so are on no page. */
  readonly newRuns: number
  /** The commit the viewer was built from. Null: the build did not record it. */
  readonly viewerCommit: string | null
}

/** What the folders hold. */
export interface FoundRuns {
  /** Newest first; runs without a start time last. */
  readonly runs: readonly RunRow[]
  readonly machines: readonly { readonly name: string; readonly lastDeliveryAt: string }[]
  /** Folders that could not be read, so runs may be missing. */
  readonly problems: readonly string[]
  /** Null: no collection has stopped for lack of disk space. */
  readonly diskReserve: DiskReserve | null
}

/** Whether the run's chat and file text may be shown. */
export type TextState =
  | { readonly kind: 'shown' }
  | { readonly kind: 'withheld'; readonly reason: string }

export interface RunHeader {
  readonly runId: string
  readonly name: string
  readonly app: string | null
  readonly status: string
  readonly running: boolean
  /** Null: not recorded. */
  readonly startedAt: number | null
  readonly kovoVersion: string | null
  /** Where its files are: the machine the viewer runs on, and the folder there, with `~` for the home folder. */
  readonly folder: { readonly machine: string; readonly path: string }
  /** ID of the newest recorded event. */
  readonly cursor: number
  readonly text: TextState
  /** Whether there is a "Known vulnerabilities" page for this reader. */
  readonly hasKnownVulnerabilities: boolean
}
export type RunPage =
  | ({ readonly kind: 'open' } & RunHeader)
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface RunFile {
  /** Under the run's data folder. */
  readonly path: string
  readonly state:
    | { readonly kind: 'kept'; readonly bytes: number }
    | { readonly kind: 'not_copied'; readonly reason: string }
}
export interface RunFiles {
  readonly text: TextState
  readonly files: readonly RunFile[]
}
export type FileContent =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'not_text' }
  | { readonly kind: 'not_copied'; readonly reason: string }
  | { readonly kind: 'withheld'; readonly reason: string }

/** Kovo's own code with what it means, or with "unclassified". */
export interface ReasonText {
  readonly code: string
  readonly text: string
}
/** A code from the answer key with what it means. Null: no sentence is known for it, so the code stands alone. */
export interface CodeLabel {
  readonly code: string
  readonly text: string | null
}
/** How the review of a lead ended: `LeadReviewRow['result']['kind']`. */
export type ReviewResultKind =
  | 'flaw_seen_live'
  | 'flaw_source_only'
  | 'no_violation'
  | 'not_enough_evidence'
  | 'verdict_dropped'
  | 'skipped'
  | 'merged'
  | 'failed_unusable_reply'
  | 'failed_budget'
  | 'failed_model'
  | 'failed_request_size'
  | 'failed_host'
  | 'failed_timeout'
  | 'interrupted'
  | 'not_reached'
  | 'running'
  | 'did_not_finish'
/** One request of the exact route. Its body is asked for on its own. */
export interface KnownVulnRequest {
  /** The exchange ID. */
  readonly id: string
  /** Epoch milliseconds at which it was saved. */
  readonly at: number
  readonly agent: { readonly id: string | null; readonly name: string }
  /** What kernel records that cite this request say. */
  readonly kernel: readonly string[]
}
/** Requests by the same user to the same path with the same status, oldest first. */
export interface KnownVulnRequestGroup {
  /** Its name, or that there was no login, or that it was not recorded. */
  readonly persona: string
  readonly route: string
  readonly status: number
  readonly requests: readonly KnownVulnRequest[]
}
export interface KnownVulnFact {
  readonly text: string
  readonly reason: ReasonText | null
  /** Said besides, such as that a lead was reviewed twice. */
  readonly note: string | null
  /** The request it rests on, when that one is listed. */
  readonly requestId: string | null
  /** The review's chat. */
  readonly reviewId: string | null
}
/** One line of a flaw's records: how many there are, or that there is no record. */
export interface KnownVulnFacts {
  readonly text: string
  readonly items: readonly KnownVulnFact[]
}
export interface KnownVuln {
  readonly id: string
  readonly title: string
  readonly description: string
  readonly severity: string
  readonly vulnClass: CodeLabel
  /** Null: the key names none. */
  readonly expectedCheck: CodeLabel | null
  /** Null: the key names none, or its solution is not confirmed to be this flaw's. */
  readonly parameter: string | null
  readonly routes: readonly string[]
  /** `not_counted`: the report leaves it out for its low severity. `not_scored`: no report says anything of it. */
  readonly score: {
    readonly kind: 'found' | 'missed' | 'not_counted' | 'not_scored'
    readonly text: string
  }
  /** The furthest step with a record. */
  readonly headline: string
  /** Such as `13 requests · 2 proofs · rejected 2 times`. Null: the headline says all there is. */
  readonly counts: string | null
  readonly notices: readonly string[]
  /** Null: the records cannot be matched to this flaw. */
  readonly records: {
    /** Such as `13 requests from 2 users and without login, 3 successful`. */
    readonly requests: string
    readonly groups: readonly KnownVulnRequestGroup[]
    readonly proofs: KnownVulnFacts
    readonly kernel: KnownVulnFacts
    readonly leads: KnownVulnFacts
    /** What the review did with each of the leads, in their order. */
    readonly review: KnownVulnFacts
  } | null
  /** Routes that are close but not the same. They count for nothing. */
  readonly similarRoutes: readonly string[]
}
export interface KnownVulns {
  /** Such as `Known vulnerabilities (3)`, `1 found`, `2 missed`. */
  readonly summary: readonly string[]
  readonly notices: readonly string[]
  readonly cases: readonly KnownVuln[]
}
export type SavedBody =
  | { readonly kind: 'text'; readonly text: string; readonly note: string | null }
  | { readonly kind: 'none'; readonly reason: string }
export interface KnownVulnExchange {
  readonly route: string
  readonly status: number
  readonly request: SavedBody
  readonly response: SavedBody
}
/** `note`: how sure it is that the solution is this flaw's, or why there is no text. */
export interface KnownVulnAnswer {
  readonly note: string | null
  readonly ref: string | null
  readonly text: string | null
}

/** A long text's first lines. `bytes`: how long the whole of it is; `href`: where that is served, as `WholeText`. */
export interface FoldedText {
  readonly preview: string
  readonly bytes: number
  readonly href: string
}
/** Short texts are sent whole. */
export type LongText = string | FoldedText
export interface WholeText {
  readonly text: string
}

/** A size in words, such as `41 KB`. */
export function sizeText(bytes: number): string {
  if (bytes < 1_024) return `${bytes} ${bytes === 1 ? 'byte' : 'bytes'}`
  const kb = bytes / 1_024
  return kb < 1_023.5 ? `${Math.round(kb)} KB` : `${(kb / 1_024).toFixed(1)} MB`
}

/** A tool call's arguments for its card: the bare value of a lone argument, otherwise `name: value` pairs. */
export function argumentsPreview(text: string): string {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    return text // the model sent no valid JSON: show what it sent
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return text
  const pairs = Object.entries(value).map(
    ([name, item]) => [name, typeof item === 'string' ? item : JSON.stringify(item)] as const,
  )
  return pairs.length === 1
    ? pairs[0]![1]
    : pairs.map(([name, item]) => `${name}: ${item}`).join('\n')
}

export function resultText({ state, result }: RunRow): string {
  switch (state.kind) {
    case 'open':
      return result ?? NOT_RECORDED
    case 'older_format':
      return 'older format'
    case 'damaged':
      return 'damaged'
    case 'not_copied':
      return 'not copied'
    default:
      return assertNever(state)
  }
}

export type CaseVariant = 'vulnerable' | 'clean'

/** The benchmarks name a cell's folder `<case>-<vulnerable|clean_twin>[-<worker setup>]`. Any other name is a case. */
export function splitCaseVariant(app: string | null): {
  readonly name: string | null
  readonly variant: CaseVariant | null
} {
  const match = app === null ? null : /^(.+)-(clean_twin|vulnerable|vuln)(-.+)?$/.exec(app)
  if (match === null) return { name: app, variant: null }
  const [, name, label, setup = ''] = match
  return { name: `${name}${setup}`, variant: label === 'clean_twin' ? 'clean' : 'vulnerable' }
}

export const FILTER_NAMES = ['app', 'benchmark', 'result', 'since', 'until'] as const

export interface RunFilters {
  readonly app?: string
  readonly benchmark?: string
  readonly result?: string
  /**
   * Local calendar days, `YYYY-MM-DD`, both included; or exact times, `since` included and `until` not. The pages ask for
   * times, because the server's days may start at another hour.
   */
  readonly since?: string
  readonly until?: string
}

/** Midnight at the start of a local day, `plusDays` later, or the exact time given; null when it is neither. */
function dayStart(day: string, plusDays: number): number | null {
  const isTime = day.includes('T')
  const date = new Date(isTime ? day : `${day}T00:00:00`)
  if (!isTime) date.setDate(date.getDate() + plusDays)
  const at = date.getTime()
  return Number.isNaN(at) ? null : at
}

/** A run without a start time matches no date. */
export function filterRuns(runs: readonly RunRow[], filters: RunFilters): RunRow[] {
  const { app, benchmark, result } = filters
  const since = filters.since ? dayStart(filters.since, 0) : null
  const until = filters.until ? dayStart(filters.until, 1) : null
  return runs.filter(
    run =>
      (!app || (run.app ?? NOT_RECORDED) === app) &&
      (!benchmark || (run.benchmark ?? NOT_RECORDED) === benchmark) &&
      (!result || resultText(run) === result) &&
      (since === null || (run.startedAt !== null && run.startedAt >= since)) &&
      (until === null || (run.startedAt !== null && run.startedAt < until)),
  )
}

/** What the address of the runs list says. No page: the first. */
export interface RunsSearch extends RunFilters {
  readonly page?: number
}

/** Other filters give another list, which starts at its first page. */
export const withFilters = (search: RunsSearch, change: RunFilters): RunsSearch => ({
  ...search,
  ...change,
  page: undefined,
})

/** The question the server is asked for what the address says. */
export function runsQuery(search: RunsSearch): URLSearchParams {
  const query = new URLSearchParams()
  for (const name of ['app', 'benchmark', 'result'] as const)
    if (search[name]) query.set(name, search[name])
  for (const [name, plusDays] of [
    ['since', 0],
    ['until', 1],
  ] as const) {
    const at = search[name] ? dayStart(search[name], plusDays) : null
    if (at !== null) query.set(name, new Date(at).toISOString())
  }
  if ((search.page ?? 1) > 1) query.set('page', String(search.page))
  return query
}

const count = (n: number): string => n.toLocaleString('en-US')

/** `Runs 51–100 of 1,816`. */
export function rangeText({
  page,
  pageSize,
  total,
}: Pick<RunsList, 'page' | 'pageSize' | 'total'>): string {
  if (total === 0) return 'Runs 0 of 0'
  const first = (page - 1) * pageSize + 1
  return `Runs ${count(first)}–${count(Math.min(page * pageSize, total))} of ${count(total)}`
}

/** The page numbers to offer: the first, the last and those around `page`. Null: a gap of two pages or more. */
export function pageNumbers(page: number, pageCount: number): (number | null)[] {
  const near = [1, page - 1, page, page + 1, pageCount]
  const shown = [...new Set(near)].filter(n => n >= 1 && n <= pageCount).sort((a, b) => a - b)
  return shown.flatMap((n, i) => {
    const skipped = n - (shown[i - 1] ?? 0) - 1
    return skipped === 0 ? [n] : [skipped === 1 ? n - 1 : null, n]
  })
}
