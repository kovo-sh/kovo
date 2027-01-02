/** The runs list: one line per run, newest first, filtered by app, benchmark, result and date. */
import { Link } from '@tanstack/react-router'
import { useEffect, useLayoutEffect, useRef } from 'react'
import type { MouseEvent, ReactNode } from 'react'
import { ColumnHeaderRow, ColumnName, useResizableColumns } from './resizable-columns.tsx'
import { Notice } from './run-timeline/page-frame.tsx'
import {
  fmtDate,
  fmtFullDateTime,
  fmtN,
  fmtUsd,
  plural,
} from '../../../src/components/run/format.ts'
import { cn, runBtn } from '../../../src/components/run/tw.ts'
import { Badge } from '../../../src/components/ui/badge.tsx'
import { StatePanel } from '../../../src/components/ui/state-panel.tsx'
import {
  type DiskReserve,
  FILTER_NAMES,
  NOT_RECORDED,
  pageNumbers,
  rangeText,
  resultText,
  type RunFilters,
  type RunRow,
  type RunsList,
  type RunsSearch,
  splitCaseVariant,
} from '../shared.ts'
import { noteScroll, noteSeen, scrollTopFor, useRunsList } from './use-runs-list.ts'

const CELL = 'border-b border-line px-2.5 py-1.5 align-top'
/** A short value that stays on one line. */
const ONE_LINE_CELL = `${CELL} whitespace-nowrap shrink-0`
/** The same in a column that the reader can make narrower than the value. */
const SHORT_CELL = `${ONE_LINE_CELL} in-data-resized:overflow-hidden in-data-resized:text-ellipsis`
/** Every column but the last, From, which gets the rest of the width once the reader has set the others. */
const COLUMNS = [
  { id: 'started', name: 'Started' },
  { id: 'benchmark', name: 'Benchmark' },
  { id: 'app', name: 'App' },
  { id: 'version', name: 'Version' },
  { id: 'result', name: 'Result' },
  { id: 'cost', name: 'Cost' },
] as const
const COLUMN_IDS = COLUMNS.map(({ id }) => id)
const WIDTHS_KEY = 'kovo-run-viewer.runs-column-widths'
const FIELD = 'h-[26px] rounded-control border border-line-2 bg-raise px-2 text-[12.5px] text-fg'

interface RunsPageProps {
  /** What the address says. */
  readonly search: RunsSearch
  readonly onFilter: (change: RunFilters) => void
  /** `replace`: without a new entry in the browser's history. */
  readonly onPage: (page: number, how: { readonly replace: boolean }) => void
}

export function RunsPage(props: RunsPageProps) {
  const { search, onPage } = props
  const { state, showNewest } = useRunsList(search)
  const isCurrent = state.kind === 'ready' && state.asked === search
  // A page past the end was answered with the last one, so the address says that too.
  const actualPage = isCurrent ? state.list.page : null
  useEffect(() => {
    if (actualPage !== null && actualPage !== (search.page ?? 1))
      onPage(actualPage, { replace: true })
  }, [actualPage, search, onPage])
  return (
    <main className="flex h-screen min-w-0 flex-col overflow-clip bg-panel text-fg">
      <h1 className="m-0 flex h-11 flex-none items-center border-b border-line px-[18px] text-[13px] font-medium">
        Runs
      </h1>
      {state.kind === 'loading' ? (
        <p className="m-0 px-[18px] py-4 text-[12.5px] text-fg-subtle">Loading…</p>
      ) : state.kind === 'failed' ? (
        <div className="p-6">
          <StatePanel
            kind="error"
            variant="page"
            title="The runs could not be loaded"
            description={state.message}
          />
        </div>
      ) : (
        <>
          {state.problem && (
            <Notice>
              Showing the last loaded list. The latest refresh failed: {state.problem}
            </Notice>
          )}
          <LoadedRuns
            {...props}
            list={state.list}
            listed={state.search}
            isLoading={!isCurrent}
            showNewest={showNewest}
          />
        </>
      )}
    </main>
  )
}

const gib = (bytes: number): string => `${(bytes / 1024 ** 3).toFixed(1)} GiB`

export function DiskReserveNotice({ reserve }: { reserve: DiskReserve }) {
  return (
    <Notice>
      Collecting new runs has stopped: the disk has {gib(reserve.freeBytes)} free, and{' '}
      {gib(reserve.minFreeBytes)} is kept in reserve. No runs were deleted. Checked{' '}
      {fmtFullDateTime(Date.parse(reserve.checkedAt))}.
    </Notice>
  )
}

/** Which build of the viewer this is, to tell an old one by. */
export function ViewerCommit({ commit }: { commit: string | null }) {
  return (
    <small className="ml-auto text-[11px] text-fg-subtle">
      Viewer commit: {commit === null ? NOT_RECORDED : <code className="font-mono">{commit}</code>}
    </small>
  )
}

function LoadedRuns({
  list,
  listed,
  isLoading,
  search: filters,
  onFilter,
  onPage,
  showNewest,
}: RunsPageProps & {
  list: RunsList
  /** What `list` answers; `search` may be ahead of it. */
  listed: RunsSearch
  isLoading: boolean
  showNewest: () => void
}) {
  const scroller = useRef<HTMLDivElement>(null)
  // The rows are in the page by now, so the old position exists again.
  useLayoutEffect(() => {
    const element = scroller.current!
    const scrollTop = scrollTopFor(listed)
    if (element.scrollTop !== scrollTop) element.scrollTop = scrollTop
    noteSeen({ search: listed, scrollTop: element.scrollTop, asOf: list.asOf })
  }, [listed, list])
  const jumpToNewest = () => {
    if (list.page > 1) return onPage(1, { replace: false })
    scroller.current!.scrollTop = 0
    noteSeen({ scrollTop: 0 })
    showNewest()
  }
  const pick = (name: 'app' | 'benchmark' | 'result', label: string) => (
    <Field label={label}>
      <select
        className={FIELD}
        value={filters[name] ?? ''}
        onChange={event => onFilter({ [name]: event.target.value || undefined })}
      >
        <option value="">All</option>
        {/* A shared link may name a value no run here has. */}
        {[...new Set([...list.facets[name], ...(filters[name] ? [filters[name]] : [])])].map(value => (
          <option key={value}>{value}</option>
        ))}
      </select>
    </Field>
  )
  const day = (name: 'since' | 'until', label: string) => (
    <Field label={label}>
      <input
        type="date"
        className={FIELD}
        value={filters[name] ?? ''}
        onChange={event => onFilter({ [name]: event.target.value || undefined })}
      />
    </Field>
  )
  const isFiltered = FILTER_NAMES.some(name => filters[name])
  return (
    <>
      {list.diskReserve?.diskReserveReached && <DiskReserveNotice reserve={list.diskReserve} />}
      {list.problems.map(problem => (
        <Notice key={problem}>{problem}</Notice>
      ))}
      <div className="flex flex-none flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-[18px] py-2">
        {pick('app', 'App')}
        {pick('benchmark', 'Benchmark')}
        {pick('result', 'Result')}
        {day('since', 'From')}
        {day('until', 'To')}
        {isFiltered && (
          <button
            type="button"
            className={runBtn({ variant: 'ghost' })}
            onClick={() =>
              onFilter({
                ...{ app: undefined, benchmark: undefined, result: undefined },
                ...{ since: undefined, until: undefined },
              })
            }
          >
            Clear filters
          </button>
        )}
        <ViewerCommit commit={list.viewerCommit} />
        <span role="status" className="text-[12.5px] text-fg-subtle">
          {isFiltered
            ? `${fmtN(list.total)} of ${plural(list.allRuns, 'run')}`
            : plural(list.allRuns, 'run')}
        </span>
      </div>
      {list.machines.length > 0 && (
        <dl
          aria-label="Last run copied from each machine"
          className="m-0 flex flex-none flex-wrap gap-x-5 gap-y-1 border-b border-line px-[18px] py-1.5 text-[12.5px]"
        >
          <span className="text-fg-subtle">Last run copied from</span>
          {list.machines.map(({ name, lastDeliveryAt }) => (
            <div key={name} className="flex gap-1.5">
              <dt className="text-fg">{name}</dt>
              <dd className="m-0 text-fg-subtle">
                <Time at={Date.parse(lastDeliveryAt)} />
              </dd>
            </div>
          ))}
        </dl>
      )}
      <div className="relative flex min-h-0 flex-1 flex-col">
        <NewRuns count={list.newRuns} onShow={jumpToNewest} />
        <div
          ref={scroller}
          aria-busy={isLoading}
          className="min-h-0 flex-1 overflow-auto"
          onScroll={event => noteScroll(listed, event.currentTarget.scrollTop)}
        >
          <RunsTable runs={list.runs} />
          {list.runs.length === 0 && (
            <p className="m-0 px-[18px] py-4 text-[12.5px] text-fg-subtle">
              {isFiltered ? 'No run matches these filters.' : 'No runs in these folders yet.'}
            </p>
          )}
        </div>
      </div>
      <PageBar list={list} onPage={page => onPage(page, { replace: false })} />
    </>
  )
}

/** Lies over the list, so that it moves no row either. */
export function NewRuns({ count, onShow }: { count: number; onShow: () => void }) {
  return (
    <div
      aria-live="polite"
      className="pointer-events-none absolute inset-x-0 top-9 z-10 flex justify-center"
    >
      {count > 0 && (
        <button
          type="button"
          className={cn(runBtn({ variant: 'primary' }), 'pointer-events-auto')}
          onClick={onShow}
        >
          {plural(count, 'new run')}
        </button>
      )}
    </div>
  )
}

export function PageBar({ list, onPage }: { list: RunsList; onPage: (page: number) => void }) {
  const { page, pageCount } = list
  const step = (label: string, to: number) => (
    <button
      type="button"
      className={runBtn({ size: 'sm' })}
      disabled={to < 1 || to > pageCount}
      onClick={() => onPage(to)}
    >
      {label}
    </button>
  )
  return (
    <nav
      aria-label="Pages of runs"
      className="flex flex-none flex-wrap items-center gap-1.5 border-t border-line px-[18px] py-2 text-[12.5px] text-fg-subtle"
    >
      {step('Previous', page - 1)}
      {pageNumbers(page, pageCount).map((n, i) =>
        n === null ? (
          <span key={`gap-${i}`} aria-hidden="true">
            …
          </span>
        ) : (
          <button
            key={n}
            type="button"
            aria-label={`Page ${n}`}
            aria-current={n === page ? 'page' : undefined}
            className={cn(
              runBtn({ size: 'sm', variant: n === page ? 'ghostOn' : 'ghost' }),
              'tabular-nums',
            )}
            onClick={() => onPage(n)}
          >
            {fmtN(n)}
          </button>
        ),
      )}
      {step('Next', page + 1)}
      <span className="ml-auto tabular-nums">{rangeText(list)}</span>
    </nav>
  )
}

export function RunsTable({ runs }: { runs: readonly RunRow[] }) {
  const resizable = useResizableColumns(WIDTHS_KEY, COLUMN_IDS)
  return (
    <table
      ref={element => void (resizable.table.current = element)}
      className={cn(
        'w-full min-w-[880px] border-separate border-spacing-0 text-left text-[12.5px]',
        'data-resized:min-w-[calc(var(--columns-width)+100px)] data-resized:table-fixed',
      )}
    >
      <colgroup>
        {COLUMN_IDS.map(id => (
          <col key={id} style={{ width: `var(--column-${id})` }} />
        ))}
        <col />
      </colgroup>
      <thead className="sticky top-0 bg-panel text-fg-subtle">
        <ColumnHeaderRow columns={resizable} row={<tr />}>
          {COLUMNS.map(({ id, name }) => (
            <th
              key={id}
              scope="col"
              aria-label={name}
              className={cn(
                ONE_LINE_CELL,
                'relative font-medium first:pl-[18px]',
                id === 'cost' && 'text-right',
              )}
            >
              <ColumnName columns={resizable} id={id} name={name} />
            </th>
          ))}
          <th scope="col" className={cn(ONE_LINE_CELL, 'font-medium')}>
            From
          </th>
        </ColumnHeaderRow>
      </thead>
      <tbody>
        {runs.map(run => (
          <Row key={run.key} run={run} />
        ))}
      </tbody>
    </table>
  )
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex items-center gap-1.5 text-[12.5px] text-fg-subtle">
      {label}
      {children}
    </label>
  )
}

function Time({ at }: { at: number }) {
  return (
    <time dateTime={new Date(at).toISOString()} title={fmtFullDateTime(at)}>
      {fmtDate(at)}
    </time>
  )
}

const Missing = () => <span className="text-fg-faint">{NOT_RECORDED}</span>

/**
 * A click beside a row's link is handed to that link, so the router and the browser treat both alike. The link does not
 * cover the row instead, because then the row's text could not be selected.
 */
function clickRowLink(event: MouseEvent<HTMLTableRowElement>, isNewTab: boolean) {
  if (event.target instanceof Element && event.target.closest('a')) return
  if (window.getSelection()?.toString().trim()) return // the end of a drag that selected text
  const { ctrlKey, metaKey, shiftKey, altKey } = event
  const keys = isNewTab ? { ctrlKey: true, metaKey: true } : { ctrlKey, metaKey, shiftKey, altKey }
  event.currentTarget
    .querySelector('a')
    ?.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true, ...keys }))
}

const OPENABLE_ROW = {
  className: 'cursor-pointer hover:bg-hover',
  onClick: (event: MouseEvent<HTMLTableRowElement>) => clickRowLink(event, false),
  onAuxClick: (event: MouseEvent<HTMLTableRowElement>) => {
    if (event.button === 1) clickRowLink(event, true)
  },
  // Some browsers start scrolling on a middle press and then send no click.
  onMouseDown: (event: MouseEvent<HTMLTableRowElement>) => {
    if (event.button === 1) event.preventDefault()
  },
}

function Row({ run }: { run: RunRow }) {
  const { runId, startedAt, state, folder } = run
  const started = startedAt === null ? NOT_RECORDED : <Time at={startedAt} />
  const openId = state.kind === 'open' ? runId : null
  return (
    <tr {...(openId === null ? { className: 'text-fg-subtle' } : OPENABLE_ROW)}>
      <td data-column="started" className={cn(SHORT_CELL, 'pl-[18px] tabular-nums')}>
        {openId !== null ? (
          <Link
            to="/runs/$runId"
            params={{ runId: openId }}
            title={openId}
            className="text-fg no-underline"
          >
            {started}
          </Link>
        ) : (
          <span title={runId ?? folder}>{started}</span>
        )}
      </td>
      <td data-column="benchmark" className={CELL}>
        <div
          className="max-w-[220px] truncate in-data-resized:max-w-none"
          title={run.benchmark ?? undefined}
        >
          {run.benchmark ?? <Missing />}
        </div>
      </td>
      <td data-column="app" className={CELL}>
        <AppName app={run.app} />
      </td>
      <td data-column="version" className={cn(SHORT_CELL, 'font-mono text-[12px]')}>
        {run.kovoVersion ?? <Missing />}
      </td>
      <td data-column="result" className={cn(CELL, '[overflow-wrap:anywhere]')}>
        <Result run={run} />
        <PlantedFlaw found={run.plantedFlawFound ?? null} />
      </td>
      <td data-column="cost" className={cn(SHORT_CELL, 'text-right tabular-nums')}>
        {run.costUsd === null ? <Missing /> : fmtUsd(run.costUsd)}
      </td>
      <td className={ONE_LINE_CELL}>{run.from ?? <Missing />}</td>
    </tr>
  )
}

export function AppName({ app }: { app: string | null }) {
  const { name, variant } = splitCaseVariant(app)
  if (name === null) return <Missing />
  return (
    <div
      className="flex max-w-[280px] items-center gap-1 in-data-resized:max-w-none"
      title={app ?? undefined}
    >
      <span className="min-w-0 truncate">
        {name}
        {variant !== null && ' '}
      </span>
      {variant !== null && (
        <Badge variant={variant === 'vulnerable' ? 'accent' : 'neutral'} className="shrink-0">
          {variant}
        </Badge>
      )}
    </div>
  )
}

/** The verdict of the benchmark's own report; nothing when it is not recorded. */
export function PlantedFlaw({ found }: { found: boolean | null }) {
  if (found === null) return null
  return (
    <>
      {' '}
      <Badge variant={found ? 'ok' : 'warn'}>
        {found ? 'planted flaw found' : 'planted flaw missed'}
      </Badge>
    </>
  )
}

function Result({ run }: { run: RunRow }) {
  const { state, folder } = run
  const text = resultText(run)
  switch (state.kind) {
    case 'open':
      return text === NOT_RECORDED ? <Missing /> : text
    case 'older_format':
      return `${text} (${folder})`
    case 'damaged':
      return <span className="text-warn-text">{`${text}: ${state.reason} (${folder})`}</span>
    case 'not_copied':
      return <span className="text-warn-text">{`${text}: ${state.reason}`}</span>
  }
}
