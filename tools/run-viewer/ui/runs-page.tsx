/** The runs list: one line per run, newest first, filtered by app, benchmark, result and date. */
import { Link } from '@tanstack/react-router'
import { useMemo } from 'react'
import type { ReactNode } from 'react'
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
  filterRuns,
  NOT_RECORDED,
  resultText,
  type RunFilters,
  type RunRow,
  type RunsList,
  splitCaseVariant,
} from '../shared.ts'
import { useJson } from './use-json.ts'

const REFRESH_MS = 10_000
const CELL = 'border-b border-line px-2.5 py-1.5 align-top'
/** A short value that stays on one line. */
const SHORT_CELL = `${CELL} whitespace-nowrap shrink-0`
const COLUMNS = [
  ['Started', SHORT_CELL],
  ['Benchmark', CELL],
  ['App', CELL],
  ['Version', SHORT_CELL],
  ['Result', CELL],
  ['Cost', `${SHORT_CELL} text-right`],
  ['From', SHORT_CELL],
] as const
const FIELD = 'h-[26px] rounded-control border border-line-2 bg-raise px-2 text-[12.5px] text-fg'

export function RunsPage({
  filters,
  onFilter,
}: {
  filters: RunFilters
  onFilter: (change: RunFilters) => void
}) {
  const state = useJson<RunsList>('/api/runs', REFRESH_MS)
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
          <LoadedRuns list={state.data} filters={filters} onFilter={onFilter} />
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

function LoadedRuns({
  list,
  filters,
  onFilter,
}: {
  list: RunsList
  filters: RunFilters
  onFilter: (change: RunFilters) => void
}) {
  const shown = useMemo(() => filterRuns(list.runs, filters), [list, filters])
  const valuesOf = (of: (run: RunRow) => string | null) =>
    [...new Set(list.runs.map(run => of(run) ?? NOT_RECORDED))].sort()
  const pick = (name: 'app' | 'benchmark' | 'result', label: string, values: string[]) => (
    <Field label={label}>
      <select
        className={FIELD}
        value={filters[name] ?? ''}
        onChange={event => onFilter({ [name]: event.target.value || undefined })}
      >
        <option value="">All</option>
        {/* A shared link may name a value no run here has. */}
        {[...new Set([...values, ...(filters[name] ? [filters[name]] : [])])].map(value => (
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
  const isFiltered = Object.values(filters).some(Boolean)
  return (
    <>
      {list.diskReserve?.diskReserveReached && <DiskReserveNotice reserve={list.diskReserve} />}
      {list.problems.map(problem => (
        <Notice key={problem}>{problem}</Notice>
      ))}
      <div className="flex flex-none flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-[18px] py-2">
        {pick(
          'app',
          'App',
          valuesOf(run => run.app),
        )}
        {pick(
          'benchmark',
          'Benchmark',
          valuesOf(run => run.benchmark),
        )}
        {pick('result', 'Result', valuesOf(resultText))}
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
        <span role="status" className="ml-auto text-[12.5px] text-fg-subtle">
          {isFiltered
            ? `${fmtN(shown.length)} of ${plural(list.runs.length, 'run')}`
            : plural(list.runs.length, 'run')}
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
      <div className="min-h-0 flex-1 overflow-auto">
        <RunsTable runs={shown} />
        {shown.length === 0 && (
          <p className="m-0 px-[18px] py-4 text-[12.5px] text-fg-subtle">
            {isFiltered ? 'No run matches these filters.' : 'No runs in these folders yet.'}
          </p>
        )}
      </div>
    </>
  )
}

export function RunsTable({ runs }: { runs: readonly RunRow[] }) {
  return (
    <table className="w-full min-w-[880px] border-separate border-spacing-0 text-left text-[12.5px]">
      <thead className="sticky top-0 bg-panel text-fg-subtle">
        <tr>
          {COLUMNS.map(([name, cell]) => (
            <th key={name} scope="col" className={cn(cell, 'font-medium first:pl-[18px]')}>
              {name}
            </th>
          ))}
        </tr>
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

function Row({ run }: { run: RunRow }) {
  const { runId, startedAt, state, folder } = run
  const started = startedAt === null ? NOT_RECORDED : <Time at={startedAt} />
  return (
    <tr className={cn(state.kind === 'open' ? 'hover:bg-hover' : 'text-fg-subtle')}>
      <td className={cn(SHORT_CELL, 'pl-[18px] tabular-nums')}>
        {state.kind === 'open' && runId !== null ? (
          <Link
            to="/runs/$runId"
            params={{ runId }}
            title={runId}
            className="text-accent-text no-underline hover:underline"
          >
            {started}
          </Link>
        ) : (
          <span title={runId ?? folder}>{started}</span>
        )}
      </td>
      <td className={CELL}>
        <div className="max-w-[220px] truncate" title={run.benchmark ?? undefined}>
          {run.benchmark ?? <Missing />}
        </div>
      </td>
      <td className={CELL}>
        <AppName app={run.app} />
      </td>
      <td className={cn(SHORT_CELL, 'font-mono text-[12px]')}>{run.kovoVersion ?? <Missing />}</td>
      <td className={cn(CELL, '[overflow-wrap:anywhere]')}>
        <Result run={run} />
        <PlantedFlaw found={run.plantedFlawFound ?? null} />
      </td>
      <td className={cn(SHORT_CELL, 'text-right tabular-nums')}>
        {run.costUsd === null ? <Missing /> : fmtUsd(run.costUsd)}
      </td>
      <td className={SHORT_CELL}>{run.from ?? <Missing />}</td>
    </tr>
  )
}

export function AppName({ app }: { app: string | null }) {
  const { name, variant } = splitCaseVariant(app)
  if (name === null) return <Missing />
  return (
    <div className="flex max-w-[280px] items-center gap-1" title={app ?? undefined}>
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
