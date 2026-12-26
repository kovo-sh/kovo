import './zod-without-eval.ts'
import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from '@tanstack/react-router'
import { StrictMode, useCallback, useState } from 'react'
import { createRoot } from 'react-dom/client'
import type { RunFilters } from '../shared.ts'
import { RunPage, StepPage, WithRun, type RunSearch } from './run-page.tsx'
import { RunsPage } from './runs-page.tsx'
import './viewer.css'

const root = createRootRoute({ component: Outlet })

const textOf = (search: Record<string, unknown>, name: string) => {
  const value = search[name]
  // A link's `?app=123` is parsed as a number.
  return typeof value === 'string' || typeof value === 'number' ? { [name]: String(value) } : {}
}

const runsRoute = createRoute({
  getParentRoute: () => root,
  path: '/',
  validateSearch: (search: Record<string, unknown>): RunFilters =>
    Object.assign(
      {},
      ...['app', 'benchmark', 'result', 'since', 'until'].map(name => textOf(search, name)),
    ),
  component: function Runs() {
    const filters = runsRoute.useSearch()
    const navigate = runsRoute.useNavigate()
    return (
      <RunsPage
        filters={filters}
        onFilter={change =>
          void navigate({
            search: (previous: RunFilters) => ({ ...previous, ...change }),
            replace: true,
          })
        }
      />
    )
  },
})

/** The step page is a child route, so it keeps the view in its URL and Back restores it. */
const runRoute = createRoute({
  getParentRoute: () => root,
  path: '/runs/$runId',
  validateSearch: ({ open, agent, turn, view, file }: Record<string, unknown>): RunSearch => ({
    ...(typeof open === 'string' ? { open } : {}),
    ...(typeof agent === 'string' ? { agent } : {}),
    ...(typeof turn === 'number' && Number.isSafeInteger(turn) && turn > 0 ? { turn } : {}),
    ...(view === 'files' ? { view } : {}),
    ...(typeof file === 'string' ? { file } : {}),
  }),
  component: function Run() {
    const { runId } = runRoute.useParams()
    return <Outlet key={runId} />
  },
})

/** Where the keyboard was in each run's timeline, for coming back from a step page. */
const lastActive = new Map<string, string>()

const timelineRoute = createRoute({
  getParentRoute: () => runRoute,
  path: '/',
  component: function Timeline() {
    const { runId } = runRoute.useParams()
    const search = runRoute.useSearch()
    const navigate = runRoute.useNavigate()
    const [activeId, setActiveId] = useState(lastActive.get(runId) ?? null)
    const activate = useCallback(
      (id: string) => {
        lastActive.set(runId, id)
        setActiveId(id)
      },
      [runId],
    )
    const update = useCallback(
      (change: RunSearch) =>
        navigate({
          to: '/runs/$runId',
          params: { runId },
          search: (previous: RunSearch) => ({ ...previous, ...change }),
          replace: true,
          resetScroll: false,
        }),
      [navigate, runId],
    )
    const openStep = useCallback(
      (stepId: string, change: RunSearch) =>
        navigate({
          to: '/runs/$runId/steps/$stepId',
          params: { runId, stepId },
          search: (previous: RunSearch) => ({ ...previous, ...change }),
        }),
      [navigate, runId],
    )
    return (
      <WithRun runId={runId}>
        {run => (
          <RunPage
            run={run}
            search={search}
            activeId={activeId}
            onActivate={activate}
            onSearch={update}
            onOpenStep={openStep}
          />
        )}
      </WithRun>
    )
  },
})

const stepRoute = createRoute({
  getParentRoute: () => runRoute,
  path: '/steps/$stepId',
  component: function Step() {
    const { runId, stepId } = stepRoute.useParams()
    const search = runRoute.useSearch()
    return (
      <WithRun runId={runId}>
        {run => <StepPage key={stepId} run={run} stepId={stepId} search={search} />}
      </WithRun>
    )
  },
})

const router = createRouter({
  routeTree: root.addChildren([runsRoute, runRoute.addChildren([timelineRoute, stepRoute])]),
})

const dark = matchMedia('(prefers-color-scheme: dark)')
const applyTheme = () => {
  document.documentElement.dataset.theme = dark.matches ? 'dark' : 'light'
}
applyTheme()
dark.addEventListener('change', applyTheme)

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
)
