import './zod-without-eval.ts'
import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  redirect,
  RouterProvider,
} from '@tanstack/react-router'
import { StrictMode, useCallback } from 'react'
import { createRoot } from 'react-dom/client'
import { FILTER_NAMES, type RunsSearch, withFilters } from '../shared.ts'
import { CopyPromptPage } from './copy-prompt-button.tsx'
import { RunPage, WithRun, type RunSearch } from './run-page.tsx'
import { RunsPage } from './runs-page.tsx'
import { noteAsked } from './use-runs-list.ts'
import './viewer.css'

const root = createRootRoute({ component: Outlet })

const textOf = (search: Record<string, unknown>, name: string) => {
  const value = search[name]
  // A link's `?app=123` is parsed as a number.
  return typeof value === 'string' || typeof value === 'number' ? { [name]: String(value) } : {}
}

const runsSearchOf = (search: Record<string, unknown>): RunsSearch => {
  const page = Number(search.page)
  return Object.assign(
    Number.isSafeInteger(page) && page > 1 ? { page } : {},
    ...FILTER_NAMES.map(name => textOf(search, name)),
  )
}

const runsRoute = createRoute({
  getParentRoute: () => root,
  path: '/',
  validateSearch: runsSearchOf,
  component: function Runs() {
    const shown = runsRoute.useSearch()
    const navigate = runsRoute.useNavigate()
    return (
      <RunsPage
        search={shown}
        onFilter={change =>
          void navigate({
            search: (previous: RunsSearch) => withFilters(previous, change),
            replace: true,
          })
        }
        onPage={(page, { replace }) =>
          void navigate({
            search: (previous: RunsSearch) => ({ ...previous, page: page > 1 ? page : undefined }),
            replace,
          })
        }
      />
    )
  },
})

const runRoute = createRoute({
  getParentRoute: () => root,
  path: '/runs/$runId',
  validateSearch: ({
    open,
    agent,
    turn,
    part,
    step,
    view,
    file,
    flaw,
  }: Record<string, unknown>): RunSearch => ({
    ...(typeof open === 'string' ? { open } : {}),
    ...(typeof agent === 'string' ? { agent } : {}),
    ...(typeof turn === 'number' && Number.isSafeInteger(turn) && turn > 0 ? { turn } : {}),
    ...(typeof part === 'string' ? { part } : {}),
    ...(typeof step === 'string' ? { step } : {}),
    ...(view === 'files' || view === 'known' ? { view } : {}),
    ...(typeof flaw === 'string' ? { flaw } : {}),
    ...(typeof file === 'string' ? { file } : {}),
  }),
  component: function Run() {
    const { runId } = runRoute.useParams()
    return <Outlet key={runId} />
  },
})

const timelineRoute = createRoute({
  getParentRoute: () => runRoute,
  path: '/',
  component: function Timeline() {
    const { runId } = runRoute.useParams()
    const search = runRoute.useSearch()
    const navigate = runRoute.useNavigate()
    // Always in place: the browser's Back leaves the run, however many panels were opened.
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
    return (
      <WithRun runId={runId}>
        {run => (
          <CopyPromptPage run={run} agentId={search.agent ?? null}>
            <RunPage run={run} search={search} onSearch={update} />
          </CopyPromptPage>
        )}
      </WithRun>
    )
  },
})

/** The address a step had as a page of its own: the timeline, with the step in the side panel. */
const stepRoute = createRoute({
  getParentRoute: () => runRoute,
  path: '/steps/$stepId',
  beforeLoad: ({ params: { runId, stepId }, search }) => {
    throw redirect({
      to: '/runs/$runId',
      params: { runId },
      search: { ...search, step: stepId, view: undefined },
      replace: true,
    })
  },
})

const router = createRouter({
  routeTree: root.addChildren([runsRoute, runRoute.addChildren([timelineRoute, stepRoute])]),
})
router.subscribe('onBeforeNavigate', ({ toLocation: { pathname, search } }) => {
  if (pathname === '/') noteAsked(runsSearchOf(search))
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
