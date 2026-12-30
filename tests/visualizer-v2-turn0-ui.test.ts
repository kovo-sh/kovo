/** Run timeline page: what the rows and step pages say, keyboard moves, the URL's open rows and live refresh (<5s). */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import { watchRunEvents } from '../tools/run-viewer/ui/run-timeline/feed.ts'
import {
  barOf,
  durationOf,
  fmtSpan,
  hasRunningRow,
  keyAction,
  parseOpen,
  serializeOpen,
  timeAxis,
  timelineRows,
  withRowOpen,
} from '../tools/run-viewer/ui/run-timeline/model.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  StepAttempt,
} from '../src/server/observability/run-timeline-tracer.ts'

// Node strips types but does not compile JSX.
registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith('.tsx')) return nextLoad(url, context)
    const { outputText } = ts.transpileModule(readFileSync(fileURLToPath(url), 'utf8'), {
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
      },
    })
    return { format: 'module', source: outputText, shortCircuit: true }
  },
})
const { TimelineTable } = await import('../tools/run-viewer/ui/run-timeline/timeline-table.tsx')
const { StepDetailView } = await import('../tools/run-viewer/ui/run-timeline/step-detail.tsx')

const ORIGIN = 'https://app-a.example'
const START = 1_000_000

type StepKey = ConstructorParameters<typeof StepAttempt>[2]

/** Records through the real tracer, on a hand-moved clock. */
function recorder() {
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  let now = START
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail: structuredClone(detail) }),
  }
  const attempt = <S extends StepKey>(step: S) => new StepAttempt(sink, 'run-1', step, clock)
  const login = (on: StepAttempt<'persona_auth'>, handle: string, ms: number, error?: Error) => {
    const detail = () => ({
      kind: 'persona_login' as const,
      handle,
      adapter: 'json',
      signInOrigin: ORIGIN,
      refreshIntervalSec: null,
      requests: {
        kind: 'recorded' as const,
        requests: [
          {
            ...{ method: 'POST', path: '/login', purpose: 'sign_in' as const },
            ...{ status: error ? 401 : 200, durationMs: ms },
          },
          ...(error
            ? []
            : [
                {
                  ...{ method: 'GET', path: '/api/me', purpose: 'token_baseline' as const },
                  ...{ status: 401, durationMs: 3 },
                },
                {
                  ...{ method: 'GET', path: '/api/me', purpose: 'token_replay' as const },
                  ...{ status: 200, durationMs: 4 },
                },
              ]),
        ],
      },
    })
    const run = () => {
      now += ms
      if (error) throw error
    }
    const call = { atom: { kind: 'persona_login' as const, handle }, run, scrub: String }
    try {
      on.trace({ ...call, succeeded: detail, failed: detail })
    } catch (thrown) {
      assert.equal(thrown, error)
    }
  }
  const hang = (on: StepAttempt<'persona_auth'>, handle: string) =>
    void on.trace({
      atom: { kind: 'persona_login', handle },
      run: () => new Promise<void>(() => {}),
      succeeded: () => assert.fail('never settles'),
      failed: () => null,
      scrub: String,
    })
  return { events, attempt, login, hang, advance: (ms: number) => void (now += ms) }
}

const rejected = () =>
  Object.assign(new Error('The sign-in was rejected.'), { code: 'LOGIN_REJECTED' })

function failedSignIn() {
  const rec = recorder()
  const auth = rec.attempt('persona_auth')
  rec.login(auth, 'user_a', 213)
  rec.login(auth, 'user_b', 190, rejected())
  return rec.events
}

const phasesOf = (events: Parameters<typeof buildRunTimeline>[0], executing = false) =>
  buildRunTimeline(events, executing).phases
const ALL = new Set(['turn0', 'persona_auth', 'surface_map', 'code_graph', 'root_brief'])
const says = (phases: ReturnType<typeof phasesOf>, open: ReadonlySet<string>) =>
  timelineRows(phases, open).map(row => `${row.level} ${row.name}: ${row.status.label}`)

const ignore = () => {}
const table = (phases: ReturnType<typeof phasesOf>, open: ReadonlySet<string>) =>
  renderToStaticMarkup(
    createElement(TimelineTable, {
      timeline: { phases },
      open,
      now: START,
      activeId: null,
      panelRowId: null,
      panelTurn: null,
      isStepOpen: false,
      isPanelOpen: false,
      stepHref: stepId => `/step/${stepId}`,
      onActivate: ignore,
      onOpenChange: ignore,
      onOpenStep: ignore,
      onOpenChat: ignore,
    }),
  )

function stepPage(events: Parameters<typeof buildRunTimeline>[0], name: string, executing = false) {
  const row = timelineRows(phasesOf(events, executing), ALL).find(r => r.name === name)
  assert.ok(row?.action.kind === 'open_step', `no step row named ${name}`)
  const page = buildTimelineStepPage(events, executing, row.action.stepId)
  assert.ok(page)
  return renderToStaticMarkup(
    createElement(StepDetailView, { page, now: START, renderFile: () => null }),
  )
}

test('the first view is three collapsed rows, and phases without records claim nothing', () => {
  const phases = phasesOf(failedSignIn())
  assert.deepEqual(says(phases, parseOpen(undefined)), [
    '1 Turn-0: some steps failed',
    '1 Continuous loop: not recorded for this run',
    '1 Tier 2 policy reviewer: not recorded for this run',
  ])
  const html = table(phases, parseOpen(undefined))
  assert.equal(html.match(/data-row=/g)?.length, 3)
  assert.equal(html.match(/aria-expanded="false"/g)?.length, 2)
  assert.equal(html.includes('aria-expanded="true"'), false)
  assert.equal(html.match(/data-bar=/g)?.length, 1, 'only Turn-0 has a time')
})

test('open rows show every sign-in, its failure, and the steps the run never reached', () => {
  const phases = phasesOf(failedSignIn())
  assert.deepEqual(says(phases, ALL).slice(0, 5), [
    '1 Turn-0: some steps failed',
    '2 Run persona auth preflight: some steps failed',
    '3 user_a login: ok',
    '3 user_b login: failed',
    "2 Map the target's surface: not reached: a sign-in failed",
  ])
  const html = table(phases, ALL)
  assert.equal(html.includes('<button'), false, 'only an agent’s status is a button')
  assert.ok(html.includes('213 ms') && html.includes('190 ms') && html.includes('403 ms'))
})

test('bars share one axis that opening a row does not change', () => {
  const phases = phasesOf(failedSignIn())
  const axis = timeAxis(phases, START)
  assert.deepEqual(axis, { from: START, to: START + 403 })
  const [turn0, , first, second] = timelineRows(phases, ALL).map(row => {
    assert.ok(row.time.kind === 'recorded' || row.level < 3)
    return row.time.kind === 'recorded' ? barOf(row.time, axis!, START) : null
  })
  assert.deepEqual(turn0, { left: 0, width: 100 })
  assert.equal(first?.left, 0)
  assert.equal(second?.left, first?.width)
  assert.equal(Math.round(second!.left + second!.width), 100)
})

test('arrow keys walk and fold the tree; Enter opens a step', () => {
  const phases = phasesOf(failedSignIn())
  let open: ReadonlySet<string> = parseOpen(undefined)
  let active = 'turn0'
  let opened: string | null = null
  const press = (key: string) => {
    const action = keyAction(timelineRows(phases, open), active, key)
    if (action?.kind === 'focus') active = action.id
    else if (action?.kind === 'set_open') open = withRowOpen(open, action.id, action.open)
    else if (action?.kind === 'open_step') opened = action.stepId
    return action?.kind ?? null
  }
  assert.equal(press('ArrowUp'), null)
  assert.equal(press('ArrowRight'), 'set_open')
  assert.equal(press('ArrowRight'), 'focus')
  assert.equal(active, 'persona_auth')
  assert.equal(press('Enter'), 'set_open')
  press('ArrowDown')
  press('ArrowDown')
  assert.equal(press('Enter'), 'open_step')
  assert.equal(opened, active)
  press('ArrowLeft')
  assert.equal(active, 'persona_auth')
  press('ArrowLeft')
  assert.deepEqual([...open], ['turn0'])
  press('End')
  assert.equal(active, 'post_loop_review')
  assert.equal(press('ArrowDown'), null)
  assert.equal(press('ArrowRight'), 'set_open')
  press('ArrowRight')
  assert.equal(active, 'choose_leads')
  assert.equal(press('ArrowRight'), null, 'a step without records has nothing to open')
  assert.equal(press('a'), null)
})

test('open rows survive a round trip through the URL', () => {
  const open = withRowOpen(withRowOpen(parseOpen(undefined), 'turn0', true), 'persona_auth', true)
  const value = serializeOpen(open)
  assert.equal(value, 'persona_auth.turn0')
  assert.deepEqual(parseOpen(value), new Set(['turn0', 'persona_auth']))
  const closed = withRowOpen(withRowOpen(open, 'turn0', false), 'persona_auth', false)
  assert.equal(serializeOpen(closed), undefined)
  // A phase closed over an open step stays closed, and reopening it shows the step still open.
  const phases = phasesOf(failedSignIn())
  assert.equal(timelineRows(phases, parseOpen('persona_auth')).length, 3)
})

test('a failed sign-in page shows the request, its status and the error', () => {
  const html = stepPage(failedSignIn(), 'user_b login')
  for (const text of ['/login', 'POST', '401', ORIGIN, 'LOGIN_REJECTED', 'was rejected'])
    assert.ok(html.includes(text), text)
  assert.equal(stepPage(failedSignIn(), 'user_a login').includes('role="alert"'), false)
})

test('a sign-in page says why each request ran and which refusals are expected', () => {
  const html = stepPage(failedSignIn(), 'user_a login')
  const cells = [...html.matchAll(/<t[hd](?: [^>]*)?>([^<]*)</g)].map(match => match[1])
  assert.deepEqual(cells, [
    ...['Method', 'Path', 'Purpose', 'Status', 'Time'],
    ...['POST', '/login', 'Sign in', '200', '213 ms'],
    ...['GET', '/api/me', 'Baseline without the new token (401 or login redirect expected)'],
    ...['401', '3 ms'],
    ...['GET', '/api/me', 'Check the new token', '200', '4 ms'],
  ])
})

test('a failed code graph marks its parents while later steps still show', () => {
  const rec = recorder()
  const boom = new Error('The parser stopped.')
  const graph = rec.attempt('code_graph')
  assert.throws(() =>
    graph.trace({
      atom: { kind: 'repo_files_parsed' },
      run: () => {
        throw boom
      },
      succeeded: () => assert.fail('it threw'),
      failed: () => null,
      scrub: String,
    }),
  )
  const brief = '# Brief\n<app-a> & every line of it'
  rec.attempt('root_brief').trace({
    atom: { kind: 'brief_rendered' },
    run: () => brief,
    succeeded: text => ({ kind: 'brief_rendered', text }),
    failed: () => null,
    scrub: String,
  })
  const rows = says(phasesOf(rec.events), ALL)
  assert.ok(rows.includes('1 Turn-0: some steps failed'))
  assert.ok(rows.includes('2 Build the tree-sitter code graph: some steps failed'))
  assert.ok(rows.includes('3 render the brief: ok'))
  assert.ok(stepPage(rec.events, 'parse the repository files').includes('The parser stopped.'))
  const page = stepPage(rec.events, 'render the brief')
  assert.ok(
    page.includes('# Brief\n&lt;app-a&gt; &amp; every line of it'),
    'the full text, escaped',
  )
})

test('surface-mapping pages show counts, warnings, early stops and why a step was skipped', () => {
  const rec = recorder()
  const map = rec.attempt('surface_map')
  const asIs = { run: ignore, failed: () => null, scrub: String }
  map.trace({
    ...asIs,
    atom: { kind: 'subdomains_found' },
    succeeded: () => ({
      kind: 'subdomains_found',
      result: { kind: 'skipped', reason: 'not_public_target' },
    }),
  })
  map.trace({
    ...asIs,
    atom: { kind: 'served_specs_checked' },
    succeeded: () => ({
      kind: 'served_specs_checked',
      result: {
        kind: 'ran',
        originCount: 2,
        requestCount: 1234,
        transportErrorCount: 0,
        specCount: 1,
        endpointCount: 5,
        parameterCount: 6,
        stops: [{ origin: ORIGIN, reason: 'circuit_open' }],
        warnings: ['a spec was too large'],
      },
    }),
  })
  const unreachable = () => ({
    kind: 'origin_probed' as const,
    origin: ORIGIN,
    requests: [{ method: 'GET', path: '/', status: null, durationMs: 5_000 }],
    result: { kind: 'unreachable' as const, reason: 'transport_error' },
  })
  assert.throws(() =>
    map.trace({
      atom: { kind: 'origin_probed', origin: ORIGIN },
      run: () => {
        throw new Error('no answer')
      },
      succeeded: unreachable,
      failed: unreachable,
      scrub: String,
    }),
  )
  assert.ok(stepPage(rec.events, 'find subdomains').includes('Not run: the target is not public.'))
  const served = stepPage(rec.events, 'look for API specs the target serves')
  for (const text of ['1,234', ORIGIN, 'circuit breaker open', 'a spec was too large'])
    assert.ok(served.includes(text), text)
  const probe = stepPage(rec.events, `probe ${ORIGIN}`)
  for (const text of ['unreachable: transport_error', 'no response', '5.0 s', 'no answer'])
    assert.ok(probe.includes(text), text)
  assert.equal(probe.includes('Purpose'), false, 'a probe records no purpose')
})

test('an older run says so and shows no time, bar or success', () => {
  const phases = phasesOf([])
  assert.equal(timeAxis(phases, START), null)
  const rows = timelineRows(phases, ALL)
  assert.equal(rows.length, 9)
  for (const row of rows) {
    assert.equal(row.status.label, 'not recorded for this run')
    assert.equal(durationOf(row.time, START), null)
  }
  const html = table(phases, ALL)
  assert.equal(html.includes('data-bar='), false)
  assert.equal(html.includes('>ok<'), false)
})

test('an unfinished step runs while the run does, then reads "did not finish" without a duration', () => {
  const rec = recorder()
  const auth = rec.attempt('persona_auth')
  rec.login(auth, 'user_a', 100)
  rec.hang(auth, 'user_b')
  const later = START + 5_100

  const live = phasesOf(rec.events, true)
  assert.equal(hasRunningRow(live), true)
  assert.ok(says(live, ALL).includes('3 user_b login: running'))
  assert.deepEqual(timeAxis(live, later), { from: START, to: later })
  const liveRow = timelineRows(live, ALL).find(row => row.name === 'user_b login')!
  assert.equal(durationOf(liveRow.time, later), 5_000)

  const stopped = phasesOf(rec.events)
  assert.equal(hasRunningRow(stopped), false)
  const row = timelineRows(stopped, ALL).find(r => r.name === 'user_b login')!
  assert.deepEqual(row.status, { tone: 'failed', label: 'did not finish' })
  assert.equal(durationOf(row.time, later), null)
  assert.equal(durationOf(timelineRows(stopped, ALL)[0]!.time, later), null)
  assert.deepEqual(timeAxis(stopped, later), { from: START, to: START + 100 })
  assert.ok(stepPage(rec.events, 'user_b login').includes('did not finish'))
})

test('a resumed run numbers its attempts', () => {
  const rec = recorder()
  rec.login(rec.attempt('persona_auth'), 'user_a', 10, rejected())
  rec.advance(50)
  rec.login(rec.attempt('persona_auth'), 'user_a', 10)
  const rows = says(phasesOf(rec.events), ALL)
  assert.ok(rows.includes('3 user_a login (attempt 1): failed'))
  assert.ok(rows.includes('3 user_a login (attempt 2): ok'))
})

test('new run events trigger a refresh, and a dropped stream resumes after the last one seen', () => {
  type Stream = ReturnType<Parameters<typeof watchRunEvents>[0]['openStream']>
  const urls: string[] = []
  const streams: (Stream & { readyState: number })[] = []
  const timers: (() => void)[] = []
  let refreshes = 0
  let closed = 0
  const watch = watchRunEvents({
    runId: 'run-1',
    since: 7,
    openStream: url => {
      urls.push(url)
      const stream = {
        readyState: 1,
        close: () => void (closed += 1),
        onopen: null,
        onerror: null,
        onmessage: null,
      }
      streams.push(stream)
      return stream
    },
    timers: {
      setTimeout: fn => {
        timers.push(fn)
        return setTimeout(ignore, 0)
      },
      clearTimeout,
    },
    onRecorded: () => void (refreshes += 1),
  })
  const deliver = (id: number) =>
    streams
      .at(-1)!
      .onmessage!.call(
        null as unknown as EventSource,
        new MessageEvent('message', { lastEventId: String(id) }),
      )
  const drop = () =>
    streams.at(-1)!.onerror!.call(null as unknown as EventSource, new Event('error'))
  deliver(7)
  assert.equal(refreshes, 0, 'already covered by the loaded page')
  deliver(8)
  deliver(8)
  assert.equal(refreshes, 1)
  drop()
  assert.equal(timers.length, 0, 'the browser is still retrying')
  streams.at(-1)!.readyState = 2
  drop()
  timers.shift()!()
  assert.deepEqual(urls, ['/api/runs/run-1/events?since=7', '/api/runs/run-1/events?since=8'])
  deliver(9)
  assert.equal(refreshes, 2)
  watch.dispose()
  assert.equal(closed, 1)
})

test('durations read naturally at every size', () => {
  assert.deepEqual([0, 212.6, 999.7, 4_900, 59_960, 125_000, 7_260_000].map(fmtSpan), [
    '0 ms',
    '213 ms',
    '1.0 s',
    '4.9 s',
    '1 min 0 s',
    '2 min 5 s',
    '2 h 1 min',
  ])
})
