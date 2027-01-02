/** Run timeline, Turn-0: what the tracer records, what the reader claims, and who may read it (no network, <5s). */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import {
  runTimelineResponse,
  type RunTimelineQuery,
} from '../src/server/api/routes/run-timeline.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { hideSecrets, type HiddenText } from '../src/server/core/redact/hidden-text.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  RUN_TIMELINE_EVENT_KINDS,
  StepAttempt,
  type RunTimelineEvent,
} from '../src/server/observability/run-timeline-tracer.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app-a.example'
const PASSWORD = 'planted-Passw0rd-7f3a91'
const COOKIE = 'planted-cookie-value-51c2d8e0'
const TOKEN = 'planted-session-token-9b77aa10'

/** A real store and auth manager; only the target's sign-in endpoint is stubbed. */
function runWithPersonas(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-timeline-'))
  const store = new Store(dir)
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'app-a',
    seeds: [ORIGIN],
  })
  const base = { projectId, roleLabel: 'Member', originAllowlist: [ORIGIN], canaryMarkers: [] }
  const login = (handle: string) =>
    createProjectPersona(store, {
      ...base,
      requestId: randomUUID(),
      handle,
      authKind: 'login',
      loginConfig: {
        adapter: 'json',
        email: `${handle}@app-a.example`,
        loginUrl: `${ORIGIN}/login`,
        verifyPath: '/api/me',
      },
      secret: PASSWORD,
    }).id
  const personaIds = [
    login('user_a'),
    login('user_b'),
    createProjectPersona(store, {
      ...base,
      requestId: randomUUID(),
      handle: 'user_c',
      authKind: 'cookie',
      secret: `sid=${COOKIE}`,
    }).id,
  ]
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'timeline',
    capabilityTier: 2,
    approvedPersonaIds: personaIds,
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  let rejected: string | null = null
  const manager = new PersonaAuthManager({
    resolveHost: async () => ['93.184.216.34'],
    killSwitch: new GlobalKillSwitch(),
    fetchImpl: async (_input, init) => {
      if (!init?.body) {
        const signedIn = new Headers(init?.headers).get('authorization') === `Bearer ${TOKEN}`
        return Response.json({ ok: signedIn }, { status: signedIn ? 200 : 401 })
      }
      const { email } = JSON.parse(String(init?.body)) as { email: string }
      return email.startsWith(`${rejected}@`)
        ? Response.json({ error: `wrong password ${PASSWORD}` }, { status: 401 })
        : Response.json({ access_token: TOKEN })
    },
  })
  t.after(() => {
    manager.stopAll()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const signIn = (reject: string | null) => {
    rejected = reject
    return manager.startRunRefreshers(store, runId, projectId, personaIds)
  }
  const events = () => store.eventsOfKinds(runId, RUN_TIMELINE_EVENT_KINDS)
  return { store, runId, signIn, events }
}

function turn0(events: readonly RunTimelineEvent[], executing = false) {
  const timeline = buildRunTimeline(events, executing)
  const [phase, ...later] = timeline.phases
  assert.ok(phase?.kind === 'built')
  assert.deepEqual(
    later.map(row => row.kind),
    ['loop', 'post_loop'],
  )
  const step = (key: string) => phase.steps.find(row => row.key === key)!
  return { timeline, phase, step }
}

type Hide = (text: string) => HiddenText
const plain: Hide = text => hideSecrets(text, [])
const without =
  (value: string): Hide =>
  text =>
    hideSecrets(text, [{ value, placeholder: '[redacted]' }])

/** An in-memory sink with a hand-moved clock. */
function memoryAttempts() {
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  let now = 1_000
  let broken = false
  const sink = {
    event(_runId: string, kind: string, _message: string, detail: Record<string, unknown>) {
      if (broken) throw new Error('database is locked')
      events.push({ kind, detail: structuredClone(detail) })
    },
  }
  const clock = { wallNow: () => now, monotonicNow: () => now }
  return {
    events,
    open: (hide: Hide = plain) => new StepAttempt(sink, 'run-1', 'persona_auth', hide, clock),
    openSurfaceMap: (hide: Hide = plain) =>
      new StepAttempt(sink, 'run-1', 'surface_map', hide, clock),
    advance: (ms: number) => void (now += ms),
    breakSink: (value: boolean) => void (broken = value),
  }
}

const loginCall = <T>(handle: string, run: () => T) => ({
  atom: { kind: 'persona_login' as const, handle },
  run,
  succeeded: () => ({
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
          ...{ status: 200, durationMs: 12 },
        },
      ],
    },
  }),
  failed: () => null,
})

test('a passing sign-in records every persona and login; steps with no record are not claimed as successful', async t => {
  const { signIn, events } = runWithPersonas(t)
  await signIn(null)
  const { timeline, phase, step } = turn0(events())
  assert.equal(timeline.unreadableRecords, 0)
  assert.equal(timeline.lostWrites, 0)

  const auth = step('persona_auth')
  assert.ok(auth.state.kind === 'recorded')
  assert.equal(auth.state.outcome, 'succeeded')
  assert.deepEqual(auth.steps.map(row => row.name).sort(), [
    'load configured test personas',
    'user_a login',
    'user_b login',
  ])
  const load = auth.steps.find(row => row.kind === 'personas_loaded')!
  assert.deepEqual(buildTimelineStepPage(events(), false, load.stepId)?.detail, {
    kind: 'personas_loaded',
    personas: [
      { handle: 'user_a', authKind: 'login', signsIn: true },
      { handle: 'user_b', authKind: 'login', signsIn: true },
      { handle: 'user_c', authKind: 'cookie', signsIn: false },
    ],
  })
  assert.equal(step('workspace').state.kind, 'not_recorded')
  assert.ok(phase.state.kind === 'recorded')
  assert.equal(phase.state.outcome, 'partially_recorded')
})

test('a passing sign-in says why it sent each request, refused controls included', async t => {
  const { signIn, events } = runWithPersonas(t)
  await signIn(null)
  const login = turn0(events())
    .step('persona_auth')
    .steps.find(row => row.name === 'user_a login')!
  const detail = buildTimelineStepPage(events(), false, login.stepId)?.detail
  assert.ok(detail?.kind === 'persona_login' && detail.requests.kind === 'recorded')
  assert.deepEqual(
    detail.requests.requests.map(sent => [sent.method, sent.path, sent.purpose, sent.status]),
    [
      ['POST', '/login', 'sign_in', 200],
      ['GET', '/api/me', 'token_baseline', 401],
      ['GET', '/api/me', 'forged_token', 401],
      ['GET', '/api/me', 'token_replay', 200],
      ['GET', '/api/me', 'forged_token', 401],
    ],
  )
})

test('a sign-in recorded before purposes were reads back without one', () => {
  const memory = memoryAttempts()
  memory.open().trace(loginCall('user_a', () => 'signed in'))
  const events = JSON.parse(
    JSON.stringify(memory.events).replace('"purpose":"sign_in",', ''),
  ) as RunTimelineEvent[]
  const { timeline, step } = turn0(events)
  assert.equal(timeline.unreadableRecords, 0)
  const { stepId } = step('persona_auth').steps[0]!
  const detail = buildTimelineStepPage(events, false, stepId)?.detail
  assert.ok(detail?.kind === 'persona_login' && detail.requests.kind === 'recorded')
  assert.equal(detail.requests.requests[0]?.purpose, null)
})

test('a failed sign-in still rejects, marks its parents, and leaves no planted credential in events or API output', async t => {
  const { store, runId, signIn, events } = runWithPersonas(t)
  await assert.rejects(signIn('user_b'))
  const { phase, step } = turn0(events())
  const failed = step('persona_auth').steps.find(row => row.name === 'user_b login')!
  assert.ok(failed.state.kind === 'failed')
  const passed = step('persona_auth').steps.find(row => row.name === 'user_a login')
  assert.equal(passed?.state.kind, 'succeeded')
  assert.equal(failed.state.error.name, 'PersonaAuthError')
  assert.ok(failed.state.error.code)
  assert.ok(phase.state.kind === 'recorded' && phase.state.outcome === 'failed')
  assert.equal(step('code_graph').state.kind, 'not_reached')

  const queries: RunTimelineQuery[] = [
    { kind: 'timeline', runId },
    ...step('persona_auth').steps.map(
      row => ({ kind: 'step', runId, stepId: row.stepId }) as const,
    ),
  ]
  const responses = queries.map(query => runTimelineResponse(() => store, query))
  assert.deepEqual([...new Set(responses.map(response => response.status))], [200])
  const bodies = await Promise.all(responses.map(response => response.text()))
  const everything = JSON.stringify(store.eventsAfter(runId, 0)) + bodies.join('')
  for (const secret of [PASSWORD, COOKIE, TOKEN]) assert.equal(everything.includes(secret), false)
})

test('the attempt hides secrets in error text at the source, and withholds text it cannot hide them in', () => {
  const memory = memoryAttempts()
  const boom = () => {
    throw new Error(`rejected ${PASSWORD}`)
  }
  const hides = memory.open(without(PASSWORD))
  assert.throws(() => hides.trace(loginCall('user_a', boom)), /rejected/)
  assert.throws(() => memory.open(boom).trace(loginCall('user_b', boom)), /rejected/)
  assert.equal(JSON.stringify(memory.events).includes(PASSWORD), false)
  const messages = turn0(memory.events)
    .step('persona_auth')
    .steps.map(row => row.state.kind === 'failed' && row.state.error.message)
  assert.deepEqual(messages, [
    'rejected [redacted]',
    '[error text withheld: it could not be redacted]',
  ])
})

test('a resumed run adds a second set of rows', async t => {
  const { signIn, events } = runWithPersonas(t)
  await assert.rejects(signIn('user_b'))
  await signIn(null)
  const { step } = turn0(events())
  const rows = step('persona_auth').steps
  assert.equal(rows.length, 6)
  assert.equal(new Set(rows.map(row => row.stepId)).size, 6)
  assert.equal(new Set(rows.map(row => row.attemptId)).size, 2)
  assert.equal(
    step('workspace').state.kind,
    'not_recorded',
    'a passing attempt reached later steps',
  )
})

test('an older run without records claims nothing', () => {
  const { phase } = turn0([{ kind: 'persona.authenticated', detail: { handle: 'user_a' } }])
  const label = { kind: 'not_recorded', label: 'not recorded for this run' }
  assert.deepEqual(phase.state, label)
  assert.equal(phase.steps.length, 6)
  for (const step of phase.steps) assert.deepEqual(step.state, label)
})

test('a step without an end is running only in the latest attempt of an executing run', () => {
  const memory = memoryAttempts()
  const never = new Promise<void>(() => {})
  const pending = loginCall('user_a', () => never)
  assert.equal(memory.open().trace(pending), never, 'the caller gets the original promise')
  const stateKinds = (executing: boolean) =>
    turn0(memory.events, executing)
      .step('persona_auth')
      .steps.map(row => row.state.kind)
  assert.deepEqual(stateKinds(true), ['running'])
  assert.deepEqual(stateKinds(false), ['did_not_finish'])
  memory.advance(10)
  void memory.open().trace(pending)
  assert.deepEqual(stateKinds(true), ['did_not_finish', 'running'])
  const { state } = turn0(memory.events, false).step('persona_auth')
  assert.ok(state.kind === 'recorded')
  assert.deepEqual([state.outcome, state.endedAt], ['failed', null])
})

test('times come from the injected clock, and a lost trace write is counted without failing the call', () => {
  const memory = memoryAttempts()
  const attempt = memory.open()
  memory.breakSink(true)
  const value = attempt.trace(
    loginCall('user_a', () => {
      memory.breakSink(false)
      memory.advance(213)
      return 'signed in'
    }),
  )
  assert.equal(value, 'signed in')
  const { timeline, step } = turn0(memory.events)
  assert.equal(timeline.lostWrites, 1)
  const { state } = step('persona_auth')
  assert.ok(state.kind === 'recorded')
  assert.deepEqual([state.startedAt, state.endedAt], [1_000, 1_213])
  const damaged = [...memory.events, { kind: 'timeline.step_ended', detail: { v: 1 } }]
  assert.equal(buildRunTimeline(damaged, false).unreadableRecords, 1)
})

test('the API refuses a missing run or step, and never opens the store for an invalid run ID', async t => {
  const { store, runId } = runWithPersonas(t)
  const status = (query: RunTimelineQuery) => runTimelineResponse(() => store, query).status
  assert.equal(status({ kind: 'timeline', runId }), 200)
  assert.equal(status({ kind: 'step', runId, stepId: 'missing' }), 404)
  assert.equal(status({ kind: 'timeline', runId: randomUUID() }), 404)
  const closed = () => assert.fail('the store was opened')
  assert.equal(runTimelineResponse(closed, { kind: 'timeline', runId: 'not a run id' }).status, 400)
})

/** The recorded detail of every step, as its page reads it back from the stored events. */
const detailsOf = (events: readonly RunTimelineEvent[]) =>
  turn0(events)
    .step('surface_map')
    .steps.map(row => buildTimelineStepPage(events, false, row.stepId)?.detail)

const asIs = { run: () => undefined, failed: () => null }

test("surface mapping is Turn-0's second step, and each of its six atomic steps reads back as recorded", () => {
  const memory = memoryAttempts()
  assert.deepEqual(
    turn0([]).phase.steps.map(step => step.name),
    [
      'Run persona auth preflight',
      "Map the target's surface",
      'Provision workspaces and shared plane',
      'Build the tree-sitter code graph',
      'Seed routes and publish manuals',
      "Render Root's Turn-0 brief",
    ],
  )
  const subdomains = {
    kind: 'subdomains_found' as const,
    result: {
      kind: 'ran' as const,
      queriedDomainCount: 1,
      discoveredCount: 3,
      admittedCount: 2,
      warnings: ['certificate log timed out'],
    },
  }
  const repos = {
    kind: 'mounted_repos_read' as const,
    result: { kind: 'ran' as const, repoCount: 1, fileCount: 40, warnings: [] },
  }
  const declared = {
    kind: 'declared_surface_loaded' as const,
    result: {
      kind: 'ran' as const,
      specCount: 2,
      unparsedSpecCount: 1,
      endpointCount: 12,
      parameterCount: 30,
      graphqlRouteCount: 4,
      warnings: [],
    },
  }
  const probe = {
    kind: 'origin_probed' as const,
    origin: ORIGIN,
    requests: [{ method: 'GET', path: '/', status: 403, durationMs: 18 }],
    result: { kind: 'answered' as const },
  }
  const saved = {
    kind: 'endpoint_map_saved' as const,
    result: { kind: 'ran' as const, endpointCount: 16, parameterCount: 30, warnings: [] },
  }
  const served = {
    kind: 'served_specs_checked' as const,
    result: {
      kind: 'ran' as const,
      originCount: 2,
      requestCount: 9,
      transportErrorCount: 0,
      specCount: 1,
      endpointCount: 5,
      parameterCount: 6,
      stops: [{ origin: 'https://api.app-a.example', reason: 'request_ceiling' as const }],
      warnings: [],
    },
  }
  const attempt = memory.openSurfaceMap()
  attempt.trace({ ...asIs, atom: { kind: subdomains.kind }, succeeded: () => subdomains })
  attempt.trace({ ...asIs, atom: { kind: repos.kind }, succeeded: () => repos })
  attempt.trace({ ...asIs, atom: { kind: declared.kind }, succeeded: () => declared })
  attempt.trace({ ...asIs, atom: { kind: probe.kind, origin: ORIGIN }, succeeded: () => probe })
  attempt.trace({ ...asIs, atom: { kind: saved.kind }, succeeded: () => saved })
  attempt.trace({ ...asIs, atom: { kind: served.kind }, succeeded: () => served })

  const { timeline, step } = turn0(memory.events)
  assert.deepEqual([timeline.unreadableRecords, timeline.lostWrites], [0, 0])
  assert.deepEqual(
    step('surface_map').steps.map(row => row.name),
    [
      'find subdomains',
      'read the mounted repositories',
      'load declared API specs and GraphQL routes',
      `probe ${ORIGIN}`,
      'save the endpoint map',
      'look for API specs the target serves',
    ],
  )
  assert.deepEqual(detailsOf(memory.events), [subdomains, repos, declared, probe, saved, served])
})

test('a surface step that fails or is skipped keeps its reason', () => {
  const memory = memoryAttempts()
  const attempt = memory.openSurfaceMap(without(TOKEN))
  const unreachable = {
    kind: 'origin_probed' as const,
    origin: ORIGIN,
    requests: [{ method: 'GET', path: '/', status: null, durationMs: 5_000 }],
    result: { kind: 'unreachable' as const, reason: 'transport_error:TimeoutError' },
  }
  const stopped = {
    ...unreachable,
    requests: [],
    result: { kind: 'stopped' as const, reason: 'circuit_open' as const },
  }
  for (const detail of [unreachable, stopped]) {
    const call = {
      atom: { kind: detail.kind, origin: ORIGIN },
      run: () => {
        throw new Error(`no answer ${TOKEN}`)
      },
      succeeded: () => detail,
      failed: () => detail,
    }
    assert.throws(() => attempt.trace(call), /no answer/)
  }
  const skipped = {
    kind: 'subdomains_found' as const,
    result: { kind: 'skipped' as const, reason: 'not_public_target' as const },
  }
  attempt.trace({ ...asIs, atom: { kind: skipped.kind }, succeeded: () => skipped })

  const step = turn0(memory.events).step('surface_map')
  assert.ok(step.state.kind === 'recorded' && step.state.outcome === 'failed')
  assert.deepEqual(
    step.steps.map(row => row.state.kind),
    ['failed', 'failed', 'succeeded'],
  )
  assert.deepEqual(detailsOf(memory.events), [unreachable, stopped, skipped])
  assert.equal(JSON.stringify(memory.events).includes(TOKEN), false)
})

test('a probe record carrying a header, a body or an unknown stop reason is refused, not shown', () => {
  const request = { method: 'GET', path: '/', status: 200, durationMs: 1 }
  const probe = { kind: 'origin_probed', origin: ORIGIN, requests: [request] }
  const answered = { kind: 'answered' }
  const unreadable = (detail: Record<string, unknown>) => {
    const ended = {
      v: 1,
      stepId: 'step-1',
      attemptId: 'attempt-1',
      kind: 'origin_probed',
      name: `probe ${ORIGIN}`,
      startedAt: 1_000,
      durationMs: 1,
      outcome: { kind: 'succeeded', detail },
      lostWrites: 0,
    }
    return buildRunTimeline([{ kind: 'timeline.step_ended', detail: ended }], false)
      .unreadableRecords
  }
  assert.equal(unreadable({ ...probe, result: answered }), 0)
  const withHeader = { ...request, headers: { authorization: `Bearer ${TOKEN}` } }
  assert.equal(unreadable({ ...probe, requests: [withHeader], result: answered }), 1)
  assert.equal(unreadable({ ...probe, body: PASSWORD, result: answered }), 1)
  assert.equal(unreadable({ ...probe, result: { kind: 'stopped', reason: 'other' } }), 1)
})
