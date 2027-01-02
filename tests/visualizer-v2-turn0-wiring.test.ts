/**
 * Run timeline, Turn-0 wiring: the production seam bridge, engine, Store and auth manager record their own steps. Only
 * the LLM, the worker container and the sign-in endpoint are stood in for (no network, <5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { proveSessionHeaders } from '../src/server/boundary/auth/issued-session-header-proof.ts'
import { LoginRequestLog } from '../src/server/boundary/auth/login-request-log.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { hideSecrets } from '../src/server/core/redact/hidden-text.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { SwarmLlmRequest } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  RUN_TIMELINE_EVENT_KINDS,
  type RunTimelineEvent,
} from '../src/server/observability/run-timeline-tracer.ts'
import { openTurn0Timeline } from '../src/server/observability/turn0-timeline.ts'
import { recordPersonasWithoutSignIn } from '../src/server/orchestration/execution-lanes.ts'
import type { ExecutionContext } from '../src/server/orchestration/execution-contract.ts'
import type { Store } from '../src/server/store.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { runRootOverCorpus } from './helpers/code-graph-root-run.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { codeGraphSettled } from './helpers/code-graph-settled.ts'
import { contextStandIn, standInEvents } from './helpers/sign-in-browser-stand-in.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const ORIGIN = 'http://127.0.0.1:9'
const PASSWORD = 'planted-Passw0rd-7f3a91'
const TOKEN = 'planted-session-token-9b77aa10'
const QUERY_SECRET = 'planted-query-secret-41d0'
/** A source file the parser worker cannot survive (`audit10-codegraph-p1-isolation.test.ts`). */
const POISON = `class E extends ${'f('.repeat(30_000)}B${')'.repeat(30_000)} { m() {} }\n`

function turn0(events: readonly RunTimelineEvent[]) {
  const timeline = buildRunTimeline(events, false)
  assert.deepEqual([timeline.lostWrites, timeline.unreadableRecords], [0, 0])
  const [phase] = timeline.phases
  assert.ok(phase?.kind === 'built')
  const step = (key: string) => phase.steps.find(row => row.key === key)!
  const detail = (key: string, kind: string) => {
    const row = step(key).steps.find(atom => atom.kind === kind)
    assert.ok(row, `${key}: no ${kind} row`)
    return buildTimelineStepPage(events, false, row.stepId)!.detail
  }
  return { phase, step, detail }
}

/** A run on a real Store whose sessions go through the production bridge and engine. */
async function openRun(t: TestContext, repoDir: string | null) {
  const cell = await createSeamScanRuntime({
    target: ORIGIN,
    ...(repoDir === null ? {} : { repoDir }),
    personas: { user_z: { headers: { authorization: `Bearer ${TOKEN}` }, tenant: 't1' } },
  })
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-turn0-scratch-'))
  t.after(async () => {
    await cell.dispose()
    rmSync(scratch, { recursive: true, force: true })
    if (repoDir !== null) rmSync(repoDir, { recursive: true, force: true })
  })
  const { seam, run } = cell.cell
  const store = seam.storage as Store
  // The harness binds a bridge of its own, which is no session of this run.
  const harnessEvents = store.eventsOfKinds(run.id, RUN_TIMELINE_EVENT_KINDS).length

  /** One session up to the Root's first turn, where the run is stopped; no message when it ended before. */
  const openSession = async (runScratchDir: string): Promise<SwarmLlmRequest['messages']> => {
    const pool = createWorkerShellPool({
      ...{ assignmentId: 'a1', runId: run.id, reposDir: SOURCE_REPO_DIR, capacity: 1 },
      onCloseFailed: error => assert.fail(String(error)),
      onSlowStart: () => undefined,
      backend: { openSession: async () => assert.fail('Turn-0 opens no container') },
    })
    const bridge = buildCodingSwarmRuntimeFromSeam(
      {
        ...seam,
        swarmRuntime: { ...seam.swarmRuntime!, workerShellPool: pool, runScratchDir },
      },
      { id: run.id },
    )
    const stop = new AbortController()
    let opening: SwarmLlmRequest['messages'] = []
    const llm = {
      ...{ model: 'mock', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async (request: SwarmLlmRequest) => {
        opening = structuredClone(request.messages)
        // The Root opens beside the build; the timeline under test is the finished one.
        await codeGraphSettled(join(runScratchDir, 'shared'))
        stop.abort(new Error('the test saw the first turn'))
        throw stop.signal.reason
      },
    }
    const runtime = { ...bridge.runtime, llm }
    const config = { target: `${ORIGIN}/`, budgetUsd: 1, signal: stop.signal }
    await codingSwarmEngine
      .run(runtime, { ...config, deadlineMs: undefined })
      .catch(() => undefined)
    await bridge.close()
    await pool.close()
    return opening
  }
  const session = async (): Promise<SwarmLlmRequest['messages']> => {
    const opening = await openSession(scratch)
    assert.ok(opening.length > 0, 'the Root was served its opening message')
    return opening
  }

  const login = (handle: string) =>
    createProjectPersona(store, {
      ...{ requestId: randomUUID(), projectId: run.projectId, handle, roleLabel: 'Member' },
      ...{ originAllowlist: [ORIGIN], canaryMarkers: [], authKind: 'login', secret: PASSWORD },
      loginConfig: {
        adapter: 'json',
        email: `${handle}@app-a.example`,
        loginUrl: `${ORIGIN}/login?ticket=${QUERY_SECRET}`,
      },
    }).id
  const personaIds = [login('user_a'), login('user_b')]
  let rejected: string | null = null
  const manager = new PersonaAuthManager({
    resolveHost: async () => ['127.0.0.1'],
    killSwitch: new GlobalKillSwitch(),
    fetchImpl: async (_url, init) => {
      await delay(5)
      if (!init?.body) {
        const known = new Headers(init?.headers).get('authorization') === `Bearer ${TOKEN}`
        return Response.json({ ok: known }, { status: known ? 200 : 401 })
      }
      const { email } = JSON.parse(String(init.body)) as { email: string }
      return email.startsWith(`${rejected}@`)
        ? Response.json({ error: `wrong password ${PASSWORD}` }, { status: 401 })
        : Response.json({ access_token: TOKEN })
    },
  })
  t.after(() => manager.stopAll())
  const signIn = (reject: string | null) => {
    rejected = reject
    return manager.startRunRefreshers(store, run.id, run.projectId, personaIds)
  }
  return {
    ...{ store, run, scratch, openSession, session, signIn },
    events: () => store.eventsOfKinds(run.id, RUN_TIMELINE_EVENT_KINDS).slice(harnessEvents),
  }
}

test('a whole Turn-0 records every step, real sign-in requests, and no credential', async t => {
  const { store, run, scratch, session, signIn, events } = await openRun(t, writeCodeGraphCorpus())
  await signIn(null)
  const opening = await session()
  const { phase, step, detail } = turn0(events())

  const unrecorded = phase.steps.filter(row => row.state.kind !== 'recorded').map(row => row.key)
  assert.deepEqual(unrecorded, ['surface_map'], 'surface mapping is recorded by its own module')
  const names = (key: string) => step(key).steps.map(row => row.kind)
  assert.deepEqual(names('workspace'), [
    'scratch_opened',
    'root_folder_created',
    'shared_folder_created',
    'sdk_docs_written',
    'persona_list_published',
    'root_bound_to_shared',
  ])
  assert.deepEqual(names('code_graph'), [
    'repo_files_read',
    'repo_files_parsed',
    'graph_database_written',
    'graph_overview_rendered',
    'graph_summary_published',
  ])
  assert.deepEqual(names('surface'), [
    'api_specs_scanned',
    'repo_tree_and_routes_written',
    'spec_routes_added',
    'type_index_published',
    'manual_pages_published',
    'readme_published',
    'coverage_ledger_loaded',
    'route_coverage_written',
  ])
  assert.deepEqual(names('root_brief'), [
    'surface_snapshot_read',
    'brief_repo_tree_published',
    'brief_rendered',
    'opening_message_assembled',
  ])
  for (const row of phase.steps.flatMap(s => s.steps)) {
    assert.equal(row.state.kind, 'succeeded', row.name)
    assert.ok(row.startedAt > 0)
  }
  for (const key of ['workspace', 'code_graph', 'surface', 'root_brief'])
    assert.equal(new Set(step(key).steps.map(row => row.attemptId)).size, 1, `${key}: one attempt`)

  for (const row of step('persona_auth').steps.filter(s => s.kind === 'persona_login')) {
    const page = buildTimelineStepPage(events(), false, row.stepId)
    assert.ok(page?.detail?.kind === 'persona_login' && page.detail.requests.kind === 'recorded')
    const [first] = page.detail.requests.requests
    assert.deepEqual([first?.method, first?.path, first?.status], ['POST', '/login', 200])
    assert.ok(first!.durationMs > 0)
  }

  // Every written file opens from the run's scratch root by its recorded path.
  const written = phase.steps
    .flatMap(s => s.steps)
    .map(row => buildTimelineStepPage(events(), false, row.stepId)!.detail)
    .flatMap(d => (d && 'files' in d ? d.files : []))
  assert.ok(written.some(file => file.path === 'shared/README.md'))
  for (const file of written) assert.ok(statSync(join(scratch, file.path)).isFile(), file.path)

  const brief = detail('root_brief', 'brief_rendered')
  const message = detail('root_brief', 'opening_message_assembled')
  assert.ok(brief?.kind === 'brief_rendered' && message?.kind === 'opening_message_assembled')
  const received = opening
    .filter(m => m.role === 'user')
    .slice(0, 2)
    .map(m => m.content)
  assert.equal(message.text, received.join('\n\n'), 'the recorded text is what the Root received')
  assert.ok(message.text.endsWith(brief.text))

  const everything = JSON.stringify(store.eventsAfter(run.id, 0, 10_000))
  for (const secret of [PASSWORD, TOKEN, QUERY_SECRET]) assert.ok(!everything.includes(secret))
})

test('a failed sign-in keeps the request that failed; a resumed run adds its own rows', async t => {
  const { store, run, session, signIn, events } = await openRun(t, null)
  await assert.rejects(signIn('user_b'))
  const { step } = turn0(events())
  const failed = step('persona_auth').steps.find(row => row.name === 'user_b login')!
  assert.equal(failed.state.kind, 'failed')
  const page = buildTimelineStepPage(events(), false, failed.stepId)
  assert.ok(page?.detail?.kind === 'persona_login' && page.detail.requests.kind === 'recorded')
  const [request, ...more] = page.detail.requests.requests
  assert.deepEqual(more, [])
  assert.deepEqual([request?.method, request?.path, request?.status], ['POST', '/login', 401])
  assert.ok(request!.durationMs > 0)
  assert.equal(step('workspace').state.kind, 'not_reached')

  await signIn(null)
  await session()
  await session()
  const resumed = turn0(events())
  for (const [key, attempts] of [
    ['persona_auth', 2],
    ['workspace', 2],
    ['code_graph', 2],
    ['surface', 2],
    ['root_brief', 2],
  ] as const) {
    const { steps } = resumed.step(key)
    assert.equal(new Set(steps.map(row => row.attemptId)).size, attempts, key)
    assert.equal(new Set(steps.map(row => row.stepId)).size, steps.length, key)
  }
  const everything = JSON.stringify(store.eventsAfter(run.id, 0, 10_000))
  for (const secret of [PASSWORD, TOKEN, QUERY_SECRET]) assert.ok(!everything.includes(secret))
})

test('a failed code graph is recorded as failed and the run goes on to the Root', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-turn0-poison-'))
  writeFileSync(join(repo, 'only.ts'), POISON)
  const { session, events } = await openRun(t, repo)
  await session()
  const { step } = turn0(events())
  const graph = step('code_graph')
  assert.deepEqual(
    graph.steps.map(row => [row.kind, row.state.kind]),
    [
      ['repo_files_read', 'succeeded'],
      ['repo_files_parsed', 'failed'],
    ],
  )
  const parsed = graph.steps[1]!.state
  assert.ok(parsed.kind === 'failed')
  assert.match(parsed.error.message, /could be parsed/)
  const { state } = step('root_brief')
  assert.ok(state.kind === 'recorded' && state.outcome === 'succeeded')
})

test('a step that fails at the start of the scan shows no secret its error quotes', async t => {
  const { store, run, scratch, openSession, events } = await openRun(t, null)
  // A file where the folder should be: the error names its path, and with it the token of the account.
  const blocked = join(scratch, TOKEN)
  writeFileSync(blocked, '')
  assert.deepEqual(await openSession(blocked), [], 'the session ends before the first turn')
  const failed = turn0(events())
    .step('workspace')
    .steps.flatMap(({ state }) => (state.kind === 'failed' ? [state.error.message] : []))
  assert.equal(failed.length, 1)
  assert.equal(failed[0]!.includes(scratch), true, 'the reason is shown')
  for (const event of store.eventsAfter(run.id, 0, 10_000))
    assert.equal(JSON.stringify(event).includes(TOKEN), false, `${event.kind} shows the token`)
})

test('an older run says its sign-in requests and steps were not recorded', () => {
  const older = {
    ...{ v: 1, stepId: 's1', attemptId: 'a1', kind: 'persona_login', name: 'user_a login' },
    ...{ startedAt: 1_000, durationMs: 5, lostWrites: 0 },
    outcome: {
      kind: 'succeeded',
      detail: {
        ...{ kind: 'persona_login', handle: 'user_a', adapter: 'json', signInOrigin: ORIGIN },
        ...{ refreshIntervalSec: null, requests: { kind: 'not_recorded' } },
      },
    },
  }
  const { step, detail } = turn0([{ kind: 'timeline.step_ended', detail: older }])
  const login = detail('persona_auth', 'persona_login')
  assert.ok(login?.kind === 'persona_login')
  assert.deepEqual(login.requests, { kind: 'not_recorded' })
  assert.equal(step('workspace').state.kind, 'not_recorded')
  assert.equal(step('code_graph').state.kind, 'not_recorded')
})

test('a run no persona of which signs in still lists its personas', async t => {
  const { store, run, events } = await openRun(t, null)
  const runAuthStarted = new Map<string, string>()
  const ctx = { storage: store, runAuthStarted } as unknown as ExecutionContext
  recordPersonasWithoutSignIn(ctx, store.run(run.id))
  const loaded = turn0(events()).detail('persona_auth', 'personas_loaded')
  assert.ok(loaded?.kind === 'personas_loaded')
  assert.deepEqual(
    loaded.personas.map(persona => persona.signsIn),
    [false],
  )
  runAuthStarted.set(run.id, 'signed in')
  recordPersonasWithoutSignIn(ctx, store.run(run.id))
  assert.equal(turn0(events()).step('persona_auth').steps.length, 1)
})

test('the Root receives byte-identical messages with the timeline on, off, and failing to write', async t => {
  const repo = writeCodeGraphCorpus()
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const finish = [['finish_scan', { disposition: 'inconclusive', summary: 'done' }]] as const
  const recorded: RunTimelineEvent[] = []
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      recorded.push({ kind, detail: structuredClone(detail) }),
  }
  const broken = {
    event: () => {
      throw new Error('database is locked')
    },
  }
  const hide = (text: string) => hideSecrets(text, [])
  const off = await runRootOverCorpus(repo, finish)
  const on = await runRootOverCorpus(
    repo,
    finish,
    openTurn0Timeline(sink, 'run-1', null, hide, liveHostRuntime),
  )
  const failing = await runRootOverCorpus(
    repo,
    finish,
    openTurn0Timeline(broken, 'run-1', null, hide, liveHostRuntime),
  )
  assert.equal(JSON.stringify(on.seen), JSON.stringify(off.seen))
  assert.equal(JSON.stringify(failing.seen), JSON.stringify(off.seen))
  const text = turn0(recorded).detail('root_brief', 'opening_message_assembled')
  assert.ok(text?.kind === 'opening_message_assembled')
  assert.ok(text.text.includes('[root brief]'))
})

test('a browser sign-in records each request it sends, without query, token path or late traffic', async () => {
  const { on, tell: emit } = standInEvents()
  const context = contextStandIn({ on })
  const driver = { newContext: async () => context, close: async () => undefined }
  let now = 0
  const log = new LoginRequestLog({ monotonicNow: () => now })
  const deps = log.observing({
    launchBrowser: async () => driver,
    launchBrowserSession: undefined,
    credentialFetch: async () => assert.fail('only the browser sends a request'),
  })
  const opened = await (await deps.launchBrowser()).newContext()
  assert.equal(opened, context, 'the sign-in drives the real context')

  const request = (method: string, url: string) => ({ method: () => method, url: () => url })
  const page = request('GET', `${ORIGIN}/login?ticket=${QUERY_SECRET}`)
  const link = request('GET', `${ORIGIN}/verify/9f8a7d6c5b4a39281706`)
  const lost = request('POST', `${ORIGIN}/session`)
  emit('request', page)
  emit('request', request('GET', 'data:text/plain,x'))
  now = 12
  emit('response', { request: () => page, status: () => 200 })
  emit('request', link)
  now = 15
  emit('response', { request: () => link, status: () => 302 })
  emit('request', lost)
  now = 20
  emit('requestfailed', lost)
  const sent = log.close()
  const browser = { purpose: 'browser_sign_in' as const }
  assert.deepEqual(sent, [
    { ...browser, method: 'GET', path: '/login', status: 200, durationMs: 12 },
    { ...browser, method: 'GET', path: '/verify/:id', status: 302, durationMs: 3 },
    { ...browser, method: 'POST', path: '/session', status: null, durationMs: 5 },
  ])
  emit('request', request('GET', `${ORIGIN}/refresh`))
  assert.equal(log.close().length, 3, 'a renewal after the sign-in is not part of it')
})

test('each replay of issued headers records its purpose, and every negative control is refused', async () => {
  const email = 'user_a@app-a.example'
  const live: Record<string, string> = {
    ...{ 'x-session': `${TOKEN}-2`, 'x-key': 'planted-second-part-2', 'x-user': email },
  }
  const log = new LoginRequestLog({ monotonicNow: () => 0 })
  const deps = log.observing({
    timeoutMs: 5_000,
    launchBrowser: async () => assert.fail('no browser is opened'),
    launchBrowserSession: undefined,
    assertCredentialTarget: async (url: string) =>
      ok({ url: new URL(url), addresses: [], exactAllowlisted: true, labOrigin: true }),
    credentialFetch: async (_url: string, init: RequestInit) => {
      const got = new Headers(init.headers)
      const signedIn = Object.entries(live).every(([name, value]) => got.get(name) === value)
      return ok(new Response(null, { status: signedIn ? 200 : 401 }))
    },
  })
  const proof = succeeded(
    await proveSessionHeaders({
      deps,
      candidates: {
        headers: new Map([...Object.entries(live), ['x-build', '7']]),
        witnesses: [`${ORIGIN}/api/me`],
        issuedBySignIn: true,
        issuers: new Set(),
      },
      compared: {
        kind: 'pair',
        values: new Map([
          ...[['x-session', `${TOKEN}-1`] as const, ['x-key', 'planted-second-part-1'] as const],
          ...[['x-user', email] as const, ['x-build', '7'] as const],
        ]),
      },
      ...{ identifier: email, verifyUrl: null, pages: [], cookieFor: () => 'theme=dark' },
      ...{ scope: { allowlist: [ORIGIN], plaintext: 'local_lab' as const }, signal: undefined },
      tenantId: null,
    }),
  )
  assert.equal(proof.kind, 'proven')
  const sent = log.close()
  assert.deepEqual(
    [...new Set(sent.map(({ method, path }) => `${method} ${path}`))],
    ['GET /api/me'],
  )
  assert.deepEqual(
    sent.map(({ purpose, status }) => [purpose, status]),
    [
      ['session_replay', 200],
      ['unauthenticated_baseline', 401],
      ['cookies_only', 401],
      ['header_left_out', 401],
      ['header_left_out', 200],
      ['header_left_out', 401],
      ['header_left_out', 401],
      ['forged_credential', 401],
      ['forged_credential', 401],
      ['stale_credential', 401],
      ['stale_credential', 401],
      ['forged_identifier', 401],
      ['session_recheck', 200],
      ['credential_missing', 401],
    ],
  )
  assert.equal(JSON.stringify(sent).includes('planted'), false)
})
