/**
 * The run viewer's timeline page in a real browser: first view, keyboard, URL state, step pages, live rows, sub-agents and
 * the loop's end. Its chat, results and longest run are in the `run-timeline-*.test.ts` files beside this one.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { hideSecrets } from '../../src/server/core/redact/hidden-text.ts'
import { writeSurfaceCheckpoint } from '../../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { createV9DurableTranscriptWriter } from '../../src/server/engine/live-transcript-writer.ts'
import type { ProofVerdict } from '../../src/server/observability/loop-end.ts'
import {
  openLoopTimeline,
  type LoopAgentLife,
  type StartedAgent,
} from '../../src/server/observability/loop-timeline.ts'
import { StepAttempt } from '../../src/server/observability/run-timeline-tracer.ts'
import type { Store } from '../../src/server/store.ts'
import { ORIGIN, eventsTable, openRunTimelineViewer } from '../helpers/run-timeline-viewer.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

const BRIEF = `# Turn-0 brief for app-a\n\n${'- GET /items/{id}\n'.repeat(120)}LAST LINE OF THE BRIEF`

/** Records steps through the real tracer, on a hand-moved clock. */
function tracer(sink: ConstructorParameters<typeof StepAttempt>[0], runId: string) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const took = (ms: number) => () => void (now += ms)
  const nothing = { failed: () => null }
  const hide = (text: string) => hideSecrets(text, [])
  const login = (on: StepAttempt<'persona_auth'>, handle: string, ms: number, fails = false) => {
    const detail = () => ({
      kind: 'persona_login' as const,
      handle,
      adapter: 'json',
      signInOrigin: ORIGIN,
      refreshIntervalSec: 900,
      requests: {
        kind: 'recorded' as const,
        requests: [
          {
            ...{ method: 'POST', path: '/login', purpose: 'sign_in' as const },
            ...{ status: fails ? 401 : 200, durationMs: ms },
          },
          ...(fails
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
      if (fails)
        throw Object.assign(new Error('The sign-in was rejected.'), { code: 'LOGIN_REJECTED' })
    }
    const call = { atom: { kind: 'persona_login' as const, handle }, run }
    try {
      on.trace({ ...call, succeeded: detail, failed: detail })
    } catch (error) {
      if (!fails) throw error
    }
  }
  return {
    failedAttempt() {
      const auth = new StepAttempt(sink, runId, 'persona_auth', hide, clock)
      auth.trace({
        atom: { kind: 'personas_loaded' },
        run: took(4),
        succeeded: () => ({
          kind: 'personas_loaded',
          personas: [
            { handle: 'user_a', authKind: 'login', signsIn: true },
            { handle: 'user_c', authKind: 'cookie', signsIn: false },
          ],
        }),
        ...nothing,
      })
      login(auth, 'user_a', 213)
      login(auth, 'user_b', 190, true)
    },
    /** A second attempt that signs in and gets as far as the brief. */
    resumedAttempt() {
      now += 400
      const auth = new StepAttempt(sink, runId, 'persona_auth', hide, clock)
      login(auth, 'user_a', 180)
      login(auth, 'user_b', 205)
      new StepAttempt(sink, runId, 'workspace', hide, clock).trace({
        atom: { kind: 'sdk_docs_written' },
        run: took(35),
        succeeded: () => ({
          kind: 'sdk_docs_written',
          files: [{ path: 'shared/sdk.md', bytes: 21 }],
        }),
        ...nothing,
      })
      new StepAttempt(sink, runId, 'root_brief', hide, clock).trace({
        atom: { kind: 'brief_rendered' },
        run: took(60),
        succeeded: () => ({ kind: 'brief_rendered', text: BRIEF }),
        ...nothing,
      })
    },
  }
}

/** The Root starts a finder, whose lead Kovo gives a prover; the prover dies while the finder is stopped by the Root. */
async function recordAgents(
  sink: Parameters<typeof openLoopTimeline>[0],
  dataDir: string,
  runId: string,
) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const file = randomUUID()
  const loop = openLoopTimeline(sink, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({ directory: dataDir, sessionId: file })
  const { signal } = new AbortController()
  const usage = { inputTokens: 900, cachedInputTokens: 0, outputTokens: 80, costUsd: 0.001 }
  const turnOf = async (
    agent: ReturnType<typeof loop.openAgent>,
    [branchId, id, name]: readonly [branch: string, callId: string, tool: string],
    during: () => void = () => {},
  ) => {
    const call = { id, function: { name } }
    agent.beginTurn(1)
    await agent.ask(1, async () => {
      now += 700
      return { model: 'mock-model', finishReason: 'tool_calls', toolCalls: [call], usage }
    })
    await agent.tool(call, async () => {
      now += 300
      during()
    })
    transcript.recordTurn({
      ...{ assetId: branchId, branchId, turn: 1, turnsExecuted: 1, text: `${branchId} speaking` },
      entries: [{ callId: id, tool: name, arguments: { area: 'src/items' }, result: 'started' }],
    })
  }
  const start = (agentId: string, more: Pick<StartedAgent, 'role' | 'route' | 'start' | 'lead'>) =>
    loop.startAgent({
      ...{ agentId, sessionId: agentId, signal, area: 'src/items', scrub: String, ...more },
      brief: `The brief of ${agentId}\n${'Read every handler. '.repeat(40)}END OF BRIEF`,
      cutOffBy: () => 'run_stopped',
      savePrompt: text => {
        const path = 'sub-agent-system-prompt.md'
        const scratch = join(dataDir, 'scratch', runId)
        mkdirSync(scratch, { recursive: true })
        writeFileSync(join(scratch, path), text)
        return { path, bytes: text.length }
      },
    })
  const open = async (agentId: string, life: LoopAgentLife) => {
    await life.workspace(
      async () => void (now += 40),
      () => `/scratch/${agentId}`,
    )
    const text = () => 'You are a sub-agent.'
    loop.hostMessage({ sessionId: agentId, role: 'system', text })
    return loop.openAgent({ kind: 'subworker', sessionId: agentId, signal, scrub: String })
  }
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const lives: LoopAgentLife[] = []
  await turnOf(root, ['root', 'call_spawn', 'spawn_worker'], () => {
    const by = { by: 'root', toolCallId: 'call_spawn' } as const
    lives.push(start('w1', { role: 'finder', route: null, start: by, lead: null }))
  })
  const [finder] = lives
  const finding = await open('w1', finder!)
  await turnOf(finding, ['w1', 'call_lead', 'bash'])
  const gone = () => Promise.reject(new Error('The shell went away.'))
  await assert.rejects(finding.tool({ id: 'call_gone', function: { name: 'bash' } }, gone))
  const route = 'POST /api/orgs/:id/members/:id/roles'
  const lead = { seq: 12, postedBy: 'w1' }
  const prover = start('w2', { role: 'prover', route, start: { by: 'kovo' }, lead })
  await turnOf(await open('w2', prover), ['w2', 'call_probe', 'bash'])
  const none = { confirmed: [], unsettled: [] }
  prover.stopped(() => ({
    ...{ cause: { kind: 'worker_error', status: 'unexpected' }, confirmed: [] },
    ...{ report: 'TypeError: cannot read the reply', unsettled: [{ seq: 12, route }] },
  }))
  now += 400
  finder!.stopped(() => ({ ...none, cause: { kind: 'stopped_by_root' }, report: 'Half done.' }))
  await transcript.close()
}

/** A loop the deadline ended: a finder and a prover at work, a proof in flight, and a Root that had restarted. */
async function recordEnding(store: Store, runId: string) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const file = randomUUID()
  const loop = openLoopTimeline(store, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({
    directory: store.directory,
    sessionId: file,
  })
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const usage = { inputTokens: 900, cachedInputTokens: 0, outputTokens: 80, costUsd: 0.001 }
  for (const turn of [1, 2]) {
    root.beginTurn(turn)
    if (turn === 2)
      await root.restart('context_overflow', async () => {
        now += 30
        return '# Resuming from checkpoint 1\ncheckpoint ledger: /kovo-scratch/checkpoints/r1.md'
      })
    await root.ask(turn, async () => {
      now += 700
      return { model: 'mock-model', finishReason: 'stop', toolCalls: [], usage }
    })
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: 'root', turn, turnsExecuted: turn, entries: [] },
      text: `The Root in turn ${turn}`,
    })
  }
  const route = 'POST /api/orgs/:id/members/:id/roles'
  const agent = (agentId: string, more: Pick<StartedAgent, 'role' | 'route' | 'lead'>) =>
    loop.startAgent({
      ...{ agentId, sessionId: agentId, signal, area: 'src/items', scrub: String, brief: 'Go' },
      ...{ start: { by: 'kovo' }, cutOffBy: () => 'deadline_passed', ...more },
      savePrompt: () => assert.fail('no session opened'),
    })
  const lives = [
    agent('w1', { role: 'finder', route: null, lead: null }),
    agent('w2', { role: 'prover', route, lead: { seq: 12, postedBy: 'w1' } }),
  ]
  const { promise, resolve: settle } = Promise.withResolvers<{
    target: string
    verdict: ProofVerdict
  }>()
  loop.end.began({
    scrub: String,
    openProofs: () => [{ agentId: 'w2', oracle: 'bola', target: route, settled: promise }],
  })
  now += 400
  const witness = { kind: 'none', round: 1, stage: 'settlement' } as const
  const reasonCode = 'missing_host_victim_canary'
  settle({ target: route, verdict: { kind: 'rejected', reasonCode, witness } })
  await promise
  await new Promise(setImmediate)
  now += 200
  for (const life of lives)
    life.stopped(() => ({
      ...{ cause: { kind: 'run_stopped', status: 'aborted' }, report: '', confirmed: [] },
      unsettled: [],
    }))
  loop.end.stopReason({
    ...{ reason: 'deadline', failure: null, unsettled: () => [{ seq: 12, route }] },
  })
  const ledger = new RunSurfaceLedger()
  for (const path of ['/api/items/{id}', '/api/keys/{id}/rotate'])
    ledger.recordDiscovery({ origin: ORIGIN, method: 'POST', path, source: 'declared_spec' })
  loop.end.results(() => {
    now += 5
    writeSurfaceCheckpoint({ db: store.client, runId }, ledger.snapshot())
    return { kind: 'saved', untestedCount: 2 }
  })
  await transcript.close()
}

test('run timeline page', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const viewer = await openRunTimelineViewer(
    t,
    () => chromium.launch(),
    async ({ store, dataDir, newRun }) => {
      const runId = newRun('Check app-a', 'going')
      const olderRunId = newRun('An older run')
      tracer(store, runId).failedAttempt()
      const agentsRunId = newRun('A run with sub-agents')
      await recordAgents(store, dataDir, agentsRunId)
      const endedRunId = newRun('A run the deadline ended')
      await recordEnding(store, endedRunId)
      const shared = join(dataDir, 'scratch', runId, 'shared')
      mkdirSync(shared, { recursive: true })
      writeFileSync(join(shared, 'sdk.md'), 'SDK docs for the run\n')
      return { runId, olderRunId, agentsRunId, endedRunId }
    },
  )
  const { runId, olderRunId, agentsRunId, endedRunId } = viewer.runs
  const {
    origin,
    page,
    pageErrors,
    dataDir,
    closeStep,
    backToChat,
    row,
    focused,
    checkLayout,
    chat,
    turns,
    turn,
    inUrl,
  } = viewer

  await t.test('the runs list links to three collapsed rows', async () => {
    await page.locator(`a[href="/runs/${runId}"]`).click()
    await row('Turn-0').waitFor()
    assert.equal(new URL(page.url()).pathname, `/runs/${runId}`)
    assert.equal(await page.locator('[data-row]').count(), 3)
    await checkLayout('first-view')
  })

  await t.test('the keyboard opens rows into the URL, and Escape returns to them', async () => {
    assert.match(await focused(), /^Turn-0/)
    await page.keyboard.press('ArrowRight')
    await row('Run persona auth preflight').waitFor()
    await page.keyboard.press('ArrowDown')
    await checkLayout('turn0-open')
    await page.keyboard.press('Enter')
    await row('user_b login').waitFor()
    assert.equal(new URL(page.url()).searchParams.get('open'), 'persona_auth.turn0')
    await checkLayout('persona-auth-open')
    for (let i = 0; i < 3; i += 1) await page.keyboard.press('ArrowDown')
    assert.match(await focused(), /^user_b login/)
    await page.keyboard.press('Enter')
    await page.getByRole('heading', { name: 'user_b login' }).waitFor()
    await page.getByRole('alert').filter({ hasText: 'LOGIN_REJECTED' }).waitFor()
    await checkLayout('failed-login')
    await closeStep()
    assert.match(await focused(), /^user_b login/, 'the keyboard is where it was')
    await page.reload()
    await row('user_b login').waitFor()
  })

  await t.test('steps recorded while the page is open appear without a reload', async () => {
    assert.equal(await row("Render Root's Turn-0 brief").getAttribute('aria-expanded'), null)
    tracer(eventsTable(dataDir), runId).resumedAttempt()
    await row('user_b login (attempt 2)').waitFor()
    await checkLayout('resumed')
  })

  await t.test('the brief and written files show in full', async () => {
    await row("Render Root's Turn-0 brief").click()
    await row('render the brief').click()
    await page.getByRole('button', { name: /^Show all, / }).click()
    await page.getByText('LAST LINE OF THE BRIEF').waitFor()
    const text = await page.locator('[data-testid=timeline-step] pre').textContent()
    assert.equal(text, BRIEF)
    await checkLayout('brief')
    await closeStep()
    await row('user_a login (attempt 2)').click()
    await page.getByRole('heading', { name: 'user_a login' }).waitFor()
    await checkLayout('successful-login')
    await closeStep()
    await row('Provision workspaces and shared plane').click()
    await row('write the SDK docs').click()
    await page.getByRole('button', { name: 'shared/sdk.md' }).click()
    await page.getByText('SDK docs for the run').waitFor()
    await checkLayout('written-files')
  })

  await t.test('an older run says it was not recorded', async () => {
    await page.goto(`${origin}/runs/${olderRunId}?open=turn0`)
    await page.getByRole('row', { name: /^Turn-0 not recorded for this run/ }).waitFor()
    await page.getByRole('row', { name: /^Continuous loop not recorded for this run/ }).waitFor()
    await row('Tier 2 policy reviewer').getByText('not recorded for this run').waitFor()
    await row('Tier 2 policy reviewer').click()
    await row('Choose the leads to review').getByText('not recorded for this run').waitFor()
    assert.equal(await page.locator('[data-bar]').count(), 0)
    await checkLayout('older-run')
  })

  await t.test('sub-agents have rows and chats, linked to each other', async () => {
    await page.goto(`${origin}/runs/${agentsRunId}?open=continuous_loop`)
    const names = page.locator('[data-row][aria-level="2"] [role=gridcell]:first-child')
    await names.first().waitFor()
    const prover = 'w2 prover: lead #12 POST /api/orgs/:id/members/:id/roles'
    assert.deepEqual(await names.allTextContents(), [
      'Root (1 turn)',
      'w1 finder: src/items',
      prover,
    ])
    await row('w1 finder').getByText('stopped by the Root').waitFor()
    await row('w2 prover').getByText('failed', { exact: true }).waitFor()
    assert.equal(await page.locator('[data-row] [data-bar]').count(), 4)
    await checkLayout('agents')

    const stopped = row('w1 finder').getByRole('button')
    assert.equal(await stopped.innerText(), 'stopped')
    assert.equal(await stopped.getAttribute('aria-label'), 'Show 1 failed turn')
    await stopped.click()
    const line = page.locator('[data-row="w1.turn-1"]')
    await line.waitFor()
    assert.equal(await chat.count(), 0, 'the status opens no chat')
    await checkLayout('stopped-agent-failed-turns')
    await stopped.click()
    await line.waitFor({ state: 'detached' })
    for (const name of ['Root (1 turn)', 'w2 prover'])
      assert.equal(await row(name).getByRole('button').count(), 0, 'no failed turn, plain text')
    const iconX = (name: string) =>
      row(name)
        .locator('svg')
        .first()
        .evaluate(el => el.getBoundingClientRect().x)
    assert.equal(await iconX('w1 finder'), await iconX('w2 prover'), 'the names line up')

    await row('Root (1 turn)').click()
    await chat.getByRole('link', { name: 'w1 finder: src/items' }).click()
    await turn(1).getByText('w1 speaking').waitFor()
    assert.equal(inUrl()[0], 'w1')
    assert.equal(await names.count(), 3, 'the table stayed open')
    const lines = turns.locator('[data-system]')
    assert.deepEqual(
      await lines.evaluateAll(all => all.map(line => (line as HTMLElement).dataset.system)),
      ['agent_started', 'workspace_opened', 'agent_stopped'],
    )
    assert.equal(await lines.locator('visible=true').count(), 3)
    await checkLayout('finder-chat')

    await row('w2 prover').click()
    await turn(1).getByText('w2 speaking').waitFor()
    const started = lines.first()
    await started.getByText('Kovo, which started one prover on each open lead').waitFor()
    await started.getByRole('button', { name: 'Brief' }).click()
    await started.getByText('END OF BRIEF').waitFor()
    assert.equal(await turns.locator('[data-system][data-failed]').count(), 1)
    await turns.evaluate(el => void (el.scrollTop = 0))
    await checkLayout('prover-chat')
    await started.getByRole('link', { name: /^lead #12/ }).click()
    await page.getByRole('heading', { name: 'start the agent' }).waitFor()
    await page.getByText('You are a sub-agent.').waitFor()
    await checkLayout('agent-start')
    await backToChat()
    await started.getByRole('link', { name: 'w1 finder: src/items' }).click()
    await turn(1).getByText('w1 speaking').waitFor()
  })

  await t.test('the end of the loop opens to its four steps, each with its page', async () => {
    await page.goto(`${origin}/runs/${endedRunId}?open=continuous_loop`)
    const end = row('End the loop')
    await end.waitFor()
    assert.match(await end.innerText(), /ok\s+deadline/)
    assert.equal(
      await page.locator('[data-row][aria-level="2"]').last().innerText(),
      await end.innerText(),
    )
    assert.equal(await end.getAttribute('aria-expanded'), 'false')
    await end.click()
    const steps = page.locator('[data-row][aria-level="3"]')
    await steps.first().waitFor()
    const names = steps.locator('[role=gridcell]:first-child')
    assert.deepEqual(await names.allTextContents(), [
      'record why it stopped',
      'stop the remaining agents',
      'settle open proof attempts',
      'save the results',
    ])
    assert.deepEqual(await steps.locator('[data-result]').allTextContents(), [
      ...['deadline', '2 agents', '1 rejected', '2 untested, 1 open lead'],
    ])
    await checkLayout('end-the-loop')
    const opened = async (name: string) => {
      await row(name).click()
      await page.getByRole('heading', { name }).waitFor()
      await checkLayout(`end-${name.replaceAll(' ', '-')}`)
      const text = await page.getByTestId('timeline-step').innerText()
      await closeStep()
      return text
    }
    assert.match(await opened('record why it stopped'), /The run’s deadline passed\./)
    const agents = await opened('stop the remaining agents')
    assert.match(agents, /w1\s+finder: src\/items\s+stopped\s+deadline/)
    assert.match(agents, /w2\s+prover: lead #12 POST \/api\/orgs/)
    assert.match(
      await opened('settle open proof attempts'),
      /rejected in round 1: missing_host_victim_canary/,
    )
    const results = await opened('save the results')
    assert.match(
      results,
      /Endpoints never tested, 2[^]*POST \/api\/items[^]*Leads no agent settled, 1/,
    )
  })

  await t.test('a fresh-context restart is a system line at its place in the chat', async () => {
    await row('Root (2 turns)').click()
    const line = turn(2).locator('[data-system=context_restarted]')
    await line.getByText('The conversation got too long for the model.').waitFor()
    const reply = turn(2).locator('[data-from=agent]')
    assert.ok((await line.boundingBox())!.y < (await reply.boundingBox())!.y)
    await line.getByRole('button', { name: 'Carried over' }).click()
    await line.getByText('checkpoint ledger: /kovo-scratch/checkpoints/r1.md').waitFor()
    await checkLayout('chat-restart')
    await line.getByRole('link', { name: 'restart with a fresh context' }).click()
    await page.getByRole('heading', { name: 'restart with a fresh context' }).waitFor()
    await checkLayout('restart-page')
  })
  assert.deepEqual(pageErrors, [])
})
