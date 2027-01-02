/** Results, proofs and the post-loop review on the run viewer's timeline page, in a real browser. */
import { statedAs } from '../helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { Locator } from '@playwright/test'
import { createV9DurableTranscriptWriter } from '../../src/server/engine/live-transcript-writer.ts'
import {
  failedWith,
  type CallDetail,
  type CallFacts,
  type CallOutput,
} from '../../src/server/observability/loop-call-facts.ts'
import { openLoopTimeline } from '../../src/server/observability/loop-timeline.ts'
import { PostLoopStepAttempt } from '../../src/server/observability/post-loop-timeline.ts'
import { reviewTranscriptDir } from '../../src/server/orchestration/reviewer-conversation.ts'
import type { Store } from '../../src/server/store.ts'
import { openReviewRun, reviewed } from '../helpers/review-steps-run.ts'
import { ORIGIN, openRunTimelineViewer } from '../helpers/run-timeline-viewer.ts'
import { settleUi } from './_gates.ts'
import { resolveSharedChromium } from './shared-browser-fixture.ts'

/** One Root turn with a call of every kind, each with the facts the engine hands the recorder. */
async function recordResults(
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
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const scratch = join(dataDir, 'scratch', runId, 'timeline')
  mkdirSync(scratch, { recursive: true })
  const save = (name: string, text: string) => {
    writeFileSync(join(scratch, name), text)
    return { path: `timeline/${name}`, bytes: text.length }
  }
  const request = (persona: string, method: string, path: string, status: number) => ({
    ...{ exchangeId: randomUUID(), persona, method, path, status },
  })
  const script = save(
    'p1.js',
    "await kovo.probe(() => kovo.user('user_b').fetch('/api/items/7'))\n",
  )
  const proof = (proofId: string): CallDetail => ({
    ...{ kind: 'proof', proofId, script, oracle: 'bola', mode: 'read' },
    ...{ target: 'GET /api/items/:id', leads: [] },
    requests: {
      kind: 'recorded',
      round1: [
        request('user_a', 'GET', '/api/items/7', 200),
        request('user_b', 'GET', '/api/items/7', 403),
      ],
      round2: [request('user_a', 'GET', '/api/items/8', 200)],
    },
  })
  const calls: {
    id: string
    name: string
    args: Record<string, unknown>
    run: (facts: CallFacts) => CallOutput
  }[] = []
  const call = (
    id: string,
    args: Record<string, unknown>,
    run: (facts: CallFacts) => CallOutput,
    name = 'bash',
  ) => calls.push({ id, name, args, run })
  call('call_probe', { command: 'kovo-run' }, facts => {
    facts.describe(() => ({
      ...{ kind: 'probe', roundId: 'r1', script, consoleLines: 2 },
      requests: [request('user_a', 'GET', '/api/items', 200)],
    }))
    return { exitCode: 0, text: '' }
  })
  call('call_rejected', { command: 'kovo-run --oracle bola' }, facts => {
    facts.describe(() => proof('p1'))
    const reasonCode = 'missing_host_victim_canary'
    const witness = { kind: 'none', round: 1, stage: 'settlement' } as const
    facts.settle(() => ({ kind: 'result', result: { kind: 'rejected', reasonCode, witness } }))
    return { exitCode: 1, text: '' }
  })
  call('call_confirmed', { command: 'kovo-run --oracle bola' }, facts => {
    facts.describe(() => proof('p2'))
    const own = { receiptId: 'receipt-1', scored: true }
    const also = { oracle: 'ssti', receiptId: 'receipt-2', scored: true }
    const result = { kind: 'confirmed', ...own, alsoConfirmed: [also] } as const
    facts.settle(() => ({ kind: 'result', result }))
    return { exitCode: 0, text: '' }
  })
  call('call_crashed', { command: 'kovo-run --oracle bola' }, facts => {
    facts.describe(() => proof('p3'))
    facts.settle(() => failedWith('ProofScriptError', 'TypeError: no such field', 'script_error'))
    return { exitCode: 1, text: '' }
  })
  call('call_shell', { command: 'kovo-board claim 5; exit 1' }, facts => {
    facts.describe(() => ({ kind: 'shell' }))
    return { exitCode: 1, text: '' }
  })
  call(
    'call_finish',
    { disposition: 'verified' },
    facts => {
      const reason = 'sub-worker results not delivered yet (active_children=2)'
      facts.settle(() => ({ kind: 'result', result: { kind: 'held_back', reason } }))
      return { exitCode: 0, text: '' }
    },
    'finish_scan',
  )
  root.beginTurn(1)
  const toolCalls = calls.map(({ id, name }) => ({ id, function: { name } }))
  const usage = { inputTokens: 900, cachedInputTokens: 0, outputTokens: 80, costUsd: 0.001 }
  await root.ask(1, async () => {
    now += 700
    return { model: 'mock-model', finishReason: 'tool_calls', toolCalls, usage }
  })
  for (const { id, name, run } of calls)
    await root.tool({ id, function: { name } }, async facts => {
      const output = run(facts)
      now += 150
      if (id === 'call_shell')
        await root.relayed(
          { builtin: 'kovo-board', argv: ['claim', '5'], stdin: undefined, save },
          async own => {
            now += 20
            const move = { kind: 'claimed', seq: 5, route: 'GET /api/items/:id' } as const
            own.describe(() => ({ kind: 'leads_board', leads: [move] }))
            return { exitCode: 0, text: 'claimed #5' }
          },
        )
      now += 100
      return output
    })
  transcript.recordTurn({
    ...{ assetId: 'root', branchId: 'root', turn: 1, turnsExecuted: 1, text: 'Trying it all' },
    entries: calls.map(({ id, name, args }) => ({
      ...{ callId: id, tool: name, arguments: args, result: `output of ${id}` },
    })),
  })
  await transcript.close()
}

/** A close that chose its leads, recorded through the real recorder on a hand-moved clock. */
function recordChosenLeads(
  sink: ConstructorParameters<typeof PostLoopStepAttempt>[0],
  runId: string,
) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const took = <T>(ms: number, value: T) => {
    now += ms
    return value
  }
  const timeline = new PostLoopStepAttempt(sink, runId, clock, String)
  const operationKey = 'POST /api/orgs/{id}/api-keys/rotate'
  const seen = { oracle: 'access_control', origin: ORIGIN, operationKey, reasonCode: 'no_control' }
  const dropped = { ...seen, disposition: 'dropped' as const, unregisteredCode: null }
  const targets = [
    {
      ...{ origin: ORIGIN, responses: 1204, timeouts: 2, throttled: 3, tarpitExempt: 0 },
      ...{ recoveries: 1, quarantined: false },
    },
  ]
  timeline.coverage(
    () => took(12, undefined),
    () => targets,
  )
  const lead = (id: string) => ({
    ...{ ...seen, id, admitClass: 'premise_gap', rejectCode: 'no_control' },
    ...{ kisSnapshotId: `snapshot-${id}`, operatorDisposition: 'open' },
  })
  timeline.attempts(() =>
    took(340, {
      ...{ evaluated: 4, unreadable: 0 },
      selection: {
        decisions: [
          { ...seen, kisSnapshotId: 's1', probeExchangeId: 'x1', disposition: 'kept' },
          { ...seen, kisSnapshotId: 's2', probeExchangeId: 'x2', disposition: 'alternate' },
          {
            ...{ ...dropped, kisSnapshotId: 's3', probeExchangeId: 'x3' },
            dropReason: 'probe_not_live_2xx',
          },
          {
            ...{ ...dropped, kisSnapshotId: 's4', probeExchangeId: null },
            ...{ dropReason: 'reject_code_unregistered', unregisteredCode: 'newer_code' },
          },
        ],
      },
    }),
  )
  const endSave = timeline.savingLeads()
  took(8, null)
  endSave({ kind: 'reconciled', leads: [lead('new')] }, [lead('old')], null)
  timeline.boardLeads(() =>
    took(3, {
      leads: [
        {
          ...{ id: 'm1', area: 'src/keys', origin: ORIGIN, route: operationKey, routePath: null },
          ...{ oracle: 'intra_tenant_rbac', text: 'The handler never checks the role.' },
        },
      ],
      posts: [{ id: 'm1', body: '[board_lead w1 (prover) @ src/keys]\nThe handler' }],
    }),
  )
}

/** A review of three leads through the real recorder: a corrected flaw, a cleared lead, and one the budget refused. */
async function recordReview(store: Store, runId: string) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const attempt = new PostLoopStepAttempt(store, runId, clock, String)
  const review = attempt.review(() => 'failed_budget')
  review.reviewersReady(() => ({
    ...{ model: 'mock-model', lanes: 3, maxWallMs: 600_000, deadlineMs: now + 600_000 },
    budget: { limitUsd: 0.25, spentUsd: 0.2, remainingUsd: 0.05 },
  }))
  const packets = ['flaw', 'cleared', 'refused'].map(leadId => ({
    ...{ leadId, packetSha256: `sha-${leadId}` },
  }))
  review.planning(
    () => packets,
    cases => ({
      leads: cases.map(({ leadId, packetSha256 }) => ({
        ...{ leadId, source: 'board_post', operation: `POST /${leadId}/{id}`, origin: ORIGIN },
        ...{
          vulnClass: 'rbac',
          decision: { kind: 'reviewed', review: 'source_only', packetSha256 },
        },
      })),
      cases: cases.map(packet => ({
        ...{ ...packet, system: 'Review the source.' },
        caseFile: `CASE FILE of ${packet.leadId}\n${'one line of the case file\n'.repeat(20)}`,
      })),
    }),
  )
  review.leadOrigins(() =>
    packets.map(({ leadId }) => ({
      ...{ leadId, agent: 'w1 (prover)', from: { kind: 'board_post' } },
    })),
  )
  const [flaw, cleared, refused] = packets
  for (const packet of packets) review.opened(packet)
  const file = review.transcriptFile
  const transcript = createV9DurableTranscriptWriter({
    ...{ directory: reviewTranscriptDir(store.directory, runId), sessionId: file },
  })
  const verdict = { ...statedAs('high') }
  for (const [index, name, args, result] of [
    [0, 'bash', { command: 'cat src/keys.js' }, 'the source'],
    [1, 'submit_verdict', {}, 'reasoning is missing'],
    [2, 'submit_verdict', verdict, 'accepted'],
  ] as const) {
    const ref = { file, branch: 'reviewer.sha-flaw', index }
    now += 900
    review.turn({
      ...{ ...flaw!, startedAt: now - 900, durationMs: 900, transcript: ref, hostMessages: [] },
      outcome: {
        ...{ kind: 'served', model: 'mock-model', finishReason: 'tool_calls', toolCallCount: 1 },
        ...{ inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0.001 },
      },
    })
    transcript.recordTurn({
      ...{ assetId: 'reviewer', branchId: ref.branch, turn: index, turnsExecuted: index + 1 },
      ...{ text: `Reviewer reply ${index + 1}`, thinking: 'Weighing it.' },
      entries: [{ callId: `call-${index}`, tool: name, arguments: args, result }],
    })
    if (index === 1) review.sentBack(flaw!, { transcript: ref, callId: 'call-1', reason: result })
  }
  await transcript.close()
  const lines = { path: 'src/keys.js', startLine: 1, endLine: 4, role: 'unguarded_path' }
  review.verdictGiven(flaw!, () => ({
    ...{ verdict: 'violation', violationConfidence: 'high' },
    reasoning: 'Nothing checks the role.',
    citations: [{ path: lines.path, startLine: 1, endLine: 4, check: null }],
  }))
  const check = review.factChecking(flaw!, [lines])
  await check.watch({ system: 'Check the claims.', user: 'THE CLAIMS' }, async () => ({
    ...{ text: 'They hold.', toolCalls: [], finishReason: 'stop', model: 'mock-model' },
    usage: { inputTokens: 5, cachedInputTokens: 0, outputTokens: 5, costUsd: 0.001 },
  }))
  check.ended({ kind: 'consistent' })
  review.settled(flaw!, { kind: 'settled', result: { kind: 'flaw_source_only' } })
  review.settled(cleared!, { kind: 'settled', result: { kind: 'no_violation' } })
  review.threw(refused!, new Error('Run spend or request budget exceeded.'))
  review.settled(refused!, { kind: 'faulted' })
  review.ended(null)
}

/** A review that waited for the loop to end, and one that failed. */
function recordWait(store: Store, runId: string) {
  const { at, endLoop, openClose } = openReviewRun(store, runId, Date.now())
  const { review, packet, plan, turn, verdict } = openClose()
  const [waited, failed] = [packet('waited'), packet('failed')]
  review.opened(waited)
  turn(waited, 0, 60_000)
  verdict(waited)
  endLoop(120_000)
  at(120_000)
  plan(reviewed('waited'), reviewed('failed'))
  review.settled(waited, { kind: 'settled', result: { kind: 'flaw_source_only' } })
  review.opened(failed)
  const error = new Error('The model went away.')
  turn(failed, 120_000, 150_000, error)
  review.threw(failed, error)
  review.settled(failed, { kind: 'faulted' })
  review.ended(null)
}

test('run timeline page: results and review', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  const viewer = await openRunTimelineViewer(
    t,
    () => chromium.launch(),
    async ({ store, dataDir, newRun }) => {
      const reviewedRunId = newRun('A run that chose its leads')
      recordChosenLeads(store, reviewedRunId)
      const leadsRunId = newRun('A run that reviewed its leads')
      await recordReview(store, leadsRunId)
      const resultsRunId = newRun('A run with results')
      await recordResults(store, dataDir, resultsRunId)
      const waitRunId = newRun('A run with a review that waited')
      recordWait(store, waitRunId)
      return { reviewedRunId, leadsRunId, resultsRunId, waitRunId }
    },
  )
  const { reviewedRunId, leadsRunId, resultsRunId, waitRunId } = viewer.runs
  const {
    origin,
    page,
    pageErrors,
    step,
    closeStep,
    backToChat,
    row,
    colorOf,
    tokenColor,
    backgroundOf,
    tokenBackground,
    assertOnlyLabelWarns,
    checkLayout,
    chat,
    turns,
    turn,
    inUrl,
  } = viewer

  await t.test('results have their own column, beside a waterfall that stays visible', async () => {
    await page.goto(`${origin}/runs/${resultsRunId}?open=continuous_loop.turn0&agent=root`)
    await turn(1).getByText('Trying it all').waitFor()
    const resultOf = (name: string) => row(name).first().locator('[data-result]').innerText()
    assert.equal(await resultOf('Root (1 turn)'), '2 confirmed, 1 failed turn')
    assert.equal(await resultOf('Continuous loop'), '2 confirmed, 1 failed turn')
    for (const name of ['Turn-0', 'Continuous loop', 'Tier 2 policy reviewer']) {
      assert.equal(await row(name).first().getByRole('button').count(), 0, name)
      const arrow = row(name).first().getByRole('gridcell').first().locator('svg')
      assert.equal(await arrow.count(), 1, `${name} keeps its arrow`)
    }
    for (const name of ['Turn-0', 'Run persona auth preflight', 'Tier 2 policy reviewer'])
      assert.equal(await resultOf(name), '', name)

    await page.setViewportSize({ width: 1440, height: 900 })
    await settleUi(page)
    const table = page.getByRole('treegrid')
    assert.ok(await table.evaluate(el => el.scrollWidth <= el.clientWidth), 'no sideways scroll')
    const right = await table.evaluate(el => el.getBoundingClientRect().right)
    const headers = await table
      .getByRole('columnheader')
      .evaluateAll(all =>
        all.map(el => ({ name: el.firstChild?.textContent, box: el.getBoundingClientRect() })),
      )
    assert.deepEqual(
      headers.map(({ name }) => name),
      ['Name', 'Status', 'Result', 'Started', 'Time', 'Waterfall'],
    )
    for (const { name, box } of headers) assert.ok(box.right <= right + 1, name ?? '')
    assert.ok(headers[2]!.box.width >= 150 && headers[5]!.box.width >= 150)
    assert.ok((await turns.boundingBox())!.width >= 420)
    await checkLayout('results-chat')
  })

  await t.test('a rejected proof is no failure; a crashed script is', async () => {
    const card = (id: string) => turns.locator('[data-step]').filter({ hasText: id })
    const rejected = card('rejected: missing_host_victim_canary')
    assert.equal(await rejected.getAttribute('data-failed'), null)
    await rejected.getByText('ok', { exact: true }).waitFor()
    const crashed = turns.locator('[data-step][data-failed]')
    assert.equal(await crashed.count(), 1)
    await crashed.getByText('script_error: TypeError: no such field').waitFor()
    await card('held back').getByText('active_children=2').waitFor()
    const exited = card('exit 1')
    const exitLabel = exited.getByText('exit 1', { exact: true })
    assert.equal(await exitLabel.count(), 1, 'said once')
    assert.equal(await colorOf(exitLabel), await tokenColor('text-warn-text'))
    assert.equal(await exited.getByText('ok', { exact: true }).count(), 0)
    assert.equal(await exited.getAttribute('data-failed'), null)
    assert.equal(await colorOf(exited), await tokenColor('text-fg'))
    const iconOf = (el: Locator) => el.locator('svg').first().innerHTML()
    assert.notEqual(await iconOf(exited), await iconOf(rejected), 'no check icon')
    const relayed = turns.getByRole('list', { name: 'Kovo tools this command called' })
    assert.match(await relayed.innerText(), /use the leads board/)

    const opened = async (link: ReturnType<typeof card>, name: string) => {
      await link.click()
      await step.waitFor()
      await settleUi(page)
      await checkLayout(`results-${name}`)
      return step.innerText()
    }
    const proof = await opened(rejected, 'rejected-proof')
    assert.match(proof, /Result\s+rejected: missing_host_victim_canary/)
    assert.match(proof, /Round 1, 2 requests[^]*user_b[^]*403[^]*Round 2, 1 request/)
    await page.getByText("fetch('/api/items/7')").waitFor()
    await backToChat()
    const confirmed = await opened(card('confirmed').last(), 'confirmed-proof')
    assert.match(confirmed, /Finding\s+bola \(receipt receipt-1\), ssti \(receipt receipt-2\)/)
    await backToChat()
    await opened(crashed, 'crashed-proof')
    await backToChat()
    assert.match(await opened(card('probe the target'), 'probe'), /Requests, 1 request[^]*user_a/)
    await backToChat()
    assert.match(await opened(card('exit 1'), 'shell'), /output of call_shell/)
    await page.getByRole('link', { name: 'use the leads board' }).click()
    await page.getByRole('heading', { name: 'use the leads board' }).waitFor()
    await page.getByText('claimed #5').waitFor()
    await checkLayout('results-relayed-call')
    await page.getByRole('link', { name: 'run a shell command' }).click()
    await page.getByRole('heading', { name: 'run a shell command' }).waitFor()
    await backToChat()
    await turn(1).waitFor()
    assert.equal(inUrl()[0], 'root')
  })

  await t.test('the post-loop review opens to how the leads were chosen', async () => {
    await page.goto(`${origin}/runs/${reviewedRunId}`)
    await row('Tier 2 policy reviewer').getByText('partly recorded').waitFor()
    assert.equal(await page.locator('[data-row]').count(), 3, 'collapsed at first')
    await row('Tier 2 policy reviewer').click()
    await row('Choose the leads to review').click()
    const names = page.locator('[data-row][aria-level="3"] [role=gridcell]:first-child')
    await names.first().waitFor()
    assert.deepEqual(await names.allTextContents(), [
      'record what the run covered',
      'check every rejected proof attempt',
      'save the leads',
      'collect the leads agents posted',
    ])
    await checkLayout('post-loop-open')

    const opened = async (name: string) => {
      await row(name).click()
      await page.getByRole('heading', { name }).waitFor()
      await checkLayout(`post-loop-${name.replaceAll(' ', '-')}`)
      return page.getByTestId('timeline-step').innerText()
    }
    assert.match(await opened('check every rejected proof attempt'), /Rejected attempts/)
    const cells = await page
      .locator('tbody tr')
      .evaluateAll(rows => rows.map(tr => [...tr.children].map(td => td.textContent)))
    assert.deepEqual(
      cells.map(([decision, , reason, , , , , request, snapshot]) => [
        ...[decision, reason, snapshot, request],
      ]),
      [
        ['kept', '—', 's1', 'open'],
        ['alternate (backs a kept lead)', '—', 's2', 'open'],
        [
          ...['dropped', 'The test request never got a successful answer probe_not_live_2xx'],
          ...['s3', 'open'],
        ],
        [
          ...[
            'dropped',
            'Kovo does not know this reject code reject_code_unregistered: newer_code',
          ],
          ...['s4', 'not recorded'],
        ],
      ],
    )
    await page.getByLabel('Show').selectOption('dropped:probe_not_live_2xx')
    assert.deepEqual(await page.locator('tbody tr td:last-child').allTextContents(), ['s3'])
    await page.getByLabel('Show').selectOption('every')
    assert.equal(
      await page.getByRole('link', { name: 'open', exact: true }).first().getAttribute('href'),
      `/runs/${reviewedRunId}?view=exchanges&sel=exchange%3Ax1`,
    )
    await closeStep()
    assert.match(await opened('record what the run covered'), /Coverage saved\s+yes[^]*1,204/)
    await closeStep()
    assert.match(await opened('save the leads'), /Added, 1[^]*snapshot-new[^]*snapshot-old/)
    await closeStep()
    const board = await opened('collect the leads agents posted')
    assert.match(board, /w1 \(prover\)[^]*The handler never checks the role\./)
  })

  await t.test('each reviewed lead has its result, and opens the reviewer’s chat', async () => {
    await page.goto(`${origin}/runs/${leadsRunId}?open=post_loop_review.review_leads`)
    await row('POST /flaw').waitFor()
    const cells = await page
      .locator('[data-row][aria-level="3"]')
      .evaluateAll(rows =>
        rows.map(({ children }) => [...children].slice(0, 3).map(cell => cell.textContent)),
      )
    assert.deepEqual(cells, [
      ['POST /flaw/{id}', 'ok', 'flaw, source only'],
      ['POST /cleared/{id}', 'ok', 'no violation'],
      ['POST /refused/{id}', 'failed', 'budget spent'],
    ])
    for (const container of [row('Review the leads'), row('Tier 2 policy reviewer')])
      await assertOnlyLabelWarns(container, 'some steps failed')
    assert.equal(await colorOf(row('POST /refused')), await tokenColor('text-danger'))
    const refusedBar = row('POST /refused').locator('[data-bar]')
    assert.equal(await backgroundOf(refusedBar), await tokenBackground('bg-danger'))
    assert.equal(await page.locator('[data-failed-turn-mark]').count(), 0, 'steps have no marks')
    await checkLayout('post-loop-leads')

    const chat = page.getByTestId('agent-chat')
    await row('POST /flaw').click()
    await chat.getByRole('heading', { name: 'review: POST /flaw/{id}' }).waitFor()
    await chat.getByText('Kovo did not prove it in the loop').waitFor()
    await checkLayout('post-loop-flaw-chat')
    const said = await chat.innerText()
    let from = 0
    for (const text of [
      ...['CASE FILE of flaw', 'Reviewer reply 1', 'Verdict sent back for correction'],
      ...['reasoning is missing', 'Reviewer reply 3', 'Nothing checks the role.'],
      ...['The cited lines support the claims.', 'They hold.', 'For the team only', 'w1 (prover)'],
    ]) {
      const at = said.indexOf(text, from)
      assert.ok(at >= from, `${text} is missing or out of order`)
      from = at
    }
    await chat.locator('a[data-step]').first().click()
    await page.getByRole('heading', { name: 'bash' }).waitFor()
    assert.match(await page.getByTestId('timeline-step').innerText(), /the source/)
    await backToChat()
    await chat.getByRole('button', { name: 'Close chat' }).click()

    await row('POST /cleared').click()
    await chat.getByRole('heading', { name: 'review: POST /cleared/{id}' }).waitFor()
    await checkLayout('post-loop-cleared-chat')
    await row('POST /refused').click()
    await chat.getByText('Run spend or request budget exceeded.').waitFor()
    await chat.getByText('No turn of the reviewer was recorded.').waitFor()
    await checkLayout('post-loop-refused-chat')
  })

  await t.test('only waiting is light gray, beside green and red bars', async () => {
    const id = await (async () => {
      await page.goto(`${origin}/runs/${waitRunId}?open=post_loop_review.review_leads`)
      return row('POST /waited').getAttribute('data-row')
    })()
    const open = `post_loop_review.review_leads.${id!.replaceAll('.', '*')}`
    await page.goto(`${origin}/runs/${waitRunId}?open=${encodeURIComponent(open)}`)
    const wait = row('Waiting for the loop to end').locator('[data-bar]')
    await wait.waitFor()
    for (const colorScheme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme })
      await settleUi(page)
      const gray = await tokenBackground('bg-fg-subtle/35')
      assert.equal(await backgroundOf(wait), gray)
      for (const name of ['Tier 2 policy reviewer', 'Review the leads']) {
        await row(name).getByText('some steps failed').waitFor()
        const bar = row(name).locator('[data-bar]')
        assert.equal(await backgroundOf(bar), await tokenBackground('bg-ok'), name)
      }
      const failed = row('POST /failed').locator('[data-bar], [data-bar-part=work]').last()
      assert.equal(await backgroundOf(failed), await tokenBackground('bg-danger'))
    }
    await checkLayout('review-waiting')
  })
  assert.deepEqual(pageErrors, [])
})
