/**
 * How the run viewer loads a long chat: one pass over a transcript per request, long texts folded only once every login is
 * out of them, the newest turns first and the next ones ahead of the reader (<10s, no browser, no Docker, no LLM).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test, { type TestContext } from 'node:test'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
import { openLoopTimeline } from '../src/server/observability/loop-timeline.ts'
import { PostLoopStepAttempt } from '../src/server/observability/post-loop-timeline.ts'
import { reviewFailureOf } from '../src/server/orchestration/review-failure.ts'
import { reviewTranscriptDir } from '../src/server/orchestration/reviewer-conversation.ts'
import { createSessionQuery } from '../src/server/session-query/index.ts'
import { Store } from '../src/server/store.ts'
import { RunViewer } from '../tools/run-viewer/server/app.ts'
import { previewOf } from '../tools/run-viewer/server/long-text.ts'
import {
  type FoldedText,
  type LongText,
  sizeText,
  type WholeText,
} from '../tools/run-viewer/shared.ts'
import {
  type ChatState,
  openChatFeed,
  turnsToPrefetch,
  unloadedTurns,
} from '../tools/run-viewer/ui/run-timeline/chat-feed.ts'
import type {
  AgentChat,
  ChatStep,
  LoopStepPage,
} from '../tools/run-viewer/ui/run-timeline/shown-answers.ts'

const LOGIN = 'planted-login-7f3a9c21e4b8d605'
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const ORIGIN = 'https://app-a.example.test'
const TURNS = 150

/** 1,024 characters is where a preview ends, so a login that starts at 1,010 lies across that cut. */
const planted = (what: string): string =>
  `${what} `.padEnd(1_010, '.') + LOGIN + ' and on.'.repeat(400)
const isClean = (text: string): boolean => !text.includes(LOGIN.slice(0, 8))

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-chat-lazy-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A Root of 150 turns, each with the login across the cut of every text but the short reply of the odd ones. */
async function recordLoop(store: Store, runId: string): Promise<string> {
  let now = 1_700_000_000_000
  const clock = { wallNow: () => (now += 5), monotonicNow: () => (now += 5) }
  const file = randomUUID()
  const loop = openLoopTimeline(store, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({
    directory: store.directory,
    sessionId: file,
  })
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  for (let turn = 1; turn <= TURNS; turn += 1) {
    root.beginTurn(turn)
    loop.hostMessage({ sessionId: 'root', role: 'user', text: () => planted(`message ${turn}`) })
    // Every turn uses the same call ID, so a result given to the wrong turn would show.
    const call = { id: 'call_0', function: { name: 'bash' } }
    await root.ask(turn, async () => ({
      ...{ model: 'mock-model', finishReason: 'tool_calls', toolCalls: [call] },
      usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
    }))
    await root.tool(call, async () => ({ exitCode: 0, text: '' }))
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: 'root', turn, turnsExecuted: turn },
      thinking: planted(`reasoning ${turn}`),
      text: turn % 2 ? `short reply ${turn}` : planted(`reply ${turn}`),
      entries: [
        {
          ...{ callId: call.id, tool: 'bash', arguments: { command: planted(`command ${turn}`) } },
          result: planted(`output ${turn}`),
        },
      ],
    })
  }
  await transcript.close()
  return file
}

/** One review of three turns. */
async function recordReview(store: Store, runId: string): Promise<void> {
  const attempt = new PostLoopStepAttempt(store, runId, liveHostRuntime, String)
  const review = attempt.review(reviewFailureOf)
  const packet = { leadId: 'a', packetSha256: 'sha-a' }
  const caseFile = planted('case file')
  review.planning(
    () => [packet],
    () => ({
      leads: [
        {
          ...{ leadId: 'a', source: 'stored_lead', operation: 'POST /a', origin: null },
          vulnClass: null,
          decision: { kind: 'reviewed', review: 'source_only', packetSha256: 'sha-a' },
        },
      ],
      cases: [{ ...packet, system: planted('instructions'), caseFile }],
    }),
  )
  review.opened(packet)
  const file = review.transcriptFile
  const transcript = createV9DurableTranscriptWriter({
    ...{ directory: reviewTranscriptDir(store.directory, runId), sessionId: file },
  })
  for (const index of [0, 1, 2]) {
    const branch = 'reviewer.sha-a'
    review.turn({
      ...{ ...packet, startedAt: 1_000 + index, durationMs: 1 },
      hostMessages: [planted(`host message ${index}`)],
      transcript: { file, branch, index },
      outcome: {
        ...{ kind: 'served', model: 'mock-model', finishReason: 'tool_calls', toolCallCount: 1 },
        ...{ inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
      },
    })
    transcript.recordTurn({
      ...{ assetId: 'reviewer', branchId: branch, turn: index, turnsExecuted: index + 1 },
      text: planted(`review reply ${index}`),
      entries: [
        {
          ...{ callId: 'call_0', tool: 'bash', arguments: { command: planted(`look ${index}`) } },
          result: planted(`seen ${index}`),
        },
      ],
    })
  }
  await transcript.close()
  review.settled(packet, { kind: 'settled', result: { kind: 'no_violation' } })
  review.ended(null)
}

async function openRun(t: TestContext) {
  const dataDir = tempDir(t)
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN] },
  })
  const persona = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'Owner' },
    ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: LOGIN, canaryMarkers: [] },
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'A long run' },
    ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const file = await recordLoop(store, runId)
  await recordReview(store, runId)
  store.close()

  const pagesDir = tempDir(t)
  mkdirSync(pagesDir, { recursive: true })
  writeFileSync(join(pagesDir, 'index.html'), '<!doctype html><title>pages</title>')
  const auth = { kind: 'token', token: TOKEN } as const
  const viewer = new RunViewer({ roots: [dataDir], auth, pagesDir, workRoot: tempDir(t) })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const headers = { authorization: `Bearer ${TOKEN}` }
  const get = async <T>(path: string): Promise<T> => {
    const response = await fetch(base + path, { headers })
    const text = await response.text()
    assert.equal(response.status, 200, `${path}: ${text}`)
    assert.equal(response.headers.get('cache-control'), 'no-store')
    assert.ok(isClean(text), `${path} shows a part of the login`)
    return JSON.parse(text) as T
  }
  const timeline = `/api/runs/${runId}/timeline`
  const chat = (agentId: string, start: number, end: number | null) =>
    get<AgentChat>(
      `${timeline}/agents/${agentId}?start=${start}${end === null ? '' : `&end=${end}`}`,
    )
  const step = (stepId: string) => get<LoopStepPage>(`${timeline}/${stepId}`)
  return { dataDir, runId, file, base, headers, timeline, get, chat, step }
}

/** Runs `ask`, and says how often a transcript was opened and scanned meanwhile. */
async function countingScans<T>(t: TestContext, ask: () => Promise<T>) {
  const { prepare } = DatabaseSync.prototype
  let scans = 0
  const spy = t.mock.method(
    DatabaseSync.prototype,
    'prepare',
    function (this: DatabaseSync, ...args: Parameters<typeof prepare>) {
      if (/\bFROM entries\b/.test(args[0])) scans += 1
      return prepare.apply(this, args)
    },
  )
  const answer = await ask()
  spy.mock.restore()
  return { answer, scans }
}

const detailOf = <K extends ChatStep['detail']['kind']>(steps: readonly ChatStep[], kind: K) => {
  const found = steps.find(({ detail }) => detail.kind === kind)
  assert.ok(found, kind)
  return found.detail as Extract<ChatStep['detail'], { kind: K }>
}
const saved = <T>(
  from: { kind: 'saved'; value: T } | { kind: 'unavailable'; reason: string },
): T => {
  assert.ok(from.kind === 'saved', JSON.stringify(from))
  return from.value
}
function folded(text: LongText | null | undefined): FoldedText {
  assert.ok(text && typeof text === 'object', `folded: ${JSON.stringify(text)?.slice(0, 80)}`)
  return text
}

test('the viewer loads a long chat in one read, folded, and gives each text whole', async t => {
  const run = await openRun(t)
  /** The recorded text without the login; `said` is how it starts. */
  const whole = async (text: LongText | null | undefined, said: string): Promise<string> => {
    const { preview, bytes, href } = folded(text)
    assert.ok(preview.startsWith(said), `${said}: ${preview.slice(0, 40)}`)
    assert.ok(preview.length <= 1_024)
    const { text: all } = await run.get<WholeText>(href)
    assert.equal(bytes, Buffer.byteLength(all))
    return all
  }
  /** What `planted(said)` is without the login: all of the text around it, and one mark in its place. */
  const assertAllOf = (all: string, said: string) => {
    const [before, after] = planted(said).split(LOGIN) as [string, string]
    assert.ok(all.startsWith(before) && all.endsWith(after), `${said} is complete`)
    const mark = all.slice(before.length, all.length - after.length)
    assert.match(mark, /^\S{1,40}$/, `${said}: one mark where the login was`)
  }

  await t.test('20 turns are one scan of the transcript, each with its own call', async t => {
    const { answer, scans } = await countingScans(t, () => run.chat('root', -20, null))
    assert.equal(scans, 1)
    assert.deepEqual(
      answer.turns.map(({ position }) => position),
      Array.from({ length: 20 }, (_, index) => TURNS - 19 + index),
    )
    for (const { position, steps } of answer.turns) {
      const { arguments: given } = saved(detailOf(steps, 'tool_called').saved)
      assert.ok(folded(given).preview.startsWith(`command ${position} `))
    }
  })

  await t.test('a batch reads each turn as if alone', () => {
    const query = createSessionQuery(run.dataDir)
    const id = parseSessionId(run.file)!
    const at = (branchTurn: number) => ({ branchId: 'root', branchTurn })
    const refs = [at(9), at(7), at(999), at(9)]
    const turnsOf = (some: typeof refs) => {
      const read = query.turns(id, some)
      assert.ok(read.ok)
      return read.value
    }
    const together = turnsOf(refs)
    assert.deepEqual(
      together,
      refs.map(ref => turnsOf([ref])[0]),
    )
    const outputs = together.map(read => {
      assert.ok(read.kind === 'read')
      const [result] = read.turns.flatMap(turn => turn.toolCalls.map(call => call.result))
      return result?.kind === 'returned' ? result.text.split(' .')[0] : null
    })
    assert.deepEqual(outputs, ['output 9', 'output 7', null, 'output 9'])
  })

  await t.test(
    'a login across the cut is gone from the preview and from the whole text',
    async () => {
      const { turns } = await run.chat('root', 9, 10)
      const { steps } = turns[0]!
      const { reasoning, reply } = saved(detailOf(steps, 'model_asked').saved)
      const { texts } = detailOf(steps, 'updates_read')
      for (const [text, said] of [
        [texts[0], 'message 10'],
        [reasoning, 'reasoning 10'],
        [reply, 'reply 10'],
      ] as const)
        assertAllOf(await whole(text, said), said)
      const { arguments: given } = saved(detailOf(steps, 'tool_called').saved)
      const args = JSON.parse(await whole(given, 'command 10')) as { command: string }
      assertAllOf(args.command, 'command 10')
    },
  )

  await t.test('a short text is sent whole', async () => {
    const { turns } = await run.chat('root', 8, 9)
    const { reply } = saved(detailOf(turns[0]!.steps, 'model_asked').saved)
    assert.equal(reply, 'short reply 9')
  })

  await t.test('the step panel folds the same texts, from one scan', async t => {
    const { turns } = await run.chat('root', 9, 10)
    const { stepId } = turns[0]!.steps.find(({ row }) => row.kind === 'tool_called')!.row
    const { answer, scans } = await countingScans(t, () => run.step(stepId))
    assert.equal(scans, 1)
    assert.ok(answer.detail.kind === 'tool_called')
    const { arguments: given, output } = saved(answer.detail.saved)
    assertAllOf(await whole(output, 'output 10'), 'output 10')
    const args = JSON.parse(await whole(given, '{\n  "command": "command 10')) as {
      command: string
    }
    assertAllOf(args.command, 'command 10')
  })

  await t.test('a reviewer chat and its steps do too', async t => {
    const { phases } = await run.get<{
      phases: { kind: string; passes?: { leads: { reviewId: string }[] }[] }[]
    }>(run.timeline)
    const reviewId = phases.find(({ kind }) => kind === 'post_loop')!.passes![0]!.leads[0]!.reviewId
    const { answer, scans } = await countingScans(t, () => run.chat(reviewId, -8, null))
    assert.equal(scans, 1)
    assert.equal(answer.turns.length, 3)
    const { opening } = answer.review!
    assert.ok('caseFile' in opening)
    assertAllOf(await whole(opening.caseFile, 'case file'), 'case file')
    assertAllOf(await whole(opening.system, 'instructions'), 'instructions')
    const { steps } = answer.turns[1]!
    assertAllOf(
      await whole(detailOf(steps, 'updates_read').texts[0], 'host message 1'),
      'host message 1',
    )
    const { reply } = saved(detailOf(steps, 'model_asked').saved)
    assertAllOf(await whole(reply, 'review reply 1'), 'review reply 1')
    const { stepId } = steps.find(({ row }) => row.kind === 'tool_called')!.row
    const page = await countingScans(t, () => run.step(stepId))
    assert.equal(page.scans, 1)
    assert.ok(page.answer.detail.kind === 'tool_called')
    assertAllOf(await whole(saved(page.answer.detail.saved).output, 'seen 1'), 'seen 1')
  })

  await t.test(
    'a text is served under the rules of its chat, and an unknown one is not found',
    async () => {
      const { turns } = await run.chat('root', 9, 10)
      const { reply } = saved(detailOf(turns[0]!.steps, 'model_asked').saved)
      const { href } = folded(reply)
      assert.equal((await fetch(run.base + href)).status, 401)
      const unknown = `${run.timeline}/agents/root?start=9&end=10&text=${'0'.repeat(64)}`
      assert.equal((await fetch(run.base + unknown, { headers: run.headers })).status, 404)
    },
  )

  /** A chat pane: turns of these heights under each other, and the reader's place kept as the page keeps it. */
  const openPane = async (firstTurn: number | null) => {
    const HEIGHT = 300
    const view = { scrollTop: 0, clientHeight: 600, scrollHeight: 0 }
    const asked: string[] = []
    let state: ChatState = { kind: 'loading' }
    let changed = Promise.withResolvers<void>()
    const feed = openChatFeed({
      firstTurn,
      load: (start, end) => {
        asked.push(`${start}:${end ?? ''}`)
        return run.chat('root', start, end)
      },
      onChange: next => {
        const before = loadedIn(state)
        state = next
        const after = loadedIn(next)
        view.scrollHeight = after.length * HEIGHT
        if (!before.length)
          view.scrollTop =
            firstTurn === null
              ? view.scrollHeight - view.clientHeight
              : after.indexOf(firstTurn) * HEIGHT
        else view.scrollTop += (before[0]! - after[0]!) * HEIGHT
        changed.resolve()
        changed = Promise.withResolvers<void>()
      },
    })
    const loadedIn = (from: ChatState): number[] =>
      from.kind === 'ready' ? from.chat.turns.map(({ position }) => position) : []
    const chat = () => {
      assert.ok(state.kind === 'ready' && state.problem === null)
      return state.chat
    }
    /** The turn at the top edge, and how far into it. */
    const reading = () => loadedIn(state)[0]! + view.scrollTop / HEIGHT
    /** Loads what the page would ask for by itself at this place. */
    const settle = async () => {
      for (;;) {
        const [which] = turnsToPrefetch(chat(), view)
        if (!which) return
        const place = reading()
        const done = changed.promise
        feed.ask(which)
        await done
        assert.equal(reading(), place, 'what loads does not move the reader')
      }
    }
    await changed.promise
    return { view, asked, chat, reading, settle }
  }

  await t.test(
    'scrolling up through 150 turns never waits at an edge and never jumps',
    async () => {
      const pane = await openPane(null)
      assert.deepEqual(pane.asked, ['-8:'], 'the first screen comes first')
      assert.equal(pane.chat().turns.at(-1)?.position, TURNS)
      await pane.settle()
      while (pane.reading() > 1) {
        pane.view.scrollTop = Math.max(0, pane.view.scrollTop - pane.view.clientHeight)
        const isStart = unloadedTurns(pane.chat()).earlier === 0
        assert.ok(isStart || pane.view.scrollTop > 0, 'turns are there before the reader is')
        await pane.settle()
      }
      assert.deepEqual(
        pane.chat().turns.map(({ position }) => position),
        Array.from({ length: TURNS }, (_, index) => index + 1),
      )
    },
  )

  await t.test(
    'a link to turn 3 of 150 loads the turns around it, then goes on below',
    async () => {
      const pane = await openPane(3)
      assert.deepEqual(pane.asked, ['0:8'])
      assert.equal(pane.reading(), 3)
      await pane.settle()
      assert.equal(pane.reading(), 3)
      assert.ok(unloadedTurns(pane.chat()).later > 100, 'the rest stays unloaded')
      const middle = await openPane(75)
      assert.deepEqual(middle.asked, ['70:78'])
      await middle.settle()
      const { earlier, later } = unloadedTurns(middle.chat())
      assert.equal(middle.reading(), 75)
      assert.ok(earlier < 70 && later < TURNS - 78, 'both sides are ready')
    },
  )
})

test('a preview keeps six lines or 1,024 characters, and never half a character', () => {
  const lines = (count: number) =>
    Array.from({ length: count }, (_, i) => `line ${i + 1}`).join('\n')
  assert.equal(previewOf(lines(6)), null)
  assert.equal(previewOf(`${lines(6)}\n`), null, 'a last line break hides nothing')
  assert.equal(previewOf(lines(7)), lines(6))
  assert.equal(previewOf('x'.repeat(1_024)), null)
  assert.equal(previewOf('x'.repeat(1_025)), 'x'.repeat(1_024))
  assert.equal(previewOf(`${'x'.repeat(1_023)}😀 and on`), 'x'.repeat(1_023))
  assert.deepEqual([812, 41 * 1_024, 3 * 1_024 ** 2].map(sizeText), [
    '812 bytes',
    '41 KB',
    '3.0 MB',
  ])
})
