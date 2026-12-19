/**
 * Cross-worker shared facts on the run's `SwarmBoard` (`kovo-board fact`, <1s, hermetic):
 *   - the fact plane is REQUIRED: `postFact` throws until it is bound (fail closed) and a second binding throws;
 *   - Kovo-held values are exact-value scrubbed before the fact lands in memory (siblings + mirror see placeholders);
 *   - exact-text dedup (a repeat is a counted no-op), sibling delivery (never the poster, never a `lead`);
 *   - `SharedFactMirror` holds pre-plane facts and writes `shared-facts.jsonl` in post order with full `redact()`;
 *   - the shared-plane README documents the file;
 *   - Gate 5 (C54 M5): a worker's opening turn reads the live loop's role-scoped board view: a fresh spawn sees sibling
 *     facts + its own DMs and never a foreign DM or a Root-only note; a checkpoint resume re-reads only its OWN events
 *     on top of that view, and each session stays append-only (zero KV-prefix drift). The verify / audit opening tails
 *     state the fact-vs-note visibility; the static heads stay untouched.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  renderSharedPlaneReadme,
  SHARED_FACTS_FILE,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SharedFactMirror } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import {
  buildBoardVaultScrubber,
  renderSwarmBoardEvent,
  SwarmBoard,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SESSION_OPENING_TAIL } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/worker-activity.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const VAULT = [{ value: 'hunter2-persona-pass', placeholder: '[persona:alice:secret]' }]

describe('SwarmBoard shared facts', () => {
  it('fails closed until the fact plane is bound; binds exactly once', () => {
    const b = new SwarmBoard(() => undefined)
    assert.throws(() => b.postFact('w1', 'x'), /no vault scrubber bound/)
    assert.equal(b.head, 0, 'nothing reached the board')
    const plane = { scrubber: buildBoardVaultScrubber([]), count: () => {}, mirror: () => {} }
    b.bindFactPlane(plane)
    assert.throws(() => b.bindFactPlane(plane), /already bound/)
    b.dispose()
  })

  it('exact-scrubs vault values, dedups exact text and delivers to siblings only', () => {
    const { board: b, mirrored, counters } = factBoundBoard({ secrets: VAULT })
    assert.equal(counters.get('board.vault_scrubber_exact_values'), 1)
    const posted = runKovoBoardCommand(
      b,
      'w1',
      ['fact', 'login', 'uses', 'hunter2-persona-pass'],
      undefined,
    )
    assert.equal(posted.exitCode, 0, posted.text)
    assert.match(posted.text, /^posted fact #1 .*shared-facts\.jsonl/)
    const again = runKovoBoardCommand(
      b,
      'w1',
      ['fact', 'login uses hunter2-persona-pass'],
      undefined,
    )
    assert.match(again.text, /already on the board/)
    assert.equal(counters.get('board.fact_duplicate'), 1)
    assert.equal(counters.get('board.fact_posted'), 1)
    const line = '#1 fact (w1) login uses [persona:alice:secret]'
    assert.deepEqual(b.readDeltaSince(0).events.map(renderSwarmBoardEvent), [line])
    assert.deepEqual(mirrored, [
      { seq: 1, workerId: 'w1', text: 'login uses [persona:alice:secret]' },
    ])
    assert.deepEqual(b.readScopedDeltaFor('w2', 0).events.map(renderSwarmBoardEvent), [line])
    assert.equal(counters.get('board.fact_delivered'), 1)
    assert.deepEqual(
      b.readScopedDeltaFor('w1', 0).events,
      [],
      'the poster never re-reads its own fact',
    )
    const [e] = b.readDeltaSince(0).events
    assert.ok(e?.kind === 'note' && e.audience === 'fact', 'a fact is never a lead')
    b.dispose()
  })

  it('mirrors held and live facts to shared-facts.jsonl with full redact()', () => {
    const hostDir = mkdtempSync(join(tmpdir(), 'shared-facts-'))
    try {
      const mirror = new SharedFactMirror(VAULT)
      mirror.append({
        seq: 1,
        workerId: 'w1',
        text: 'early token ghp_abcdefghijklmnopqrstuvwxyz0123456789',
      })
      mirror.bindPlane({ hostDir, mountedAt: hostDir })
      mirror.append({ seq: 2, workerId: 'w2', text: 'pass hunter2-persona-pass' })
      const rows = readFileSync(join(hostDir, SHARED_FACTS_FILE), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as { seq: number; workerId: string; text: string })
      assert.deepEqual(
        rows.map(r => [r.seq, r.workerId]),
        [
          [1, 'w1'],
          [2, 'w2'],
        ],
      )
      assert.ok(!rows[0]!.text.includes('ghp_'), rows[0]!.text)
      assert.ok(!rows[1]!.text.includes('hunter2'), rows[1]!.text)
      mirror.dispose()
    } finally {
      rmSync(hostDir, { recursive: true, force: true })
    }
  })

  it('the shared-plane README documents shared-facts.jsonl', () => {
    assert.ok(renderSharedPlaneReadme().includes(`## /kovo-shared/${SHARED_FACTS_FILE}`))
  })
})

// ---- Gate 5: spawn / resume board scoping through the real worker loop ----

const TARGET = 'http://app.test'
const scratchRoots: string[] = []
after(() => {
  for (const d of scratchRoots) rmSync(d, { recursive: true, force: true })
})

interface Call {
  readonly id: string
  readonly idx: number
  readonly messages: readonly { readonly role: string; readonly content: string }[]
}

const reply = (text: string, commands: readonly string[] = [], inputTokens = 10) =>
  ({
    text,
    toolCalls: commands.map((command, i) => ({
      id: `call-${text}-${i}`,
      type: 'function' as const,
      function: { name: 'bash', arguments: JSON.stringify({ command }) },
    })),
    finishReason: commands.length > 0 ? 'tool_calls' : 'stop',
    usage: { inputTokens, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
    model: 'mock',
  }) satisfies SwarmLlmResponse

function scriptedWorker(board: SwarmBoard, step: (c: Call) => SwarmLlmResponse, window: number) {
  const calls: Call[] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls.length,
    spendUsd: () => 0,
    async complete(req) {
      const messages = req.messages.map(m => ({ role: m.role, content: m.content ?? '' }))
      const call = { id: req.conversation!.id, idx: calls.length, messages }
      calls.push(call)
      return step(call)
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: {
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: testKernelPort({ listOracles: () => ['bola'] }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 1 },
    surface: { read: () => null },
  }
  const root = mkdtempSync(join(tmpdir(), 'board-scope-'))
  scratchRoots.push(root)
  const run = runMinimalCodingWorker({
    rt,
    llm,
    board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc/api',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir: join(root, 'w1'),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: window,
    toolOutputMaxBytes: 16_384,
    role: { kind: 'child', mode: 'verify', brief: '' },
  })
  return { run, calls, scratchDir: join(root, 'w1') }
}

/** Foreign traffic a child must never read: a sibling's DM to another worker and a Root-only note. */
const LEAKS = ['DM-FOREIGN', 'ROOT-ONLY'] as const

function seedBoard(board: SwarmBoard): void {
  board.postFact('w2', 'F-SIBLING tokens rotate on login')
  board.postMessage('w2', 'w3', 'DM-FOREIGN for w3 only')
  board.postNote('root', 'ROOT-ONLY steering note')
  board.postMessage('root', 'w1', 'DM-OWN for w1')
}

const opening = (c: Call): string => c.messages[1]!.content

describe('Gate 5: worker opening turns read the role-scoped board view', () => {
  it('a fresh spawn sees sibling facts + its own DMs, never foreign DMs or Root-only notes', async () => {
    const { board } = factBoundBoard()
    seedBoard(board)
    const w = scriptedWorker(board, () => reply('done'), 32_000)
    assert.equal((await w.run).stopReason, 'finished')
    const text = opening(w.calls[0]!)
    assert.ok(text.includes('Board (#1..#4, sibling events):'), text)
    assert.ok(text.includes('#1 fact (w2) F-SIBLING tokens rotate on login'), text)
    assert.ok(text.includes('#4 note (root -> w1) DM-OWN for w1'), text)
    for (const leak of LEAKS) assert.equal(text.includes(leak), false, leak)
    assert.ok(text.endsWith(SESSION_OPENING_TAIL.child_verify), 'verify tail closes the opening')
    board.dispose()
  })

  it('a checkpoint resume keeps its own history, stays scoped live and append-only (no KV drift)', async () => {
    const { board } = factBoundBoard()
    seedBoard(board)
    board.postMessage('w1', 'w3', 'OWN-DM-OUT to w3')
    // Window 10_000: turn 1 reports 8_500 tokens (>= 80%), so the worker checkpoints into `w1.r1`.
    const w = scriptedWorker(
      board,
      c => {
        if (c.idx === 0) {
          board.postFact('w2', 'F-LATE sibling fact')
          board.postNote('root', 'ROOT-ONLY late note')
          board.postMessage('w2', 'w3', 'DM-FOREIGN late')
          return reply('first', ['kovo-board fact OWN-FACT seen'], 7_000)
        }
        return c.idx === 1 ? reply('second', ['ls'], 8_500) : reply('done')
      },
      10_000,
    )
    const r = await w.run
    assert.equal(r.checkpointResets, 1)
    assert.deepEqual(
      w.calls.map(c => c.id),
      ['w1', 'w1', 'w1.r1'],
    )
    const [first, second, resumed] = w.calls as [Call, Call, Call]
    assert.deepEqual(second.messages.slice(0, first.messages.length), first.messages, 'append-only')
    assert.deepEqual(resumed.messages[0], first.messages[0], 'same system prompt across the reset')
    const live = second.messages.map(m => m.content).join('\n')
    assert.ok(live.includes('fact (w2) F-LATE sibling fact'), live)
    for (const leak of LEAKS) assert.equal(live.includes(leak), false, `live: ${leak}`)
    const siblings = opening(resumed)
    const ledger = readFileSync(join(w.scratchDir, 'checkpoints', 'r1.md'), 'utf8')
    const own = ledger.slice(ledger.indexOf('My board events:'))
    assert.ok(own.startsWith('My board events:'), ledger)
    assert.ok(siblings.includes('checkpoints/r1.md'), 'the resume points at its ledger')
    assert.ok(siblings.includes('fact (w2) F-SIBLING') && siblings.includes('fact (w2) F-LATE'))
    assert.ok(own.includes('note (w1 -> w3) OWN-DM-OUT to w3'), own)
    assert.ok(own.includes('fact (w1) OWN-FACT seen'), own)
    assert.equal(siblings.includes('(w1)') || siblings.includes('(w1 ->'), false, siblings)
    for (const leak of LEAKS) assert.equal(siblings.includes(leak), false, `resume: ${leak}`)
    board.dispose()
  })

  it('the verify + audit opening tails state fact-vs-note visibility (Root tail untouched)', () => {
    for (const kind of ['child_verify', 'child_audit'] as const) {
      assert.match(
        SESSION_OPENING_TAIL[kind],
        /kovo-board fact: it is appended to every sibling worker/,
      )
      assert.match(SESSION_OPENING_TAIL[kind], /kovo-board note reaches the Root only/)
    }
    assert.doesNotMatch(SESSION_OPENING_TAIL.root, /kovo-board fact/)
  })
})
