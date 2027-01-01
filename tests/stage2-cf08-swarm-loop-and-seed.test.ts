/**
 * CF-08 (Rung 1, hermetic, `$0`, < 5s), over the REAL worker loop, engine, orchestrator, board and prove host; only the
 * LLM provider, the target's wire answers and the clock are scripted:
 *
 *   (a) a child's text-only replies never end its session; `end_task` does, on its first call (append-only history);
 *   (b) a Root whose provider glitches continues in a fresh session at most twice; a child never resets;
 *   (c) `hint:` / `notes:` precede the evidence, so a spilled result's head keeps them;
 *   (d) a repeated reject code is tallied; a solo Root's first `finish_scan` is accepted;
 *   (e) an infra relabel keeps the round's own hint; a lead naming no oracle never cancels its pass@k sibling;
 *   (f) a held `finish_scan` sleeps until the running child reports: a Root that only re-issues it never polls.
 */
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { operationKey } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { SWARM_ROOT_EMPTY_RESPONSE_RESETS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type {
  ExploreScriptOutcome,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderExploreRun } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { renderProveRunPlainText } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { ProveRejectTally } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  AttemptGroupForks,
  confirmationSettlesLead,
  leadInputOf,
} from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const ORIGIN = 'http://127.0.0.1:9'
const PERSONAS = [
  { id: 'alice', authenticated: true, tenant: 't-a', role: 'member' },
  { id: 'bob', authenticated: true, tenant: 't-b', role: 'member' },
]
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

let seq = 0
const reply = (text: string, name?: string, args: object = {}): SwarmLlmResponse => ({
  text,
  toolCalls:
    name === undefined
      ? []
      : [
          {
            id: `c${++seq}`,
            type: 'function',
            function: { name, arguments: JSON.stringify(args) },
          },
        ],
  finishReason: name === undefined ? 'stop' : 'tool_calls',
  usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  model: 'scripted',
})
const finish = () => reply('', 'finish_scan', { disposition: 'inconclusive', summary: 'done' })
const lastText = (req: SwarmLlmRequest): string => req.messages.at(-1)?.content ?? ''
/** Every `[worker events]` push the request holds. */
const pushedText = (req: SwarmLlmRequest): string =>
  req.messages
    .filter(m => m.role === 'user' && m.content?.startsWith('[worker events '))
    .map(m => m.content)
    .join('\n')

interface Request {
  readonly id: string
  readonly messages: readonly string[]
}

/** One production engine run; `brain` answers by conversation id and turn. */
async function run(
  brain: (id: string, turn: number, req: SwarmLlmRequest) => SwarmLlmResponse,
  maxChildren: number,
) {
  const runScratchDir = mkdtempSync(join(tmpdir(), 'kovo-cf08-'))
  dirs.push(runScratchDir)
  const counters = new Map<string, number>()
  const requests: Request[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'cf08',
    targetOrigin: ORIGIN,
    personas: attestedPersonas(PERSONAS.map(p => ({ ...p, routingHeaders: {} }))),
    send: async persona => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ hello: persona }),
    }),
  })
  const llm: SwarmLlmPort = {
    model: 'scripted',
    contextWindow: 200_000,
    calls: () => requests.length,
    spendUsd: () => 0,
    complete: async req => {
      const { id, turn } = req.conversation!
      assert.ok(requests.length < 60, `runaway session ${id} turn ${turn}: ${lastText(req)}`)
      requests.push({ id, messages: req.messages.map(m => JSON.stringify(m)) })
      return brain(id, turn, req)
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'cf08',
    allowedOrigins: [ORIGIN],
    llm,
    personas: PERSONAS,
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => ['cross_tenant_read'],
      runExploreScript: input => host.runExploreScript(input),
      runProofScript: input => host.runProofScript(input),
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(5, 0),
      elapsedSec: () => 1,
    },
    runScratchDir,
  }
  await codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 5,
    concurrencyTopology: { explicitOverride: 1 + maxChildren }, // the Root is agent #1
    deadlineMs: undefined,
    signal: undefined,
  })
  return { counters, requests, runScratchDir }
}

/** Law 1: every request of one conversation extends the previous one byte for byte. */
function assertAppendOnly(requests: readonly Request[]): void {
  for (const id of new Set(requests.map(r => r.id))) {
    const own = requests.filter(r => r.id === id)
    for (let i = 1; i < own.length; i += 1) {
      const prev = own[i - 1]!.messages
      assert.deepEqual(own[i]!.messages.slice(0, prev.length), prev, `${id} turn ${i}`)
    }
  }
}

describe('(a) only end_task ends a child', () => {
  test('a text-only reply is answered with one notice and it works on; its report is the summary it hands over', async () => {
    const childSaw: string[] = []
    let report = ''
    const r = await run((id, turn, req) => {
      if (id === 'w1') {
        childSaw.push(req.messages.map(m => m.content ?? '').join('\n'))
        if (turn === 0) return reply('Next I will probe the items route.')
        if (turn === 1) return reply('', 'bash', { command: 'kovo-board leads' })
        return turn === 2 ? reply('Nothing there.') : reply('', 'end_task', { summary: 'covered' })
      }
      if (turn === 0)
        return reply('', 'spawn_worker', { duty: 'prover', area: 'items', brief: 'probe items' })
      const pushed = pushedText(req)
      if (!pushed.includes('"status":"finished"')) return reply('Waiting for the worker.')
      report = pushed
      return finish()
    }, 1)
    assert.equal(childSaw.length, 4, 'reply, tool call, reply, end_task')
    const NOTICE =
      '[host notice] No tool called (narration only). The session stays open until end_task.'
    assert.deepEqual(
      childSaw.map(seen => seen.split(NOTICE).length - 1),
      [0, 1, 1, 2],
    )
    assert.match(report, /"summary":"covered"/)
    assert.equal(r.counters.get('coding_swarm_minimal.end_task'), 1)
    assertAppendOnly(r.requests)
  })
})

describe('(b) Root empty-response resets', () => {
  test('a glitch streak continues in a fresh session, whose Root finishes the scan', async () => {
    const r = await run(id => (id === 'coordinator' ? reply('') : finish()), 0)
    assert.deepEqual([...new Set(r.requests.map(q => q.id))], ['coordinator', 'coordinator.r1'])
    assert.equal(r.counters.get('coding_swarm.root.stop.finished'), 1)
    assert.equal(r.counters.get('coding_swarm.root.finish.inconclusive'), 1)
    assertAppendOnly(r.requests)
  })

  test('a provider that only answers empty settles after the bounded resets', async () => {
    assert.ok(SWARM_ROOT_EMPTY_RESPONSE_RESETS >= 1 && SWARM_ROOT_EMPTY_RESPONSE_RESETS <= 2)
    const r = await run(() => reply(''), 0)
    assert.equal(
      r.counters.get('coding_swarm_minimal.checkpoint_reset.root_empty_response'),
      SWARM_ROOT_EMPTY_RESPONSE_RESETS,
    )
    assert.equal(new Set(r.requests.map(q => q.id)).size, 1 + SWARM_ROOT_EMPTY_RESPONSE_RESETS)
    assert.equal(r.counters.get('coding_swarm.root.stop.empty_response'), 1)
  })

  test('a child never resets: its spent retries settle it', async () => {
    const r = await run((id, turn) => {
      if (id.startsWith('w1')) return reply('')
      if (turn === 0)
        return reply('', 'spawn_worker', { duty: 'prover', area: 'items', brief: 'probe items' })
      return finish()
    }, 1)
    assert.ok(!r.requests.some(q => q.id === 'w1.r1'))
    assert.equal(r.counters.get('coding_swarm_minimal.checkpoint_reset'), undefined)
  })
})

describe('(f) a board post that woke the Root never strands finish_scan', () => {
  test('a held finish_scan sleeps until the running child reported, then applies', async () => {
    const rootSaw: { readonly tool: string; readonly pushed: string }[] = []
    const r = await run((id, turn, req) => {
      if (id === 'w1') {
        const lead = {
          command: "kovo-board lead items --route 'GET /items' 'answers every persona'",
        }
        if (turn === 0) return reply('', 'bash', lead)
        // A prover slot is free, so the lead wakes the Root; the fact alone would not.
        if (turn === 1)
          return reply('', 'bash', {
            command: 'kovo-board fact --basis source_only items half read',
          })
        return reply('', 'end_task', { summary: 'items covered' })
      }
      if (turn === 0)
        return reply('', 'spawn_worker', { duty: 'prover', area: 'items', brief: 'probe items' })
      if (turn === 1) return reply('Waiting for the worker.')
      const tool = req.messages.findLast(m => m.role === 'tool')?.content ?? ''
      rootSaw.push({ tool, pushed: pushedText(req) })
      return finish()
    }, 2)
    assert.equal(rootSaw.length, 2, 'one held finish_scan per worker, never one per poll')
    assert.equal(rootSaw[0]!.pushed, '', 'the lead woke it before the child settled')
    assert.match(rootSaw[1]!.tool, /finish_scan not applied: sub-worker results not delivered yet/)
    assert.match(rootSaw[1]!.pushed, /items covered/)
    assert.equal(r.counters.get('coding_swarm.root.tool.finish_scan'), 2)
    assert.equal(r.counters.get('coding_swarm.root.finish.inconclusive'), 1)
    assertAppendOnly(r.requests)
  })
})

const REJECTED: ProofScriptOutcome = {
  confirmed: false,
  oracle: 'bola',
  round: 1,
  reasonCode: 'no_diff',
  hint: 'bind the victim read first',
}

describe('(c) the diagnosis leads the evidence', () => {
  test('explore notes come right after the header, before exchanges and console', () => {
    const out: ExploreScriptOutcome = {
      ok: true,
      exitCode: 0,
      consoleLines: ['noise'],
      notes: [{ label: 'host.round_facts', detail: 'personas=alice' }],
      exchanges: [
        {
          exchangeId: 'e1',
          persona: 'alice',
          method: 'GET',
          path: '/a',
          status: 200,
          bytes: 2,
          preview: '{}',
          bodyDigest: 'sha256:0',
          universe: { kind: 'canonical' as const },
          foreignCanaryHits: [],
        },
      ],
      browserExchanges: 0,
    }
    const lines = renderExploreRun('r1', out).split('\n')
    assert.deepEqual(lines.slice(1, 3), ['notes:', '  host.round_facts: personas=alice'])
    assert.ok(lines.indexOf('notes:') < lines.findIndex(l => l.startsWith('#1 ')))
    assert.ok(lines.indexOf('notes:') < lines.indexOf('console:'))
  })

  test('a verdict hint precedes its console block', () => {
    const text = renderProveRunPlainText({
      outcome: { ...REJECTED, console: { round1: ['noise'], round2: [] } },
      disposition: proveDispositionOf({ oracle: 'bola' }, REJECTED),
      mode: null,
      script: 'return 1',
      exchanges: [],
      savedSeq: 1,
      repeatCount: null,
      recipe: null,
      example: null,
    })
    assert.match(text, /\nhint: bind the victim read first\n/)
    assert.ok(text.indexOf('\nhint: ') < text.indexOf('\nconsole:'), text)
  })
})

describe('(d) the reject tally and the solo Root', () => {
  test('the tally counts a repeated reject code', () => {
    const tally = new ProveRejectTally()
    for (let i = 0; i < 2; i += 1) tally.settle({ oracle: 'bola' }, REJECTED)
    assert.deepEqual(tally.repeated(), [{ code: 'no_diff', count: 2 }])
  })

  test('live: a solo Root after proves: its first finish_scan is accepted', async () => {
    const prove = {
      command: "kovo-run --prove cross_tenant_read --op 'GET /api/items/:id'",
      stdin: `await kovo.setup(() => kovo.user('bob').fetch('/api/items/1'))
await kovo.probe(() => kovo.user('alice').fetch('/api/items/1'))`,
    }
    const r = await run((_id, turn) => (turn < 2 ? reply('', 'bash', prove) : finish()), 0)
    assert.match(r.requests.at(-1)!.messages.join('\n'), /\[host progress\].* max_children=0 /)
    assert.equal(r.requests.length, 3, 'no finish_scan hold')
    assert.equal(r.counters.get('coding_swarm.root.finish.inconclusive'), 1)
  })
})

describe('(e) relabels and cancels keep what the worker needs', () => {
  test('an infra relabel appends the original hint', t => {
    const m = new OriginLivenessMonitor({
      target: ORIGIN,
      onLost: () => {},
      awaitRecovery: () => new Promise(() => {}),
      counter: () => {},
    })
    t.after(() => m.dispose())
    m.observe({
      kind: 'broker.origin_breaker_open',
      runId: 'cf08',
      origin: ORIGIN,
      from: 'live_target',
      statusClass: 'origin_down',
      consecutiveOpens: 2,
      reason: 'refused',
    } as Parameters<typeof m.observe>[0])
    const out = m.classifyProve(REJECTED)
    assert.equal(out.reasonCode, 'infra_unavailable')
    const [infra, original] = out.hint!.split('\n')
    assert.match(infra!, /^origin_restart_suspected .*; was no_diff$/)
    assert.equal(original, REJECTED.hint)
  })

  test('only a lead naming the confirmed oracle is cancelled', () => {
    const forks = new AttemptGroupForks(() => {})
    const route = 'GET /api/items/:id'
    const cancelled: string[] = []
    for (const [id, oracle] of [
      ['w1', 'bola'],
      ['w2', null],
      ['w3', 'bfla'],
      ['w4', 'bola'],
    ] as const)
      forks.join('g', id, {
        isSettledBy: c =>
          confirmationSettlesLead(
            { origin: null, route: operationKey(route), oracle, input: leadInputOf(oracle, null) },
            c,
          ),
        cancel: () => void cancelled.push(id),
      })
    forks.onConfirmed({
      origin: null,
      workerId: 'w4',
      oracle: 'bola',
      settles: confirmedOracleRefs('bola', []),
      operationKey: operationKey(route),
      mutation: { kind: 'whole_operation' },
    })
    assert.deepEqual(cancelled, ['w1'])
  })
})
