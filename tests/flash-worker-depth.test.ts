/**
 * Flash scaling W2 worker depth (`<5s`, `$0`, the real worker loop over a scripted LLM):
 *   1. a child's prose-only reply with an open `unproved_signals` / `last_reject` gets ONE append-only raw-fact
 *      `[host notice]` (every prior message byte-identical) and the session ends on the 2nd consecutive prose reply;
 *      with nothing open the first prose reply ends it;
 *   2. the `[host progress]` activity tail carries only the facts that changed since the previous line;
 *   3. a checkpoint reset appends the latest `r<N>` + the full activity facts to the fresh session, and surviving
 *      unproved signals post as durable host-authored (`host`) leads anchored to their route when the worker exits;
 *   4. turn admission is the run's one shared `admitTurn` gate (no hollow per-worker USD slice option):
 *      a refusal stops the worker cleanly (`budget`) regardless of its own billed USD.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { RuntimeSourceLead } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactDelta } from '../src/server/engine/coding-swarm/host-facts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type MinimalWorkerOptions,
  type SwarmLlmMessage,
  type SwarmLlmPort,
  type SwarmLlmResponse,
  type SwarmLlmToolCall,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const bash = (id: string, command: string): SwarmLlmToolCall => ({
  id,
  type: 'function',
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})

const reply = (
  text: string,
  toolCalls: SwarmLlmToolCall[] = [],
  costUsd = 0,
): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd },
  model: 'flash',
})

/** A worker activity holding one open structural signal (another persona's canary in `GET /api/docs/7`). */
function signalledActivity(): WorkerActivity {
  const a = new WorkerActivity()
  const hit = {
    relation: 'foreign_canary',
    source: 'round_mint',
    persona: 'bob',
    offset: 0,
    snippet: '',
  } as const
  a.noteRoundSignals('r1', [{ method: 'GET', path: '/api/docs/7', foreignCanaryHits: [hit] }])
  return a
}

interface Harness {
  readonly result: Awaited<ReturnType<typeof runMinimalCodingWorker>>
  /** Every request's messages, deep-copied at call time. */
  readonly requests: SwarmLlmMessage[][]
  readonly board: SwarmBoard
  readonly sourceLeads: RuntimeSourceLead[]
  readonly counters: Map<string, number>
}

async function runWorker(
  script: (call: number) => SwarmLlmResponse,
  extra: Partial<MinimalWorkerOptions> = {},
): Promise<Harness> {
  const requests: SwarmLlmMessage[][] = []
  const counters = new Map<string, number>()
  const sourceLeads: RuntimeSourceLead[] = []
  const llm: SwarmLlmPort = {
    model: 'flash',
    calls: () => requests.length,
    spendUsd: () => 0,
    complete: async req => {
      requests.push(JSON.parse(JSON.stringify(req.messages)) as SwarmLlmMessage[])
      return script(requests.length)
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    personas: [],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({ postSourceLead: lead => void sourceLeads.push(lead) }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    sandbox: { execBash: async () => ({ exitCode: 0, stdout: 'ok', stderr: '' }) },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (name, delta = 1) =>
        void counters.set(name, (counters.get(name) ?? 0) + delta),
      spendUsd: () => 0,
      elapsedSec: () => 0,
    },
  }
  const root = mkdtempSync(join(tmpdir(), 'flash-worker-depth-'))
  dirs.push(root)
  const board = new SwarmBoard(() => {})
  const result = await runMinimalCodingWorker({
    role: { kind: 'child', mode: 'verify', brief: '' } as const,
    rt,
    llm,
    board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'src/api',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir: join(root, 'w1'),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
    nowMs: () => 0,
    ...extra,
  })
  return { result, requests, board, sourceLeads, counters }
}

const progressTailOf = (m: SwarmLlmMessage | undefined): string => {
  const content = m?.role === 'user' ? (m.content ?? '') : ''
  assert.ok(content.startsWith('[host progress]'), 'a host progress line')
  return content
}

describe('child prose-only reply with open leads', () => {
  test('one append-only [host notice], then the 2nd consecutive prose reply ends the session', async () => {
    const h = await runWorker(n => reply(n === 1 ? 'I think GET /api/docs/7 leaks.' : 'Done.'), {
      activity: signalledActivity(),
    })
    assert.equal(h.result.stopReason, 'finished')
    assert.equal(h.result.turns, 2)
    const [first, second] = h.requests as [SwarmLlmMessage[], SwarmLlmMessage[]]
    assert.equal(h.requests.length, 2)
    assert.deepEqual(second.slice(0, first.length), first, 'every prior message byte-identical')
    const appended = second.slice(first.length)
    assert.equal(appended.length, 2)
    assert.equal(appended[0]!.role, 'assistant')
    assert.equal(
      appended[1]!.content,
      '[host notice] No tool called (prose only). live_probes=0 prove_calls=0 source_reads=0 ' +
        'unproved_signals=[r1 GET /api/docs/:id foreign_canary(bob)]',
    )
    assert.equal(h.counters.get('coding_swarm.worker.prose_reply_notice'), 1)
  })

  test('a tool call between prose replies re-arms the single notice', async () => {
    const h = await runWorker(n => (n === 2 ? reply('look', [bash('c1', 'ls')]) : reply('prose')), {
      activity: signalledActivity(),
    })
    assert.equal(h.result.turns, 4, 'prose -> notice, tool, prose -> notice, prose -> end')
    assert.equal(h.counters.get('coding_swarm.worker.prose_reply_notice'), 2)
  })

  test('nothing open and a prove already ran: the first prose reply ends the session', async () => {
    const proved = new WorkerActivity()
    proved.noteProveAttempt()
    const h = await runWorker(() => reply('Nothing here.'), { activity: proved })
    assert.equal(h.result.turns, 1)
    assert.equal(h.result.stopReason, 'finished')
    assert.equal(h.counters.get('coding_swarm.worker.prose_reply_notice'), undefined)
  })
})

describe('delta [host progress]', () => {
  test('HostFactDelta emits only changed keys and clears vanished ones to 0 / none', () => {
    const d = new HostFactDelta<'a' | 'b' | 's'>()
    const all = [
      { key: 'a', value: 1 },
      { key: 'b', value: 2 },
      { key: 's', value: '[x]' },
    ] as const
    assert.deepEqual(d.changed(all), all, 'the first line carries every fact')
    assert.deepEqual(d.changed(all), [], 'nothing changed')
    assert.deepEqual(d.changed([{ key: 'a', value: 3 }]), [
      { key: 'a', value: 3 },
      { key: 'b', value: 0 },
      { key: 's', value: 'none' },
    ])
    d.reset()
    assert.deepEqual(d.changed([{ key: 'a', value: 3 }]), [{ key: 'a', value: 3 }])
  })

  test('the per-turn tail repeats no unchanged key', async () => {
    const h = await runWorker(n => (n <= 2 ? reply('', [bash(`c${n}`, 'ls')]) : reply('done')), {
      budgetUsd: 1,
    })
    // Turn 4: the zero-prove verify child's first prose reply earns one raw-count notice; the 2nd ends the session.
    assert.equal(h.result.turns, 4)
    const full = progressTailOf(h.requests[1]!.at(-1))
    assert.match(full, / · reads_since_live_probe 1 · browser_exchanges 0 · .* · source_reads 1 · /)
    assert.match(full, /prove_calls 0$/)
    const delta = progressTailOf(h.requests[2]!.at(-1))
    assert.match(delta, / · reads_since_live_probe 2 · source_reads 2$/)
    assert.doesNotMatch(delta, /browser_exchanges|live_2xx|prove_calls/)
  })
})

describe('checkpoint continuity and durable unproved signals', () => {
  test('a fresh wN.rK session appends the latest round + full facts; exit posts host leads', async () => {
    const overflow = new ProviderFailureError('context too long', { kind: 'context_overflow' })
    const h = await runWorker(
      n => {
        if (n === 1) return reply('', [bash('c1', "kovo-run -e 'console.log(1)'")])
        if (n === 2) throw overflow
        return reply(n === 3 ? 'prose' : 'Done.')
      },
      { activity: signalledActivity() },
    )
    assert.equal(h.result.checkpointResets, 1)
    const fresh = h.requests[2]!
    const resume = fresh.at(-1)!
    assert.equal(resume.role, 'user')
    assert.match(
      resume.content!,
      /^\[host progress\] checkpoint 1 · latest_round r1 · reads_since_live_probe 0 · /,
    )
    assert.match(
      resume.content!,
      / · unproved_signals \[r1 GET \/api\/docs\/:id foreign_canary\(bob\)\]$/,
    )
    const leads = h.board.readDeltaSince(0).events.filter(e => e.workerId === 'host')
    assert.equal(leads.length, 1)
    const [lead] = leads
    assert.ok(lead?.kind === 'note' && lead.audience === 'lead')
    assert.equal(lead.route, 'GET /api/docs/:id')
    assert.equal(lead.targetArea, 'src/api')
    assert.equal(lead.text, '[unproved_signal w1] r1 GET /api/docs/:id foreign_canary(bob)')
    assert.deepEqual(
      h.sourceLeads.filter(l => l.workerId === 'host').map(l => [l.source, l.text]),
      [['wire_fact', lead.text]],
    )
  })
})

describe('shared admitTurn is the only turn gate', () => {
  test('the worker stops when the shared gate refuses, not at a private USD slice', async () => {
    let admitted = 0
    const h = await runWorker(n => reply('', [bash(`c${n}`, 'ls')], 0.01), {
      admitTurn: () => admitted++ < 5,
      // @ts-expect-error pmr-0e39027e3c9f: no per-worker USD slice seam option (it had no production caller)
      budgetUsdSlice: 0.025,
    })
    assert.equal(h.result.stopReason, 'budget')
    assert.equal(h.result.turns, 5)
    assert.equal(h.counters.get('coding_swarm_minimal.budget_slice_exhausted'), undefined)
  })
})
