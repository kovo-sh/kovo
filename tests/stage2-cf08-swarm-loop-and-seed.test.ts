/**
 * CF-08 (Rung 1, hermetic, `$0`, < 5s), over the REAL worker loop, engine, orchestrator, board and prove host; only the
 * LLM provider, the target's wire answers and the clock are scripted:
 *
 *   (a) a child's first text-only reply is warned once; its next one ends the session (append-only history);
 *   (b) a Root whose provider glitches continues in a fresh session at most twice; a child never resets;
 *   (c) `hint:` / `notes:` precede the evidence, so a spilled result's head keeps them;
 *   (d) repeated reject codes reach the Root's `wait_for_workers` facts; a solo Root reads the full surface, no new hold;
 *   (e) an infra relabel keeps the round's own hint; a lead naming no oracle never cancels its pass@k sibling;
 *   (f) the depth-0 seed's rounds land in the run's ledgers in both modes;
 *   (g) a held `finish_scan` joins the running child: a Root that only re-issues it ends the scan without polling.
 */
import { operationKey } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { SWARM_ROOT_EMPTY_RESPONSE_RESETS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type {
  ExploreScriptOutcome,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderExploreRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderProveRunPlainText } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { ProveRejectTally } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  rootIdleSurfaceOf,
  UnprobedWriteRouteDeltas,
} from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { AttemptGroupForks } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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

interface Request {
  readonly id: string
  readonly messages: readonly string[]
}

/** One production engine run; `brain` answers by conversation id and turn (`null`: `--no-llm`). */
async function run(
  brain: ((id: string, turn: number, req: SwarmLlmRequest) => SwarmLlmResponse) | null,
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
  const llm: SwarmLlmPort | null = brain && {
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
      prove: async i => ({ confirmed: false, oracle: i.oracle, reasonCode: 'insufficient' }),
      listOracles: () => ['cross_tenant_read'],
      runExploreScript: input => host.runExploreScript(input),
      runProofScript: input => host.runProofScript(input),
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir,
  }
  await codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 5,
    concurrencyTopology: { explicitOverride: 1 + maxChildren }, // the Root is agent #1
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

describe('(a) a child is warned once before a text-only reply ends it', () => {
  test('it can go back to work after the warning; its next text-only reply is final', async () => {
    const childSaw: string[] = []
    let report = ''
    const r = await run((id, turn, req) => {
      if (id === 'w1') {
        childSaw.push(req.messages.map(m => m.content ?? '').join('\n'))
        if (turn === 0) return reply('Next I will probe the items route.')
        return turn === 1 ? reply('', 'bash', { command: 'kovo-board read' }) : reply('covered')
      }
      if (turn === 0) return reply('', 'spawn_worker', { area: 'items', brief: 'probe items' })
      const tool = req.messages.findLast(m => m.role === 'tool')?.content ?? ''
      if (!tool.includes('"status": "finished"')) return reply('', 'wait_for_workers')
      report = tool
      return finish()
    }, 1)
    assert.equal(childSaw.length, 3, 'reply (warned), tool call, final reply')
    assert.doesNotMatch(childSaw[0]!, /Text-only reply/)
    assert.match(childSaw[1]!, /\[host notice\] Text-only reply .* your next text-only reply ends/)
    assert.equal(childSaw[2]!.split('[host notice] Text-only reply').length, 2, 'warned once')
    assert.match(report, /Next I will probe the items route\.\\n\\ncovered/)
    assert.equal(r.counters.get('coding_swarm_minimal.llm.text_only_warning'), 1)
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
    const r = await run((id, turn, req) => {
      if (id.startsWith('w1')) return reply('')
      if (turn === 0) return reply('', 'spawn_worker', { area: 'items', brief: 'probe items' })
      return lastText(req).includes('uncollected') || turn % 2 === 1
        ? reply('', 'wait_for_workers')
        : finish()
    }, 1)
    assert.ok(!r.requests.some(q => q.id === 'w1.r1'))
    assert.equal(r.counters.get('coding_swarm_minimal.checkpoint_reset'), undefined)
  })
})

describe('(g) a board post that used up the Root wait never strands finish_scan', () => {
  test('a held finish_scan joins the running child and delivers its report', async () => {
    const held: string[] = []
    let waited = ''
    const r = await run((id, turn, req) => {
      if (id === 'w1') {
        const lead = {
          command: "kovo-board lead items --route 'GET /items' 'answers every persona'",
        }
        return turn === 0 ? reply('', 'bash', lead) : reply('items covered')
      }
      if (turn === 0) return reply('', 'spawn_worker', { area: 'items', brief: 'probe items' })
      if (turn === 1) return reply('', 'wait_for_workers')
      const tool = req.messages.findLast(m => m.role === 'tool')?.content ?? ''
      if (turn === 2) waited = tool
      else held.push(tool)
      return finish()
    }, 1)
    assert.match(waited, /"board_post"/, 'the only wait woke on the lead')
    assert.match(waited, /"reports": \[\]/, 'before the child settled')
    assert.equal(held.length, 1, 'one held finish_scan, never one per poll')
    assert.match(held[0]!, /finish_scan not applied: .*wait_for_workers delivers them/)
    assert.match(held[0]!, /"worker_exit"[^]*items covered/)
    assert.equal(r.counters.get('coding_swarm.root.tool.wait_for_workers'), 1)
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
          foreignCanaryHits: [],
        },
      ],
      browserExchanges: 0,
      autoSettle: NO_AUTO_SETTLE,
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
    })
    assert.match(text, /\nhint: bind the victim read first\n/)
    assert.ok(text.indexOf('\nhint: ') < text.indexOf('\nconsole:'), text)
  })
})

describe('(d) the reject tally and the solo surface reach the Root', () => {
  const tally = new ProveRejectTally()
  for (let i = 0; i < 2; i += 1) tally.settle({ oracle: 'bola' }, REJECTED)
  const repeated = [{ code: 'no_diff', count: 2 }]
  const surface = (maxChildren: number, activeChildren: number, rejects = tally.repeated()) =>
    rootIdleSurfaceOf({
      maxChildren,
      activeChildren,
      remainingWallSec: 60,
      tier0Open: () => ['GET /api/items/:id bola'],
      unprobedRouteFamilies: () => [],
      routes: {
        ...new SwarmRouteLedger({
          target: ORIGIN,
          counter: () => {},
          personas: PERSONAS,
          onAnomaly: () => {},
        }).coverage(),
        untouchedDirs: [],
        thrashRoutes: [],
      },
      routeCoverageFile: null,
      writeRouteDeltas: new UnprobedWriteRouteDeltas(),
      provesRun: { authz: 0, nonAuthz: 0 },
      repeatedRejectClasses: rejects,
    })

  test('idle, solo and busy surfaces carry repeated rejects; busy with nothing to name is null', () => {
    assert.deepEqual(surface(2, 1)?.repeatedRejectClasses, repeated)
    const solo = surface(0, 0)
    assert.ok(solo?.slots === 'solo')
    assert.deepEqual([solo.idleWorkerSlots, solo.tier0Open.length], [0, 1])
    assert.deepEqual(solo.repeatedRejectClasses, repeated)
    const busy = surface(1, 1)
    assert.equal(busy?.slots, 'busy')
    assert.deepEqual(busy.repeatedRejectClasses, repeated)
    assert.equal(surface(1, 1, []), null)
    assert.equal(surface(0, 1, []), null, 'a burn-shrunk width with a running child is busy')
  })

  test('live: two rejected proves reach a solo Root; its first finish_scan is accepted', async () => {
    const prove = {
      command: "kovo-run --prove cross_tenant_read --op 'GET /api/items/:id'",
      stdin: `kovo.bind({ victimSetup: await kovo.http('bob', { url: '/api/items/1' }) })
await kovo.diff({ probe: () => kovo.http('alice', { url: '/api/items/1' }) })`,
    }
    let waited = ''
    const r = await run((_id, turn, req) => {
      if (turn < 2) return reply('', 'bash', prove)
      if (turn === 2) return reply('', 'wait_for_workers', { waitSec: 0.01 })
      waited = req.messages.findLast(m => m.role === 'tool')?.content ?? ''
      return finish()
    }, 0)
    assert.match(waited, /"slots": "solo"/)
    assert.match(waited, /"repeatedRejectClasses": \[\s+\{\s+"code": "\w+",\s+"count": 2/)
    assert.equal(r.requests.length, 4, 'no finish_scan hold')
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
        lead: { route: operationKey(route), oracle },
        cancel: () => void cancelled.push(id),
      })
    forks.onConfirmed({ workerId: 'w4', oracle: 'bola', operationKey: route })
    assert.deepEqual(cancelled, ['w1'])
  })
})

describe('(f) the depth-0 seed runs through the run ledgers', () => {
  const planeFile = (dir: string, name: string): string => {
    const hit = readdirSync(dir, { recursive: true, encoding: 'utf8' }).find(f =>
      f.endsWith(`shared/${name}`),
    )
    assert.ok(hit, `${name} under ${dir}`)
    return readFileSync(join(dir, hit), 'utf8')
  }
  const seedRows = (dir: string) =>
    planeFile(dir, 'route-ledger.jsonl')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { workerId: string; roundId: string })
      .filter(l => l.roundId.startsWith('seed'))

  test('agentic and --no-llm fold every seed visit under the floor id and spill coverage', async () => {
    const [agentic, floorOnly] = await Promise.all([run(() => finish(), 0), run(null, 0)])
    assert.equal(floorOnly.counters.get('coding_swarm.no_llm_floor_only'), 1)
    for (const { runScratchDir, counters } of [agentic, floorOnly]) {
      const rows = seedRows(runScratchDir)
      assert.deepEqual([...new Set(rows.map(l => l.roundId))].sort(), ['seed1', 'seed2'])
      assert.ok(rows.every(l => l.workerId === 'floor'))
      assert.match(planeFile(runScratchDir, 'route-coverage.json'), /"unprobedRoutes"/)
      for (const name of counters.keys()) assert.doesNotMatch(name, /projection_failed/)
    }
  })
})
