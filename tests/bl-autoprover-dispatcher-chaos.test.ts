/**
 * No host auto-prover, through the real engine (Rung 1, `$0`): the Root session, orchestrator, worker pool, board and
 * `kovo-board` verbs are the production ones; only the LLM and the kernel verdict are scripted.
 *
 *   1. 25 open leads start no session and never take a slot from a Root spawn; a spawn past the ceiling is refused;
 *   2. a worker posts, claims and proves its lead in one session, and `kovo-board attach` moves its claim in place;
 *   3. a confirmation elsewhere never stops a worker;
 *   4. `messages[0..1]` stay byte-identical across every turn and every child;
 *   5. `finish_scan` over open leads is accepted, and holds only for running workers;
 *   6. host wire facts post no lead, however many one explore round shows;
 *   7. a worker lost to a provider outage gives its lead back and is not replaced.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { createContractScope, withContractScope } from '../src/server/core/contracts/index.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  createRouteHopTap,
  type RouteHopTap,
} from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { confirmedOn } from './helpers/attested-operation.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const TARGET = 'http://app-a.test'
const ROOT = 'coordinator'
const ROUTE = 'GET /api/items/:id'
const ORACLE = 'cross_tenant_read'

type Call = readonly [name: string, args: object]
type Reply = SwarmLlmResponse | Promise<SwarmLlmResponse>

let callSeq = 0
const reply = (...calls: readonly Call[]): SwarmLlmResponse => ({
  text: calls.length > 0 ? '' : 'report: left open',
  toolCalls: calls.map(([name, args]) => ({
    id: `call-${++callSeq}`,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  model: 'fixture',
  usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
})
const bash = (command: string): Call => ['bash', { command }]
const lead = (text: string, route = ROUTE): Call =>
  bash(`kovo-board lead src --route '${route}' --oracle ${ORACLE} ${text}`)
const worker = (area: string): Call => [
  'spawn_worker',
  { area, brief: `sweep ${area}`, duty: 'prover' },
]
const FINISH: Call = ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]

/** One child as its opening request shows it. */
interface Opened {
  readonly id: string
  readonly brief: string
}

interface Scan {
  /** Children in the order their first turn was served. */
  readonly opened: Opened[]
  /** Newest request of each session past its shared head, as one text. */
  readonly text: (id: string) => string
  readonly c: (name: string) => number
}

interface Script {
  /** Total agents, the Root included. */
  readonly agents: number
  readonly root: (turn: number, scan: Scan, req: SwarmLlmRequest) => Reply
  readonly child: (who: Opened, turn: number, scan: Scan, req: SwarmLlmRequest) => Reply
  readonly deadlineMs?: number
  readonly kernel?: Partial<KovoScanRuntime['kernel']>
  /** The tap a scripted explore round records its hops on (absent: the runtime's inert one). */
  readonly hopTap?: RouteHopTap
  /** Checkout holding `src/items.ts` (absent: a black-box run). */
  readonly repo?: string
}

const openingOf = (id: string, req: SwarmLlmRequest): Opened => {
  const brief = String(req.messages[2]?.content)
  assert.ok(brief.includes('\n[prover] '), brief)
  return { id, brief }
}

/** Run the engine on the script; every request of every session is checked for KV-prefix drift (gate 4). */
async function scan(o: Script): Promise<Scan> {
  const heads = new Map<'root' | 'child', string>()
  let kvPrefixDriftCount = 0
  const children = new Map<string, Opened>()
  const last = new Map<string, readonly string[]>()
  const { rt, c } = chaosRuntime({
    runId: 'bl-autoprover',
    target: TARGET,
    ...(o.kernel ? { kernel: o.kernel } : {}),
    llm: endsByTask({
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const { id, turn } = req.conversation!
        const kind = id === ROOT ? 'root' : 'child'
        const head = JSON.stringify(req.messages.slice(0, 2))
        if (heads.has(kind) && heads.get(kind) !== head) kvPrefixDriftCount += 1
        heads.set(kind, head)
        const messages = req.messages.map(m => JSON.stringify(m))
        const before = last.get(id) ?? []
        if (before.some((m, i) => messages[i] !== m)) kvPrefixDriftCount += 1
        last.set(id, messages)
        texts.set(
          id,
          req.messages
            .slice(2)
            .map(m => m.content ?? '')
            .join('\n'),
        )
        if (kind === 'root') return o.root(turn, out, req)
        const who = children.get(id) ?? openingOf(id, req)
        if (!children.has(id)) {
          children.set(id, who)
          out.opened.push(who)
        }
        return o.child(who, turn, out, req)
      },
    }),
  })
  const texts = new Map<string, string>()
  const out: Scan = {
    opened: [],
    text: id => texts.get(id) ?? '',
    c: name => c(name) ?? 0,
  }
  const run = {
    ...rt,
    ...(o.hopTap ? { hopTap: o.hopTap } : {}),
    ...(o.repo
      ? { repo: { rootDir: o.repo, readSlice: async () => assert.fail('no slice read') } }
      : {}),
  }
  await codingSwarmEngine.run(run, {
    target: TARGET,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: o.agents },
    deadlineMs: o.deadlineMs,
    signal: AbortSignal.timeout(15_000),
  })
  assert.equal(kvPrefixDriftCount, 0, 'messages[0..1] shared and every history append-only')
  return out
}

/** A model call that never answers until the session's own signal aborts it. */
const hang = (req: SwarmLlmRequest): Promise<never> =>
  new Promise((_, reject) => {
    const { signal } = req
    assert.ok(signal, 'every turn carries its session signal')
    const abort = (): void => reject(signal.reason as Error)
    if (signal.aborted) abort()
    else signal.addEventListener('abort', abort, { once: true })
  })

const ids = (s: Scan): string[] => s.opened.map(o => o.id)
const LEADS = Array.from({ length: 25 }, (_, i) => lead(`flaw ${i}`, `GET /api/r${i}/:id`))

describe('gate 1: open leads start nobody', () => {
  it('25 leads take no slot: two spawns start at once, the third is refused by the ceiling alone', async () => {
    const release = Promise.withResolvers<void>()
    const s = await scan({
      agents: 3,
      root: (turn, at) => {
        if (turn === 0) return reply(...LEADS)
        if (turn === 1) {
          assert.deepEqual(at.opened, [])
          assert.match(at.text(ROOT), / active_children=0 .*open_leads=25 .* idle_worker_slots=2 /)
          return reply(worker('src/a'), worker('src/b'), worker('src/c'))
        }
        if (turn === 2) {
          assert.match(at.text(ROOT), /spawned w1 area='src\/a'; active_children=1 max_children=2/)
          assert.match(at.text(ROOT), /spawned w2 area='src\/b'; active_children=2 max_children=2/)
          assert.match(at.text(ROOT), /spawn_worker refused: active_children=2 max_children=2/)
          release.resolve()
        }
        return reply(FINISH)
      },
      child: () => release.promise.then(() => reply()),
    })
    assert.deepEqual(ids(s).sort(), ['w1', 'w2'])
    assert.equal(s.c('root.spawn'), 2)
    assert.equal(s.c('peak_concurrency'), 3, 'never past the operator topology')
    assert.equal(s.c('board.lead_claimed'), 0)
    assert.equal(s.c('root.finish.inconclusive'), 1)
  })
})

function checkout(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'bl-autoprover-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'src'))
  writeFileSync(join(dir, 'src/items.ts'), 'export const read = id => db.items.get(id)\n')
  return dir
}

describe('gate 2: one session posts, claims and proves', () => {
  it('a worker proves its own lead in the session that posted it', async () => {
    const proved: string[] = []
    const s = await scan({
      agents: 4,
      kernel: {
        runProofScript: async i => {
          proved.push(i.oracle)
          return { ...confirmedOn(ROUTE, 'rcpt-1'), oracle: i.oracle, round: 1 }
        },
      },
      root: turn => reply(turn === 0 ? worker('src') : FINISH),
      child: (_who, turn) => {
        if (turn === 0) return reply(lead('no owner check'))
        if (turn === 1) return reply(bash('kovo-board claim 2'))
        const command = `kovo-run --prove ${ORACLE} --op "${ROUTE}"`
        return turn === 2 ? reply(['bash', { command, stdin: 'proof script' }]) : reply()
      },
    })
    assert.deepEqual([ids(s), proved], [['w1'], [ORACLE]])
    assert.equal(s.c('board.lead_claimed'), 1)
    assert.equal(s.c('board.lead_settled_confirmed'), 1)
    assert.equal(s.c('board.lead_claim_released'), 0)
  })

  it('attach keeps the claim with the worker that names the route of its unrouted lead', async t => {
    const s = await scan({
      agents: 4,
      repo: checkout(t),
      root: turn => reply(turn === 0 ? worker('src') : FINISH),
      child: (_who, turn) => {
        switch (turn) {
          case 0:
            return reply(
              bash(`kovo-board lead src --at src/items.ts:1 --oracle ${ORACLE} no owner check`),
            )
          case 1:
            return reply(bash('kovo-board claim 2'))
          case 2:
            return reply(bash(`kovo-board attach 2 --route '${ROUTE}' --oracle ${ORACLE}`))
          case 3:
            return reply(bash('kovo-board leads'))
          default:
            return reply()
        }
      },
    })
    assert.deepEqual(ids(s), ['w1'])
    assert.match(s.text('w1'), /\[claimed by w1\] #\d+ lead .*GET \/api\/items/)
    assert.equal(s.c('board.lead_route_attached'), 1)
    assert.equal(s.c('board.lead_claimed'), 1)
  })
})

describe('gate 3: a closed lead stops nobody', () => {
  it('a confirmation by the Root leaves the worker that held the lead running', async () => {
    const claimed = Promise.withResolvers<void>()
    const release = Promise.withResolvers<void>()
    const s = await scan({
      agents: 2,
      kernel: {
        runProofScript: async i => ({
          ...confirmedOn(ROUTE, 'rcpt-1'),
          oracle: i.oracle,
          round: 1,
        }),
      },
      root: async turn => {
        if (turn === 0) return reply(worker('src'))
        if (turn === 1) {
          await claimed.promise
          const command = `kovo-run --prove ${ORACLE} --op "${ROUTE}"`
          return reply(['bash', { command, stdin: 'proof script' }])
        }
        release.resolve()
        return reply(FINISH)
      },
      child: async (_who, turn) => {
        if (turn === 0) return reply(lead('copy param'))
        if (turn === 1) return reply(bash('kovo-board claim 2'))
        claimed.resolve()
        await release.promise
        return reply()
      },
    })
    assert.equal(s.c('board.lead_settled_confirmed'), 1)
    assert.equal(s.c('worker.stop_requested_by_root'), 0)
    assert.equal(s.c('worker.stop.finished'), 1)
  })
})

describe('gate 5: finish, budget and deadline', () => {
  it('open leads hold no finish_scan', async () => {
    const s = await scan({
      agents: 2,
      root: turn => reply(...(turn === 0 ? LEADS.slice(0, 3) : [FINISH])),
      child: () => assert.fail('no session starts on a lead'),
    })
    assert.equal(s.c('root.finish.inconclusive'), 1)
    assert.equal(s.c('root.finish.refused_children_in_flight'), 0)
  })

  it('a running worker does, until its report was read', async () => {
    const s = await scan({
      agents: 2,
      root: turn => reply(turn === 0 ? worker('src') : FINISH),
      child: () => reply(),
    })
    assert.match(s.text(ROOT), /finish_scan not applied: sub-worker results not delivered yet/)
    assert.equal(s.c('root.finish.inconclusive'), 1)
  })

  it('a passed deadline stops the running worker', async () => {
    const s = await scan({
      agents: 2,
      deadlineMs: Date.now() + 700,
      root: turn => (turn === 0 ? reply(worker('src')) : reply()),
      child: (_who, _turn, _scan, req) => hang(req),
    })
    assert.deepEqual(ids(s), ['w1'])
    assert.equal(s.c('stop.deadline'), 1)
  })
})

describe('gate 6: a wire anomaly posts no lead and starts no worker', () => {
  const hopTap = createRouteHopTap(name => assert.fail(name))
  /** One explore round in which both personas write to each of 10 routes: 10 `multi_persona_write` facts. */
  const runExploreScript: KovoScanRuntime['kernel']['runExploreScript'] = async () => ({
    ...{ ok: true, exitCode: 0, consoleLines: [], notes: [] },
    browserExchanges: 0,
    exchanges: tapExchanges(
      { recordHop: hop => hopTap.record(hop, []) },
      TARGET,
      Array.from({ length: 20 }, (_, i) => ({
        ...{ exchangeId: `e${i}`, persona: i % 2 === 0 ? 'alice' : 'bob', method: 'PUT' },
        ...{ path: `/api/w${i >> 1}`, status: 200, bytes: 2, preview: '{}' },
        universe: { kind: 'canonical' as const },
        ...{ bodyDigest: `sha256:${i}`, foreignCanaryHits: [] },
      })),
    ),
  })
  const explore: Call = ['bash', { command: 'kovo-run', stdin: "await alice.fetch('/')" }]

  for (const own of [0, 1])
    it(`10 wire anomalies and ${own} session-authored lead(s) start no worker`, async () => {
      const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
      const s = await withContractScope(scope, () =>
        scan({
          agents: 4,
          kernel: { runExploreScript },
          hopTap,
          root: turn => {
            if (turn === 0) return reply(explore)
            if (turn === 1)
              return reply(...(own === 1 ? [lead('no owner check')] : []), bash('kovo-board leads'))
            return reply(FINISH)
          },
          child: () => reply(),
        }),
      )
      scope.assertClean()
      assert.equal(s.c('wire_anomaly.multi_persona_write'), 10)
      assert.doesNotMatch(s.text(ROOT), /lead \(host\)|\[wire_fact/)
      assert.equal(s.text(ROOT).includes('no leads'), own === 0, s.text(ROOT))
      assert.equal(s.opened.length, 0)
      assert.equal(s.c('root.spawn'), 0)
    })
})

describe('gate 7: a worker lost to its provider', () => {
  it('gives its lead back and is not replaced', async () => {
    const s = await scan({
      agents: 2,
      root: turn => (turn === 0 ? reply(worker('src')) : turn === 1 ? reply() : reply(FINISH)),
      child: (_who, turn) => {
        if (turn === 0) return reply(lead('one'))
        if (turn === 1) return reply(bash('kovo-board claim 2'))
        throw new ProviderFailureError('upstream down', { kind: 'server', status: 503 })
      },
    })
    assert.deepEqual(ids(s), ['w1'])
    assert.equal(s.c('worker.stop.failed_isolated'), 1)
    assert.equal(s.c('board.lead_claim_released'), 1)
    assert.match(s.text(ROOT), /^open_lead \{.*"seq":2\b/m)
  })
})
