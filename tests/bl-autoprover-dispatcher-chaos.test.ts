/**
 * The host auto-prover dispatcher through the real engine (Rung 1, `$0`): the Root session, orchestrator, dispatch queue,
 * worker pool, board and `kovo-board` verbs are the production ones; only the LLM and the kernel verdict are scripted.
 *
 *   1. 25 queued leads never refuse or outrun a Root finder;
 *   2. two leads on one `(origin, route, oracle)` get two provers;
 *   3. `kovo-board attach` moves a prover's claim in place: no second prover;
 *   4. a lead that closes cancels its queued and its running prover;
 *   5. `messages[0..1]` stay byte-identical across every turn and every child;
 *   6. `finish_scan` drains cleanly, and a spent budget or a passed deadline starts nothing more;
 *   7. host wire-fact leads start no prover, however many one explore round shows;
 *   8. a prover lost to a provider outage is replaced once; one that threw on its own never is.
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
import { coalescedWake } from '../src/server/engine/coding-swarm/worker-dispatch-queue.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { tapExchanges } from './helpers/route-hops.ts'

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
const finder = (area: string): Call => ['spawn_worker', { area, brief: `sweep ${area}` }]
const WAIT: Call = ['wait_for_workers', {}]
const FINISH: Call = ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]

/** One child as its opening request shows it. */
interface Opened {
  readonly id: string
  readonly mode: 'finder' | 'prover'
  /** The lead seq a prover opened on (`null`: a finder). */
  readonly lead: number | null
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
  readonly spendUsd?: () => number
  readonly budgetUsd?: number
  readonly deadlineMs?: number
  readonly kernel?: Partial<KovoScanRuntime['kernel']>
  /** The tap a scripted explore round records its hops on (absent: the runtime's inert one). */
  readonly hopTap?: RouteHopTap
  /** Checkout holding `src/items.ts` (absent: a black-box run). */
  readonly repo?: string
}

const openingOf = (id: string, req: SwarmLlmRequest): Opened => {
  const brief = String(req.messages[2]?.content)
  const held = /You hold the claim on lead #(\d+)\./.exec(brief)
  assert.equal(held !== null, brief.includes('\n[prover] '), brief)
  return held === null
    ? { id, mode: 'finder', lead: null }
    : { id, mode: 'prover', lead: Number(held[1]) }
}

/** Run the engine on the script; every request of every session is checked for KV-prefix drift (gate 5). */
async function scan(o: Script): Promise<Scan> {
  const heads = new Map<'root' | 'child', string>()
  let kvPrefixDriftCount = 0
  const children = new Map<string, Opened>()
  const last = new Map<string, readonly string[]>()
  const { rt, c } = chaosRuntime({
    runId: 'bl-autoprover',
    target: TARGET,
    ...(o.kernel ? { kernel: o.kernel } : {}),
    ...(o.spendUsd ? { spendUsd: o.spendUsd } : {}),
    llm: {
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
    },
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
    budgetUsd: o.budgetUsd ?? 50,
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

const provers = (s: Scan): Opened[] => s.opened.filter(o => o.mode === 'prover')
const leads = (s: Scan): (number | null)[] => provers(s).map(p => p.lead)
const LEADS = Array.from({ length: 25 }, (_, i) => lead(`flaw ${i}`, `GET /api/r${i}/:id`))

describe('gate 1: a lead backlog never starves the Root finders', () => {
  it('queues finders behind busy slots, ahead of all 23 queued provers, then drains every lead once', async () => {
    const release = Promise.withResolvers<void>()
    const bothSweep = Promise.withResolvers<void>()
    const s = await scan({
      agents: 3,
      root: (turn, at) => {
        if (turn === 0) return reply(...LEADS)
        if (turn === 1) return reply(finder('src/a'), finder('src/b'), finder('src/c'))
        if (turn === 2) {
          assert.match(at.text(ROOT), /queued w3 area='src\/a'; mode=finder active_children=2/)
          assert.match(at.text(ROOT), / active_provers=2 .*queued_provers=23 /)
          assert.match(
            at.text(ROOT),
            /spawn_worker refused: active_children=2 max_children=2/,
            'only finders fill the finder ceiling: the third one is over it',
          )
          release.resolve()
        }
        return reply(FINISH)
      },
      child: async (who, _turn, at) => {
        if (who.mode === 'prover') await release.promise
        else {
          if (at.opened.filter(o => o.mode === 'finder').length === 2) bothSweep.resolve()
          await bothSweep.promise // neither frees a slot for a third prover before both started
        }
        return reply()
      },
    })
    assert.deepEqual(
      s.opened.slice(0, 4).map(o => o.mode),
      ['prover', 'prover', 'finder', 'finder'],
    )
    assert.equal(new Set(leads(s)).size, 25)
    assert.equal(provers(s).length, 25)
    assert.equal(s.c('root.spawn.finder'), 2)
    assert.equal(s.c('peak_concurrency'), 3, 'never past the operator topology')
    assert.equal(s.c('root.finish.inconclusive'), 1)
  })

  it('a finder spawned into a free slot starts at once', async () => {
    const release = Promise.withResolvers<void>()
    const s = await scan({
      agents: 4,
      root: turn => {
        if (turn === 0) return reply(lead('one'), finder('src/a'))
        release.resolve()
        return reply(FINISH)
      },
      child: () => release.promise.then(() => reply()),
    })
    assert.match(s.text(ROOT), /spawned w\d area='src\/a'; mode=finder/)
    assert.equal(s.opened.length, 2)
  })

  it('stop_worker withdraws a finder that has not started', async () => {
    const release = Promise.withResolvers<void>()
    const s = await scan({
      agents: 2,
      root: turn => {
        if (turn === 0) return reply(lead('one'))
        if (turn === 1) return reply(finder('src/a'))
        if (turn === 2) return reply(['stop_worker', { workerId: 'w2', reason: 'not needed' }])
        release.resolve()
        return reply(FINISH)
      },
      child: () => release.promise.then(() => reply()),
    })
    assert.match(s.text(ROOT), /withdrew queued finder w2/)
    assert.deepEqual(
      s.opened.map(o => o.id),
      ['w1'],
    )
  })
})

describe('gate 2: no host dedup on (origin, route, oracle)', () => {
  it('two sinks on one route and oracle get two provers', async () => {
    const s = await scan({
      agents: 4,
      root: turn => reply(...(turn === 0 ? [lead('copy param'), lead('prefill param')] : [FINISH])),
      child: () => reply(),
    })
    assert.deepEqual(new Set(leads(s)), new Set([1, 2]))
    assert.equal(provers(s).length, 2)
  })

  it('a prover that stopped without settling leaves its lead open and is never respawned', async () => {
    const s = await scan({
      agents: 4,
      root: turn => reply(turn === 0 ? lead('one') : turn < 3 ? WAIT : FINISH),
      child: () => reply(),
    })
    assert.equal(provers(s).length, 1)
    assert.match(s.text(ROOT), /"openLeadCount": 1,[^]*"queuedProvers": 0,/)
  })
})

function checkout(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'bl-autoprover-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'src'))
  writeFileSync(join(dir, 'src/items.ts'), 'export const read = id => db.items.get(id)\n')
  return dir
}

describe('gate 3: attach moves the claim in place', () => {
  it('a prover that names the route of its unrouted lead keeps it, with no second prover', async t => {
    const s = await scan({
      agents: 4,
      repo: checkout(t),
      root: turn =>
        reply(
          turn === 0
            ? bash(`kovo-board lead src --at src/items.ts:1 --oracle ${ORACLE} no owner check`)
            : FINISH,
        ),
      child: (who, turn) => {
        if (turn === 0)
          return reply(bash(`kovo-board attach ${who.lead} --route '${ROUTE}' --oracle ${ORACLE}`))
        return turn === 1 ? reply(bash('kovo-board leads')) : reply()
      },
    })
    assert.equal(s.opened.length, 1, 'one prover')
    assert.match(s.text('w1'), /\[source src\/items\.ts:1\]/, 'it opened on the anchored lines')
    assert.match(s.text('w1'), /\[claimed by w1\] #\d+ lead .*GET \/api\/items/)
    assert.equal(s.c('board.lead_route_attached'), 1)
    assert.equal(s.c('board.lead_claimed'), 1)
    assert.equal(s.c('root.spawn.prover'), 1)
  })
})

describe('gate 4: a closed lead cancels its prover', () => {
  it('a confirmation stops the running prover and drops the queued one', async () => {
    const running = Promise.withResolvers<void>()
    const s = await scan({
      agents: 2,
      kernel: {
        runProofScript: async i => ({
          confirmed: true,
          oracle: i.oracle,
          round: 1,
          receiptId: 'rcpt-1',
        }),
      },
      root: async turn => {
        if (turn === 0) return reply(lead('copy param'), lead('prefill param'))
        if (turn > 1) return reply(FINISH)
        await running.promise
        const command = `kovo-run --prove ${ORACLE} --op "${ROUTE}"`
        return reply(['bash', { command, stdin: 'proof script' }])
      },
      child: (_who, _turn, _scan, req) => {
        running.resolve()
        return hang(req)
      },
    })
    assert.deepEqual(leads(s), [1], 'the queued prover never started')
    assert.equal(s.c('root.auto_prover.cancelled_active'), 1)
    assert.equal(s.c('root.auto_prover.cancelled_queued'), 1)
    assert.equal(s.c('worker.stop.stopped_by_root'), 1)
    assert.match(s.text(ROOT), /stopped_by_root \(reason: lead #1 closed: confirmed /)
  })

  it('an acquittal by its own prover lets that prover report, and a lead the Root claims never gets one', async t => {
    const release = Promise.withResolvers<void>()
    const s = await scan({
      agents: 2,
      repo: checkout(t),
      root: turn => {
        if (turn === 0) return reply(lead('one'), lead('a reworded copy of one'))
        if (turn === 1) return reply(bash('kovo-board claim 2'), bash('kovo-board leads'))
        release.resolve()
        return reply(FINISH)
      },
      child: async (who, turn) => {
        await release.promise
        return turn === 0
          ? reply(
              bash(
                `kovo-board acquit ${who.lead} --basis source --at src/items.ts:1 the read is public`,
              ),
            )
          : reply()
      },
    })
    assert.match(s.text(ROOT), /\[claimed by coordinator\] #2 lead/)
    assert.deepEqual(leads(s), [1])
    assert.equal(s.c('board.lead_acquitted_source'), 1)
    assert.equal(s.c('root.auto_prover.cancelled_active'), 0)
    assert.equal(s.c('worker.stop.finished'), 1)
  })
})

describe('gate 6: finish, budget and deadline', () => {
  it('a held finish_scan states the queue and lets it drain; an accepted one starts nothing more', async () => {
    const s = await scan({
      agents: 2,
      root: turn => reply(...(turn === 0 ? LEADS.slice(0, 3) : [FINISH])),
      child: () => reply(),
    })
    assert.equal(provers(s).length, 3)
    assert.match(
      s.text(ROOT),
      /finish_scan not applied: .*active_children=1 .* active_provers=1 queued_provers=[12] /,
    )
    assert.equal(s.c('root.finish.inconclusive'), 1)
  })

  it('a spent budget starts no queued prover', async () => {
    const running = Promise.withResolvers<void>()
    const release = Promise.withResolvers<void>()
    let spend = 0
    const s = await scan({
      agents: 2,
      budgetUsd: 10,
      spendUsd: () => spend,
      root: async turn => {
        if (turn === 0) return reply(...LEADS)
        await running.promise
        spend = 10
        release.resolve()
        return reply(FINISH)
      },
      child: () => {
        running.resolve()
        return release.promise.then(() => reply())
      },
    })
    assert.deepEqual(leads(s), [1])
    assert.equal(s.c('root.spawn.prover'), 1)
  })

  it('a passed deadline stops the running prover and starts no queued one', async () => {
    const s = await scan({
      agents: 2,
      deadlineMs: Date.now() + 700,
      root: turn => reply(...(turn === 0 ? LEADS : [WAIT])),
      child: (_who, _turn, _scan, req) => hang(req),
    })
    assert.deepEqual(leads(s), [1])
    assert.equal(s.c('stop.deadline'), 1)
  })
})

describe('gate 7: a wire anomaly posts no lead and starts no prover', () => {
  const hopTap = createRouteHopTap(name => assert.fail(name))
  /** One explore round in which both personas write to each of 10 routes: 10 `multi_persona_write` facts. */
  const runExploreScript: KovoScanRuntime['kernel']['runExploreScript'] = async () => ({
    ...{ ok: true, exitCode: 0, consoleLines: [], notes: [] },
    ...{ browserExchanges: 0, autoSettle: NO_AUTO_SETTLE },
    exchanges: tapExchanges(
      { recordHop: hopTap.record },
      TARGET,
      Array.from({ length: 20 }, (_, i) => ({
        ...{ exchangeId: `e${i}`, persona: i % 2 === 0 ? 'alice' : 'bob', method: 'PUT' },
        ...{ path: `/api/w${i >> 1}`, status: 200, bytes: 2, preview: '{}' },
        ...{ bodyDigest: `sha256:${i}`, foreignCanaryHits: [] },
      })),
    ),
  })
  const explore: Call = ['bash', { command: 'kovo-run', stdin: "await alice.fetch('/')" }]

  for (const own of [0, 1])
    it(`10 wire anomalies and ${own} session-authored lead(s) start ${own} prover(s)`, async () => {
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
            return reply(turn === 2 ? WAIT : FINISH)
          },
          child: () => reply(),
        }),
      )
      scope.assertClean()
      assert.equal(s.c('wire_anomaly.multi_persona_write'), 10)
      assert.doesNotMatch(s.text(ROOT), /lead \(host\)|\[wire_fact/)
      assert.equal(s.text(ROOT).includes('no leads'), own === 0, s.text(ROOT))
      assert.equal(s.opened.length, own)
      assert.equal(s.c('root.spawn.prover'), own)
    })
})

describe('gate 8: a prover lost to its provider', () => {
  const outage = () => new ProviderFailureError('upstream down', { kind: 'server', status: 503 })
  const run = (child: Script['child']) =>
    scan({
      agents: 2,
      root: turn => reply(turn === 0 ? lead('one') : turn < 4 ? WAIT : FINISH),
      child,
    })

  it('is replaced by one retry that works the same lead', async () => {
    const s = await run(who => {
      if (who.id === 'w1') throw outage()
      return reply()
    })
    assert.deepEqual(leads(s), [1, 1])
    assert.equal(s.c('board.prover_requeued_after_infra'), 1)
    assert.equal(s.c('worker.stop.failed_isolated'), 1)
    assert.equal(s.c('worker.stop.finished'), 1)
  })

  it('is never replaced twice, and a throw of its own never at all', async () => {
    const down = await run(() => {
      throw outage()
    })
    assert.deepEqual(leads(down), [1, 1])
    assert.equal(down.c('board.prover_requeued_after_infra'), 1)
    const crash = await run(() => {
      throw new TypeError('crashes on this lead every time')
    })
    assert.deepEqual(leads(crash), [1])
    assert.equal(crash.c('board.prover_requeued_after_infra'), 0)
  })
})

describe('coalescedWake', () => {
  it('runs once after the current step, never on a dead run, and hands a throw to `fail`', async () => {
    let live = true
    let runs = 0
    const failed: unknown[] = []
    const boom = new Error('launch failed')
    const wake = coalescedWake({
      run: () => {
        runs += 1
        if (runs === 2) throw boom
      },
      live: () => live,
      fail: err => void failed.push(err),
    })
    for (let i = 0; i < 3; i++) wake()
    assert.equal(runs, 0)
    await Promise.resolve()
    assert.equal(runs, 1)
    wake()
    await Promise.resolve()
    assert.deepEqual(failed, [boom])
    live = false
    wake()
    await Promise.resolve()
    assert.equal(runs, 2)
  })
})
