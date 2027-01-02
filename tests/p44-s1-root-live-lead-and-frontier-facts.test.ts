/**
 * P44 S1 (Rung 1, hermetic, `$0`, < 5s): the Root's `[host progress]` line counts unassigned leads and live routes
 * whatever tool the turn called.
 *   (a) one real engine run whose Root never waits and whose only worker slot is busy;
 *   (b) a spawn on a lead takes it out of `open_leads` while its worker runs;
 *   (c) the Root prompt carries one dispatch sentence beside the untouched scoring objective.
 */
import { operationKey } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'

import { sessionPromptText } from '../scripts/lib/session-prompt-token-budget.mts'
import type { LeadPacketReader } from '../src/server/engine/coding-swarm/anchor-packet-attach.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  FRESH_ROLE_PROGRESS,
  roleProgressFacts,
} from '../src/server/engine/coding-swarm/root-session.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { emptySurfaceHost, NO_PROVES_LINE } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const SCORING_OBJECTIVE_PIN =
  'Scoring: only a host-confirmed kernel verdict of a `kovo.probe` script confirms a defect; others can seal ' +
  'an effect (`effect_policy_open`) for policy review: once sealed, never re-prove the same, higher or owner ' +
  'role; try untested non-AuthZ sinks, lower roles, anon. Use the ' +
  "handler's real HTTP verb (GET / POST / PATCH / DELETE)."

type Call = readonly [name: string, args: object]
type Message = { readonly role: string; readonly content?: unknown }

const textOf = (m: Message): string => String(m.content ?? '')

test('(a) a bash-only Root with every slot busy reads the lead and live route counts', async t => {
  // Only the spec the Root's own round fetches declares the write sibling of the live item route.
  const spec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'app-a', version: '1' },
    paths: { '/api/items/{id}': { post: {} } },
  })
  const server = createServer((req, res) => {
    const isSpec = req.url === '/openapi.json'
    res.writeHead(200, { 'content-type': isSpec ? 'application/json' : 'text/html' })
    res.end(isSpec ? spec : 'ok')
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const rt = await createSeamScanRuntime({
    target,
    personas: { bob: { headers: { 'x-persona': 'bob' }, tenant: 't1', role: 'member' } },
    seedTemplates: [],
  })
  t.after(() => rt.dispose())

  const swept = Promise.withResolvers<void>()
  const posted = Promise.withResolvers<void>()
  const release = Promise.withResolvers<void>()
  const lead = "kovo-board lead src/api --route 'GET /api/items/:id' --oracle cross_tenant_read x"
  const ROUND =
    "await kovo.user('bob').fetch('/openapi.json'); await kovo.user('bob').fetch('/api/items/7')"
  const rootCalls: readonly Call[] = [
    ['spawn_worker', { duty: 'prover', area: 'src/api', brief: 'sweep the handlers' }],
    ['bash', { command: 'kovo-run', stdin: ROUND }],
    ['bash', { command: 'kovo-board fact --basis source_only idle' }],
    ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
  ]
  const guard = createKvPrefixGuard({ prefixMessages: 2 })
  let served = 0
  let rootTurns = 0
  let rootId = ''
  let transcript: readonly Message[] = []
  const reply = (calls: readonly Call[], text = '') => ({
    text,
    toolCalls: calls.map(([name, args], i) => ({
      id: `c${served}-${i}`,
      type: 'function' as const,
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
    model: 'fixture',
    usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
  })
  const llm = endsByTask({
    ...{ model: 'fixture', contextWindow: 200_000, calls: () => served, spendUsd: () => 0 },
    complete: async req => {
      served += 1
      const { id, turn } = req.conversation!
      if (rootId === '') rootId = id
      if (id !== rootId) {
        if (turn === 0) {
          await swept.promise
          return reply([['bash', { command: lead }]])
        }
        posted.resolve()
        await release.promise
        return reply([], 'swept src/api')
      }
      transcript = [...req.messages]
      guard.apply(
        id,
        rootTurns,
        req.messages.map(m => ({ ...m, content: m.content ?? '' })),
      )
      const call = rootCalls[Math.min(rootTurns, rootCalls.length - 1)]!
      rootTurns += 1
      if (rootTurns === 2) {
        swept.resolve()
        await posted.promise
      }
      if (call[0] === 'finish_scan') release.resolve()
      return reply([call])
    },
  })
  const engineRt: SeamCodingSwarmRuntime = { ...rt, llm }
  await codingSwarmEngine.run(engineRt, {
    target: `${target}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 2 },
    deadlineMs: undefined,
    signal: undefined,
  })

  const progress = transcript.map(textOf).filter(c => c.startsWith('[host progress]'))
  // The footer right after the `kovo-run` bash turn, the worker still running.
  const next = progress.find(c => c.includes(' open_leads=1 '))
  assert.ok(next, progress.join('\n---\n'))
  assert.match(progress[0]!, / idle_worker_slots=0 /)
  assert.match(
    next,
    / idle_worker_slots=0 active_provers=1 /,
    'an unchanged slot count is repeated',
  )
  assert.doesNotMatch(next, /max_children/, 'any other unchanged count is not')
  assert.match(next, / live_routes=2 /)
  const OPEN =
    '(authz,input_execution,header_contract,disclosure) ' +
    'coverage=single_persona_2xx served=bob untested=anonymous proves=0'
  assert.deepEqual(
    next.split('\n').slice(1),
    [
      NO_PROVES_LINE,
      `[host facts] unproved_served_claims=2 [GET /openapi.json ${OPEN}; GET /api/items/:id ${OPEN}]`,
      '[host facts] unsent_mutating_ops=1 [POST /api/items/:id (sibling_acted=bob)]',
    ],
    'the footer keeps counts, each served read has a row, and no lead has one',
  )
  const kv = guard.telemetry()
  assert.ok(kv.guardedTurns >= rootCalls.length)
  assert.deepEqual(
    [kv.kvPrefixMutations, kv.kvPrefixDriftAbsorbed, kv.conversationPrefixInvalidations],
    [0, 0, 0],
    'messages[0..1] byte-identical and every turn append-only',
  )
})

function harness(leadPacket: LeadPacketReader = () => null) {
  const board = new SwarmBoard()
  const counters: string[] = []
  let launchFails = false
  const running = new Set<string>()
  const host: RootOrchestrationHost = {
    launch: spec => {
      if (launchFails) throw new Error('launch failed')
      running.add(spec.workerId)
    },
    isRunning: id => running.has(id),
    stopWorker: () => 'not_running',
    activeChildren: () => running.size,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    spendUsd: () => 0,
    mainPartMoney: () => moneyLeft(20, 0),
    elapsedSec: () => 1,
    counter: name => void counters.push(name),
  }
  const orchestrator = new RootOrchestrator({
    cfg: { budgetUsd: 20, concurrencyTopology: { explicitOverride: 8 }, deadlineMs: undefined },
    ...{ board, host, rootId: 'root', leadPacket, now: () => 0 },
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
  })
  const role = { kind: 'root', orchestrator, brief: '' } as const
  let state = FRESH_ROLE_PROGRESS
  const progress = (): string => {
    const facts = roleProgressFacts(role, () => {}, state, null)
    state = facts.state
    return facts.text
  }
  /** The full footer, as a fresh session reads it. */
  const footer = (): string => roleProgressFacts(role, () => {}, FRESH_ROLE_PROGRESS, null).text
  const spawn = (args: object) =>
    orchestrator.dispatch({
      id: 'c',
      type: 'function',
      function: {
        name: 'spawn_worker',
        arguments: JSON.stringify({ duty: 'prover', area: 'src/items', brief: 'b', ...args }),
      },
    })
  const failLaunch = (fails: boolean) => void (launchFails = fails)
  return { board, counters, orchestrator, role, progress, footer, spawn, failLaunch }
}

describe('(b) spawned lead seqs', () => {
  test('only a claim decrements open_leads: a spawn on a lead takes one, a failed launch gives it back', async () => {
    const uses: number[] = []
    const h = harness(seq => {
      uses.push(seq)
      return null
    })
    const anchor = {
      origin: null,
      route: operationKey('GET /items/:id'),
      oracle: 'cross_tenant_read',
    }
    h.board.postLead('w9', 'src/items', 'owner check skipped', { kind: 'model_authored' }, anchor)
    h.board.postLead('w9', 'src/web', 'role read from the body', { kind: 'model_authored' })
    assert.match(h.progress(), / open_leads=2 /)
    assert.deepEqual(uses, [], 'a footer reads no source packet')
    await h.spawn({})
    h.failLaunch(true)
    await assert.rejects(h.spawn({ lead: 1 }), /launch failed/)
    assert.match(h.footer(), / open_leads=2 \(authz=1 non_authz=0 untagged=1\)/)
    h.failLaunch(false)
    await h.spawn({ lead: 1 })
    assert.match(h.progress(), / open_leads=1 /, 'the spawn claimed the lead for its worker')
    const wire = { readWire: (cursor: number) => ({ rows: [], cursor }) }
    h.board.leads.claim(2, 'w1', wire)
    assert.equal(h.board.leads.claim(1, 'root', wire).kind, 'refused')
    assert.match(h.progress(), / open_leads=none/)
    assert.doesNotMatch(h.progress(), /open_leads/, 'a zero is stated once')
  })

  test('zero cages: open leads and idle slots never hold a finish or force a spawn', async () => {
    const h = harness()
    h.board.postLead('w9', 'src/items', 'owner check skipped', { kind: 'model_authored' })
    h.progress()
    const args = JSON.stringify({ disposition: 'inconclusive', summary: 'done' })
    const call = { name: 'finish_scan', arguments: args }
    const out = await h.orchestrator.dispatch({ id: 'f', type: 'function', function: call })
    assert.equal(out.kind, 'finished')
    assert.ok(!h.counters.includes('root.spawn'))
  })
})

test('(c) the Root head carries one dispatch sentence beside the untouched scoring objective', () => {
  const { head } = sessionPromptText('root')
  assert.equal(head.split(SCORING_OBJECTIVE_PIN).length, 2, 'objective once, verbatim')
  assert.equal(
    head.split('Whenever open_leads > 0 and idle_worker_slots > 0, start warm provers in parallel')
      .length,
    2,
  )
  const child = sessionPromptText('child_prover').head
  assert.ok(child.includes(SCORING_OBJECTIVE_PIN) && !child.includes('open_leads'))
})
