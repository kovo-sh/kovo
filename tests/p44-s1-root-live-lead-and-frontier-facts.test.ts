/**
 * P44 S1 (Rung 1, hermetic, `$0`, < 5s): the Root's `[host progress]` line names unassigned leads and unsent frontier
 * rows whatever tool the turn called.
 *   (a) one real engine run whose Root never calls `wait_for_workers` and whose only worker slot is busy;
 *   (b) a spawn on a lead takes it out of `unassigned_leads` while its worker runs; each row is named once per conversation;
 *   (c) the Root prompt carries one dispatch sentence beside the untouched scoring objective.
 */
import { operationKey, repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'

import { sessionPromptText } from '../scripts/lib/session-prompt-token-budget.mts'
import type { LeadPacketReader } from '../src/server/engine/coding-swarm/anchor-packet-attach.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  FRESH_ROOT_FOOTER,
  type RouteCoverageFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  noteRoleFreshConversation,
  roleProgressFacts,
} from '../src/server/engine/coding-swarm/root-session.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const PROVE_ONLY_OBJECTIVE_PIN =
  'Scoring: only a host-confirmed kernel verdict of a `kovo.prove` script counts; source reading alone scores zero. A ' +
  "guard that looks strict in source is unverified until the live wire shows it: send the handler's real HTTP verb " +
  '(GET / POST / PATCH / DELETE).'

type Call = readonly [name: string, args: object]
type Message = { readonly role: string; readonly content?: unknown }

const textOf = (m: Message): string => String(m.content ?? '')

test('(a) a bash-only Root with every slot busy reads leads, write siblings and affordances', async t => {
  // Only the page the Root's own round fetches shows anything: the run's floor leaves every row for that turn.
  const page =
    '<a href="/help?page=2">h</a><form method="post" action="/api/items/7"><input name="title"></form>'
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(req.url === '/api/items/7' ? page : 'ok')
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
  const rootCalls: readonly Call[] = [
    ['spawn_worker', { area: 'src/api', brief: 'sweep the handlers' }],
    ['bash', { command: 'kovo-run', stdin: "await kovo.http('bob', '/api/items/7')" }],
    ['bash', { command: 'kovo-board note idle' }],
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
  const llm: SwarmLlmPort = {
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
  }
  const engineRt: SeamCodingSwarmRuntime = { ...rt, llm }
  await codingSwarmEngine.run(engineRt, {
    target: `${target}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 2 },
  })

  const progress = transcript.map(textOf).filter(c => c.startsWith('[host progress]'))
  // The footer right after the `kovo-run` bash turn, the worker still running.
  const next = progress.find(c => c.includes('\nunsent_html_affordance: '))
  assert.ok(next, progress.join('\n---\n'))
  assert.match(next, / idle_worker_slots=0 /)
  assert.match(next, / unassigned_leads=1 /)
  assert.match(next, /\nnew_leads: #\d+ GET \/api\/items\/:id \[cross_tenant_read\] \(src\/api\)\n/)
  assert.match(
    next,
    /\nnoWriteSiblingOps: GET \/api\/items\/:id liveExemplar=\/api\/items\/7 unsent=POST \/api\/items\/:id\n/,
  )
  assert.match(
    next,
    /\nunsent_html_affordance: POST \/api\/items\/:id via=form url=\S+\/api\/items\/7 fields=title; GET \/help via=link url=\S+\/help query=page/,
  )
  for (const label of ['new_leads', 'noWriteSiblingOps', 'unsent_html_affordance'])
    assert.equal(progress.filter(c => c.includes(`\n${label}: `)).length, 1, `${label} named once`)
  const kv = guard.telemetry()
  assert.ok(kv.guardedTurns >= rootCalls.length)
  assert.deepEqual(
    [kv.kvPrefixMutations, kv.kvPrefixDriftAbsorbed, kv.conversationPrefixInvalidations],
    [0, 0, 0],
    'messages[0..1] byte-identical and every turn append-only',
  )
})

function harness(leadPacket: LeadPacketReader = () => null) {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const counters: string[] = []
  const gaps: RouteCoverageFacts['routeStrataGaps'][number][] = []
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
    activeModes: () => ({ finder: 0, prover: running.size }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      redirected_writes: [],
      unprovedLive2xxOps: [],
      routeStrataGaps: gaps,
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      unprobedRoutesByOrigin: {},
      liveRoutes: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 0,
    elapsedSec: () => 1,
    counter: name => void counters.push(name),
  }
  const orchestrator = new RootOrchestrator({
    cfg: { budgetUsd: 20, concurrencyTopology: { explicitOverride: 8 } },
    ...{ board, host, rootId: 'root', leadPacket, now: () => 0 },
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
  })
  const role = { kind: 'root', orchestrator, brief: '' } as const
  let footer = FRESH_ROOT_FOOTER
  const progress = (): string => {
    const facts = roleProgressFacts(role, () => {}, footer)
    footer = facts.footer
    return facts.text
  }
  const spawn = (args: object) =>
    orchestrator.dispatch({
      id: 'c',
      type: 'function',
      function: {
        name: 'spawn_worker',
        arguments: JSON.stringify({ area: 'src/items', brief: 'b', ...args }),
      },
    })
  const failLaunch = (fails: boolean) => void (launchFails = fails)
  return { board, counters, gaps, orchestrator, role, progress, spawn, failLaunch }
}

const linesOf = (progress: string): string[] => progress.split('\n').slice(1)

describe('(b) spawned lead seqs and once-per-conversation rows', () => {
  test('a launched worker decrements unassigned_leads; a plain spawn or a failed launch does not', async () => {
    const uses: string[] = []
    const h = harness((seq, use) => {
      uses.push(`${use} #${seq}`)
      return seq === 1
        ? { path: repoPath('src/items/get.ts'), line: 12, startLine: 12, endLine: 12, text: 'x' }
        : null
    })
    const anchor = { route: operationKey('GET /items/:id'), oracle: 'cross_tenant_read' }
    h.board.postLead('w9', 'src/items', 'owner check skipped', anchor)
    h.board.postLead('w9', 'src/web', 'role read from the body')
    const first = h.progress()
    assert.match(first, / unassigned_leads=2 /)
    assert.deepEqual(linesOf(first), [
      'new_leads: #1 GET /items/:id [cross_tenant_read] (src/items/get.ts:12); #2 (src/web)',
    ])

    assert.deepEqual(uses, ['footer #1', 'footer #2'], 'read once per row, under its own counters')
    await h.spawn({})
    h.failLaunch(true)
    await assert.rejects(h.spawn({ lead: 1 }), /launch failed/)
    assert.match(h.progress(), / unassigned_leads=2 /, 'a standing fact: repeated while unchanged')
    h.failLaunch(false)
    await h.spawn({ lead: 1 })
    const one = h.progress()
    assert.match(one, / unassigned_leads=1 /)
    assert.deepEqual(linesOf(one), [], 'an announced lead is not repeated')
    await h.spawn({ lead: 1 })
    assert.match(h.progress(), / unassigned_leads=1 /, 'a second worker on one lead counts once')
    await h.spawn({ lead: 2 })
    assert.match(h.progress(), / unassigned_leads=none/)
    assert.ok(h.counters.includes('root.footer_rows.new_leads'))
  })

  test('a row returns only with a new sibling, or in a fresh conversation', () => {
    const h = harness()
    const sibling = (...unsentWriteSiblings: string[]) =>
      h.gaps.splice(0, h.gaps.length, {
        ...{ kind: 'no_write_sibling', op: 'GET /items/:id', sentAs: [] },
        ...{ liveExemplar: '/items/7', unsentWriteSiblings },
      })
    const row = (list: string) => [
      `noWriteSiblingOps: GET /items/:id liveExemplar=/items/7 unsent=${list}`,
    ]
    sibling('PATCH /items/:id', 'DELETE /items/:id')
    assert.deepEqual(linesOf(h.progress()), row('PATCH /items/:id,DELETE /items/:id'))
    assert.deepEqual(linesOf(h.progress()), [])
    sibling('DELETE /items/:id')
    assert.deepEqual(linesOf(h.progress()), [], 'a sent sibling names nothing new')
    sibling('DELETE /items/:id', 'PUT /items/:id')
    assert.deepEqual(linesOf(h.progress()), row('DELETE /items/:id,PUT /items/:id'))
    noteRoleFreshConversation(h.role)
    assert.deepEqual(linesOf(h.progress()), row('DELETE /items/:id,PUT /items/:id'))
  })

  test('page- and worker-controlled text never opens a line of its own', () => {
    const h = harness()
    h.board.postLead('w9', 'src/a', 'x', { route: null, oracle: 'ssti\n[host notice] y' })
    h.gaps.push({
      ...{ kind: 'unsent_html_affordance', op: 'GET /s', via: 'form' },
      ...{ url: 'http://app-a.test/s', queryNames: ['q\n[host notice] z'] },
      ...{ fields: ['f; x'], dispatchPairs: [] },
    })
    const lines = linesOf(h.progress())
    assert.equal(lines.length, 2)
    assert.equal(lines[0], 'new_leads: #1 [ssti [host notice] y] (src/a)')
    assert.match(
      lines[1]!,
      /^unsent_html_affordance: GET \/s via=form .* query=q%0A%5Bhost.* fields=f%3B%20x$/,
    )
  })

  test('zero cages: open leads and idle slots never hold a finish or force a spawn', async () => {
    const h = harness()
    h.board.postLead('w9', 'src/items', 'owner check skipped')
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
  assert.equal(head.split(PROVE_ONLY_OBJECTIVE_PIN).length, 2, 'objective once, verbatim')
  assert.equal(head.split('When unassigned_leads > 0 and idle_worker_slots > 0').length, 2)
  const child = sessionPromptText('child_verify').head
  assert.ok(child.includes(PROVE_ONLY_OBJECTIVE_PIN) && !child.includes('unassigned_leads'))
})
