/**
 * P42 A4 (Rung 1, hermetic, `$0`, < 5s): the live frontier the Root reads, over the REAL ledger, hop tap and engine.
 *   (a) unprobed operations stay verbatim in discovery order beside the concrete live paths, and carry the one holding
 *       their ids;
 *   (b) one engine run delivers them through `wait_for_workers`.
 * The KV prefix is pinned by `swarm-prompt-kv-prefix.test.ts`; none of these facts is rendered into a prompt.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'

import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { unprobedWriteRoutesOf } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  rootIdleSurfaceOf,
  UnprobedWriteRouteDeltas,
} from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TARGET = 'http://app-a.test'

function harness() {
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
    onAnomaly: () => {},
  })
  let seq = 0
  const send = (method: string, path: string, status: number) =>
    ledger.recordHop(
      tappedHop({
        ...{ url: `${TARGET}${path}`, persona: 'alice', method, status },
        exchangeId: `x${(seq += 1)}`,
      }),
    )
  const deltas = new UnprobedWriteRouteDeltas()
  const facts = () => ({ ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] })
  const idle = () => {
    const s = rootIdleSurfaceOf({
      ...{ maxChildren: 2, activeChildren: 0, remainingWallSec: null, routeCoverageFile: null },
      ...{ tier0Open: () => [], unprobedRouteFamilies: () => [], repeatedRejectClasses: [] },
      ...{ routes: facts(), writeRouteDeltas: deltas, provesRun: { authz: 0, nonAuthz: 0 } },
    })
    assert.ok(s?.slots === 'idle')
    return s
  }
  return { ledger, send, idle, facts, deltas }
}

describe('(a) raw live paths beside verbatim unprobed operations', () => {
  const declared = [
    ['DELETE', '/legacy/users/{id}'],
    ['PATCH', '/items/{id}'],
    ['GET', '/ctx/api/items/{id}/notes/{noteId}'],
    ['DELETE', '/ctx/api/teams/{id}'],
    ['GET', '/ctx/api/status'],
  ] as const
  const names = declared.map(([m, p]) => `${m} ${p}`)
  const seeded = () => {
    const h = harness()
    h.ledger.seedDeclaredRoutes(
      declared.map(([method, pathTemplate]) => ({ method, pathTemplate })),
    )
    h.send('DELETE', '/legacy/users/4', 404)
    return h
  }

  test('live traffic neither reorders nor rewrites the unprobed list', () => {
    const { ledger, send, idle, facts } = seeded()
    for (const path of ['/ctx/api/items', '/ctx/api/items/7', '/ctx/api/users'])
      send('GET', path, 200)
    const cov = ledger.probeCoverage()
    assert.deepEqual(cov.unprobedRoutes, names)
    assert.deepEqual(
      cov.notFoundOnlyRoutes.map(r => r.op),
      ['DELETE /legacy/users/:id'],
    )
    assert.deepEqual(unprobedWriteRoutesOf(facts()), [names[0], names[1], names[3]])
    const s = idle()
    assert.deepEqual(s.unprobedWriteRoutes.added, [names[0], names[1], names[3]])
    assert.deepEqual(s.observedLivePaths, {
      total: 3,
      added: ['/ctx/api/items', '/ctx/api/items/7', '/ctx/api/users'],
    })
    assert.deepEqual(s.unprobedLivePrefixOps, {
      total: 1,
      added: [{ op: names[2], liveExemplar: '/ctx/api/items/7' }],
    })
  })

  test('one live id path is enough: no dominant prefix gates its exemplar', () => {
    const { send, idle } = seeded()
    send('GET', '/ctx/api/teams/3', 200)
    assert.deepEqual(idle().unprobedLivePrefixOps.added, [
      { op: names[3], liveExemplar: '/ctx/api/teams/3' },
    ])
  })

  test('a later result names only new live paths, a fresh conversation all of them', () => {
    const { send, idle, deltas } = seeded()
    send('GET', '/ctx/api/items/7', 200)
    idle()
    send('GET', '/ctx/api/items/8', 200)
    send('GET', '/ctx/api/users', 200)
    send('GET', '/ctx/api/orders', 403)
    assert.deepEqual(idle().observedLivePaths, { total: 2, added: ['/ctx/api/users'] })
    deltas.reset()
    assert.deepEqual(idle().observedLivePaths.added, ['/ctx/api/items/7', '/ctx/api/users'])
  })

  test('an id no live path carried is never invented', () => {
    const { send, idle } = seeded()
    for (const path of ['/ctx/api/items', '/ctx/api/orders', '/ctx/api/users'])
      send('GET', path, 200)
    send('GET', '/ctx/api/items/7', 403)
    assert.deepEqual(idle().unprobedLivePrefixOps, { total: 0, added: [] })
  })
})

test('(b) one engine run delivers both facts through wait_for_workers', async t => {
  const spec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'app-a', version: '1' },
    paths: { '/ctx/api/items/{id}/share': { post: {} } },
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
  const stdin = ['/openapi.json', '/ctx/api/items', '/ctx/api/items/7', '/ctx/api/users']
    .map(path => `await kovo.http('bob', '${path}')`)
    .join('\n')
  const calls: readonly (readonly [string, object])[] = [
    ['bash', { command: 'kovo-run', stdin }],
    ['wait_for_workers', { waitSec: 1 }],
    ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
  ]
  let turns = 0
  let transcript: readonly { readonly role: string; readonly content?: unknown }[] = []
  const llm: SwarmLlmPort = {
    ...{ model: 'fixture', contextWindow: 200_000, calls: () => turns, spendUsd: () => 0 },
    complete: async req => {
      transcript = [...req.messages]
      const [name, args] = calls[Math.min(turns, calls.length - 1)]!
      turns += 1
      const fn = { name, arguments: JSON.stringify(args) }
      return {
        text: '',
        toolCalls: [{ id: `c${turns}`, type: 'function' as const, function: fn }],
        ...{ finishReason: 'tool_calls', model: 'fixture' },
        usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
      }
    },
  }
  const engineRt: SeamCodingSwarmRuntime = { ...rt, llm }
  await codingSwarmEngine.run(engineRt, {
    target: `${target}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 1 },
  })
  const waited = transcript.map(m => String(m.content ?? '')).find(c => c.includes('"idleSurface"'))
  assert.ok(waited, 'wait_for_workers answered')
  assert.match(waited, /"observedLivePaths": \{\s*"total": 4,[^\]]*"\/ctx\/api\/items\/7"/)
  assert.match(
    waited,
    /"op": "POST \/ctx\/api\/items\/:id\/share",\s*"liveExemplar": "\/ctx\/api\/items\/7"/,
  )
})
