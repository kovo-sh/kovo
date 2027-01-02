/**
 * P42 A4 (Rung 1, hermetic, `$0`, < 5s): one real engine run delivers the live route count on `[host progress]`
 * and the concrete live paths through the `route-coverage.json` it points at. The KV prefix is pinned by
 * `swarm-prompt-kv-prefix.test.ts`; none of these facts is rendered into a prompt.
 */
import { NO_PROVES_LINE } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'

import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

test('one engine run delivers the live route count and the file holding the paths', async t => {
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
    .map(path => `await kovo.user('bob').fetch('${path}')`)
    .join('\n')
  const calls: readonly (readonly [string, object])[] = [
    ['bash', { command: 'kovo-run', stdin }],
    ['bash', { command: 'cat /kovo-shared/route-coverage.json' }],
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
    deadlineMs: undefined,
    signal: undefined,
  })
  const texts = transcript.map(m => String(m.content ?? ''))
  const progress = texts.find(c => c.startsWith('[host progress]')) ?? ''
  const [footer, ...facts] = progress.split('\n')
  assert.match(
    footer!,
    / max_children=0 .* live_routes=4 .* route_coverage=\S*route-coverage\.json$/,
  )
  const served = ['/openapi.json', '/ctx/api/items', '/ctx/api/items/:id', '/ctx/api/users']
    .map(
      path =>
        `GET ${path} (authz,input_execution,header_contract,disclosure) ` +
        'coverage=single_persona_2xx served=bob untested=anonymous proves=0',
    )
    .join('; ')
  assert.deepEqual(facts, [
    NO_PROVES_LINE,
    `[host facts] unproved_served_claims=4 [${served}]`,
    '[host facts] unsent_mutating_ops=1 [POST /ctx/api/items/:id/share]',
    '[host facts] unvisited_source_dirs=1 [src/]',
  ])
  const coverage = texts.find(c => c.includes('"operations": ['))
  assert.ok(coverage, 'the file the footer names reads back')
  assert.match(coverage, /"liveExemplar": "\/ctx\/api\/items\/7"/)
  assert.match(
    coverage,
    /"op": "POST \/ctx\/api\/items\/:id\/share",\s*"origin": "[^"]+",\s*"state": "\w+",\s*"sources": \[\s*"served_spec"/,
  )
})
