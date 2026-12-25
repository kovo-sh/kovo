/**
 * Discovery seam F5 (Rung 1, `$0`, < 5s): `3xx` answers as raw host facts.
 *   F5: every `3xx` shows its scrubbed `Location`, and a write only ever redirected stays in `redirected_writes`.
 * The E2E drives the PRODUCTION engine, broker and prove host; only the LLM provider and the loopback target are fixtures.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { redirectLocationTemplateOf } from '../src/server/core/http/redirect-location.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderRouteLedgerDiff } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import {
  SwarmRouteLedger,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TARGET = 'http://app-a.test'

function harness(t: TestContext) {
  const plane = mkdtempSync(join(tmpdir(), 'disc-f5-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const counters: Record<string, number> = {}
  const posted: WireAnomaly[] = []
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    personas: [
      { id: 'alice', authenticated: true, tenant: 't1', role: 'admin' },
      { id: 'bob', authenticated: true, tenant: 't1', role: 'member' },
    ],
    onAnomaly: a => void posted.push(a),
  })
  let seq = 0
  const hop = (persona: string, method: string, path: string, status: number, location?: string) =>
    tappedHop({
      ...{ url: `${TARGET}${path}`, persona, method, status, exchangeId: `x${(seq += 1)}` },
      ...(location === undefined ? {} : { location }),
    } satisfies HopSpec)
  const send = (...a: Parameters<typeof hop>) => ledger.recordHop(hop(...a))
  return { ledger, counters, posted, send, plane }
}

describe('F5: redirects stay visible', () => {
  test('Location is templated without query, fragment or host values', () => {
    const of = (location: string, status = 302) =>
      redirectLocationTemplateOf(
        { status, headers: { Location: location }, requestUrl: `${TARGET}/a/b` },
        s => s.replace('mint-1', ':id'),
      )
    assert.equal(of('/login?next=%2Fsecret#x'), '/login')
    assert.equal(of('../items/7'), '/items/:id')
    assert.equal(of(`${TARGET}/u/mint-1`), '/u/:id')
    assert.equal(of('https://sso.test/cb?code=s3cret'), 'https://sso.test/cb')
    assert.equal(of('http://[bad'), '(unparsable)')
    assert.equal(of('/login', 200), null)
    const minted = tappedHop({
      ...{ url: `${TARGET}/x`, persona: 'alice', status: 302, exchangeId: 'm' },
      ...{ location: '/n/slug-9f', req: { roundMints: ['slug-9f'] } },
    })
    assert.equal(minted.redirectLocationTemplate, '/n/:id')
  })

  test('a redirected write is listed until a 2xx lands or a prove settles it; a GET never is', t => {
    const { ledger, send } = harness(t)
    const listed = () => ledger.coverage().redirected_writes
    send('alice', 'GET', '/old', 302, '/new')
    send('alice', 'POST', '/items', 302, '/items/7')
    send('bob', 'POST', '/items', 302, '/login')
    send('bob', 'POST', '/notes', 303, '/login')
    assert.deepEqual(listed(), [
      {
        op: 'POST /items',
        sightings: [
          { persona: 'alice', status: 302, locationTemplate: '/items/:id' },
          { persona: 'bob', status: 302, locationTemplate: '/login' },
        ],
      },
      {
        op: 'POST /notes',
        sightings: [{ persona: 'bob', status: 303, locationTemplate: '/login' }],
      },
    ])
    send('alice', 'POST', '/items', 200)
    assert.deepEqual(
      listed().map(r => r.op),
      ['POST /notes'],
    )
    ledger.settleProve(
      proveDispositionOf(
        { oracle: 'cross_tenant_write', opId: 'POST /notes' },
        { confirmed: true, receiptId: 'rc' },
      ),
    )
    assert.deepEqual(listed(), [])
  })

  test('two personas redirected to different targets are a raw delta fact, never a lead', t => {
    const { ledger, posted, plane } = harness(t)
    const exchange = (persona: string, method: string, path: string, to: string) => ({
      ...{ exchangeId: `${persona}${path}`, persona, method, path, status: 302, bytes: 0 },
      ...{ preview: '', bodyDigest: 'd', foreignCanaryHits: [], redirectLocationTemplate: to },
    })
    const exchanges = [
      exchange('alice', 'POST', '/items', '/items/:id'),
      exchange('bob', 'POST', '/items', '/login'),
      exchange('alice', 'POST', '/same', '/done'),
      exchange('bob', 'POST', '/same', '/done'),
      exchange('alice', 'GET', '/read', '/a'),
      exchange('bob', 'GET', '/read', '/b'),
    ]
    const round = { workerId: 'w1', roundId: 'r1', exchanges, personaCount: 2, plane }
    assert.equal(
      renderRouteLedgerDiff(ledger.foldExplore(round)),
      'POST /items: status split (alice 302 -> /items/:id w1:r1, bob 302 -> /login w1:r1)',
    )
    assert.deepEqual(posted, [])
  })
})

describe('F5 over the live engine', () => {
  test('one kovo-run shows Location; the plane carries the redirected write', async t => {
    const server = createServer((req, res) => {
      if (req.method === 'POST') res.writeHead(302, { location: '/login?next=1' }).end()
      else {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end('ok')
      }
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
    const explore = `await kovo.http('bob', '/notes')
await kovo.http('bob', { method: 'POST', url: '/notes/7/title' })`
    const calls: readonly (readonly [string, object])[] = [
      ['bash', { command: 'kovo-run', stdin: explore }],
      ['bash', { command: 'kovo-run --json', stdin: explore }],
      ['bash', { command: 'cat /kovo-shared/route-ledger.jsonl' }],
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
    })
    const seen = transcript
      .filter(m => m.role !== 'system')
      .map(m => String(m.content ?? ''))
      .join('\n')
    assert.match(seen, /POST \/notes\/7\/title -> 302 \(0 B\) Location: \/login$/m)
    assert.match(seen, /"redirectLocationTemplate":"\/login"/)
    assert.match(seen, /"redirected_writes": \[\s*\{\s*"op": "POST \/notes\/:id\/title"/)
    assert.match(seen, / redirected_writes=1/)
  })
})
