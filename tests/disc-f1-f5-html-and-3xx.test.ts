/**
 * Discovery seam F5 (Rung 1, `$0`, < 5s): `3xx` answers as raw host facts.
 *   F5: every `3xx` shows its scrubbed `Location`, and its sighting in `route-coverage.json` keeps it.
 * The E2E drives the PRODUCTION engine, broker and prove host; only the LLM provider and the loopback target are fixtures.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { redirectLocationTemplateOf } from '../src/server/core/http/redirect-location.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TARGET = 'http://app-a.test'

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
    const explore = `await kovo.user('bob').fetch('/notes')
await kovo.user('bob').fetch('/notes/7/title', { method: 'POST' })`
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
      deadlineMs: undefined,
      signal: undefined,
    })
    const seen = transcript
      .filter(m => m.role !== 'system')
      .map(m => String(m.content ?? ''))
      .join('\n')
    assert.match(seen, /POST \/notes\/7\/title -> 302 \(0 B\) Location: \/login$/m)
    assert.match(seen, /"redirectLocationTemplate":"\/login"/)
    assert.match(
      seen,
      /"op": "POST \/notes\/:id\/title",[^{]*"authEvidence": \[[^\]]*"locationTemplate": "\/login"/,
    )
  })
})
