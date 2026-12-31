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

import { locationTemplateOf, redirectTargetOf } from '../src/server/core/http/redirect-location.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TARGET = 'http://app-a.test'

describe('F5: redirects stay visible', () => {
  test('Location is templated without query, fragment or host values', () => {
    const of = (location: string, status = 302) =>
      locationTemplateOf(
        redirectTargetOf(
          { status, headers: { Location: location }, requestUrl: `${TARGET}/a/b` },
          s => s.replace('mint-1', ':id'),
        ),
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
    assert.equal(locationTemplateOf(minted.redirectTarget), '/n/:id')
  })

  test('the typed fact keeps the dispatched operation and the parameter names, never another value', () => {
    const at = (location: string, method = 'GET') => {
      const to = tappedHop({
        ...{ url: `${TARGET}/index.php?action=save`, persona: 'alice', status: 302, method },
        ...{ exchangeId: 'r', location, req: { roundMints: ['slug-9f'] } },
      }).redirectTarget
      assert.ok(to?.kind === 'route')
      return to
    }
    assert.deepEqual(at('/index.php?id=7&action=view&filter[owner_id]=42&state=aB3dE5gH7jK9mN2p'), {
      ...{ kind: 'route', status: 302, relation: 'same_origin', origin: TARGET },
      ...{ pathTemplate: '/index.php', dispatch: '?action=view' },
      queryKeys: ['action', 'filter[owner_id]', 'id', 'state'],
      ...{ carriesValue: true, effect: 'none' },
    })
    assert.equal(at('?action=edit', 'POST').dispatch, '?action=edit')
    assert.equal(at('/index.php?action=slug-9f').dispatch, '')
    assert.deepEqual(at('/x?slug-9f=1').queryKeys, [':id'])
    const login = at('/login?next=/secret')
    assert.deepEqual(
      [login.dispatch, login.queryKeys, login.effect],
      ['', ['next'], 'sign_in_bounce'],
    )
    const away = at('https://other.test/index.php?action=view')
    assert.deepEqual([away.relation, away.dispatch], ['cross_origin', ''])
    assert.equal(locationTemplateOf(away), 'https://other.test/index.php')
  })

  test('an opaque or unparsable target stays its own kind', () => {
    const of = (location: string) =>
      redirectTargetOf({ status: 302, headers: { location }, requestUrl: `${TARGET}/a` }, s => s)
    assert.deepEqual(of('mailto:a@b.test'), {
      ...{ kind: 'opaque', status: 302, scheme: 'mailto:', carriesValue: false },
    })
    assert.deepEqual(of('http://[bad'), { kind: 'unparsable', status: 302 })
  })
})

describe('F5 over the live engine', () => {
  test('one kovo-run shows Location; the plane carries the redirected write', async t => {
    const server = createServer((req, res) => {
      if (req.url === '/index.php?action=save')
        res.writeHead(302, { location: '/index.php?action=view&id=7' }).end()
      else if (req.method === 'POST') res.writeHead(302, { location: '/login?next=1' }).end()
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
await kovo.user('bob').fetch('/notes/7/title', { method: 'POST' })
await kovo.user('bob').fetch('/index.php?action=save', { method: 'POST' })`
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
    assert.match(seen, /action=save -> 302 \(0 B\) Location: \/index\.php\?action=view$/m)
    assert.match(seen, /"redirectTarget":\{"kind":"route",[^}]*"dispatch":"\?action=view"/)
    assert.match(seen, /"pathTemplate":"\/login",[^}]*"effect":"sign_in_bounce"/)
    assert.match(
      seen,
      /"op": "POST \/notes\/:id\/title",[^{]*"authEvidence": \[[^\]]*"locationTemplate": "\/login"/,
    )
  })
})
