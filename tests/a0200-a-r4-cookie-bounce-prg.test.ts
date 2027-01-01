/**
 * Three redirect facts the host read off the wire and used to drop (Rung 1, `$0`, no internal mocks): a `3xx` that sets a
 * cookie is no bounce to a sign-in, a write answered by Post/Redirect/Get counts for each persona it served, and where a
 * sign-in capture was redirected on its own origin opens in the run's surface. Each comes with its clean twin.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { captureCustodyManifest } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { vaultAuthRedirectTargets } from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import { CUSTODY_MANIFEST } from '../src/server/boundary/custody/custody-manifest-schema.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { redirectTargetOf } from '../src/server/core/http/redirect-location.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderRouteLedgerDiff } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { seedAuthCustodyRoutes } from '../src/server/engine/coding-swarm/mounted-source-spelling.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const APP = 'http://app-a.test'
const COOKIE = 'sid=issued-1; Path=/; HttpOnly'

describe('a 3xx that sets a cookie', () => {
  const effectOf = (location: string, headers: Record<string, string>, status = 302) => {
    const to = redirectTargetOf(
      { status, headers: { location, ...headers }, requestUrl: `${APP}/auth/callback` },
      part => part,
    )
    assert.ok(to?.kind === 'route')
    return to.effect
  }

  test('is no bounce to a sign-in, whatever page it leads to', () => {
    assert.equal(effectOf('/login', { 'Set-Cookie': COOKIE }), 'session_cookie_issued')
    assert.equal(effectOf('/app', { 'set-cookie': COOKIE }), 'session_cookie_issued')
  })

  test('clean twin: without a cookie, a redirect to the sign-in page stays a bounce', () => {
    for (const status of [302, 303, 307])
      assert.equal(effectOf('/login', {}, status), 'sign_in_bounce')
    assert.equal(effectOf('/app', {}), 'none')
  })
})

interface Answer {
  readonly status: number
  readonly location?: string
  readonly setCookie?: string
}

/** One explore round in which each persona sends `POST /orders`, over the real hop tap and surface adapter. */
function postedAs(t: TestContext, answers: Readonly<Record<string, Answer>>) {
  const plane = mkdtempSync(join(tmpdir(), 'kovo-a0200-r4-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const adapter = new RunSurfaceAdapter({
    target: APP,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  const exchanges = Object.entries(answers).map(([persona, answer], i) => {
    const sent = { method: 'POST', persona, exchangeId: `x${i}`, status: answer.status }
    adapter.recordHop(tappedHop({ ...sent, ...answer, url: `${APP}/orders`, round: 0 }))
    const body = {
      ...{ bytes: 0, preview: '', bodyDigest: `sha256:${i}`, foreignCanaryHits: [] },
      universe: { kind: 'canonical' as const },
    }
    return { ...sent, path: '/orders', ...body }
  })
  return adapter.foldExplore({
    ...{ workerId: 'w1', roundId: 'r1', exchanges, personaCount: 2, plane },
  })
}

describe('a write two personas carried out', () => {
  const kindsOf = (t: TestContext, answers: Readonly<Record<string, Answer>>) =>
    postedAs(t, answers).facts.map(f => f.kind)

  test('counts when it is answered by Post/Redirect/Get', t => {
    for (const status of [302, 303]) {
      const redirected = { status, location: '/orders/7' }
      const delta = postedAs(t, { alice: redirected, bob: redirected })
      assert.deepEqual(
        delta.facts.map(f => [f.kind, f.sightings.map(s => s.persona)]),
        [['multi_persona_write', ['alice', 'bob']]],
      )
      assert.match(renderRouteLedgerDiff(delta) ?? '', /^POST \/orders: multi-persona write \(/)
    }
  })

  test('counts beside a 2xx, and when the redirect to a sign-in page sets a cookie', t => {
    const redirected = { status: 303, location: '/orders/7' }
    assert.ok(
      kindsOf(t, { alice: { status: 201 }, bob: redirected }).includes('multi_persona_write'),
    )
    const issued = { status: 302, location: '/login', setCookie: COOKIE }
    assert.deepEqual(kindsOf(t, { alice: issued, bob: issued }), ['multi_persona_write'])
  })

  test('clean twin: a 307, a 308 and a bounce to the sign-in page carried nothing out', t => {
    for (const answer of [
      { status: 307, location: '/orders/7' },
      { status: 308, location: '/orders/7' },
      { status: 302, location: '/login' },
    ])
      assert.deepEqual(kindsOf(t, { alice: answer, bob: answer }), [], JSON.stringify(answer))
  })
})

describe('where a sign-in capture was redirected', () => {
  const exchange = (
    method: string,
    url: string,
    status: number,
    location: string,
  ): CapturedExchange => ({
    ...{ method, url, status, requestHeaders: {}, requestBody: { kind: 'empty' } },
    responseHeaders: { location },
  })
  const seededBy = (exchanges: readonly CapturedExchange[]) => {
    const captured = captureCustodyManifest({ exchanges, nowMs: 1_000, onEvent: () => {} })
    const custodyManifest = CUSTODY_MANIFEST.parse(JSON.parse(JSON.stringify(captured)))
    const ledger = new RunSurfaceLedger()
    const opened = seedAuthCustodyRoutes(
      ledger,
      new HostFactLog({}).authCustody(),
      vaultAuthRedirectTargets(new Map([['alice', { custodyManifest }]])),
      [APP],
    )
    const { operations, mounts } = ledger.snapshot()
    assert.equal(opened, operations.length)
    return { custodyManifest, mounts, keys: operations.map(o => o.identity.operation.key) }
  }

  test('opens on its own origin, by the method the client followed with, and never keeps a query', () => {
    const { custodyManifest, keys, mounts } = seededBy([
      exchange('GET', `${APP}/start`, 302, '/oauth/authorize?state=s3cret'),
      exchange('POST', `${APP}/session`, 303, `${APP}/oauth/callback?code=s3cret#t`),
      exchange('POST', `${APP}/v1/session`, 307, '/v2/session'),
    ])
    assert.deepEqual(keys, ['GET /oauth/authorize', 'GET /oauth/callback', 'POST /v2/session'])
    assert.deepEqual(mounts, [], 'a redirect target names no mount')
    assert.doesNotMatch(JSON.stringify(custodyManifest), /s3cret/)
  })

  test('clean twin: another origin, an off-scope provider and a 2xx open nothing', () => {
    const { keys } = seededBy([
      exchange('GET', `${APP}/start`, 302, 'https://idp.test/authorize'),
      exchange('GET', 'https://idp.test/authorize', 302, `${APP}/oauth/callback`),
      exchange('GET', 'https://idp.test/authorize', 302, '/consent'),
      exchange('POST', `${APP}/session`, 201, '/session/1'),
    ])
    assert.deepEqual(keys, [])
  })
})

test('the live engine reads the cookie off the real answer', async t => {
  const server = createServer((req, res) => {
    const cookie = req.url === '/auth/callback' ? { 'set-cookie': COOKIE } : {}
    res.writeHead(302, { location: '/login', ...cookie }).end()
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
  const stdin = `await kovo.user('bob').fetch('/auth/callback')
await kovo.user('bob').fetch('/private')`
  const calls: readonly (readonly [string, object])[] = [
    ['bash', { command: 'kovo-run --json', stdin }],
    ['bash', { command: 'cat /kovo-shared/route-ledger.jsonl' }],
    ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
  ]
  let turns = 0
  let seen = ''
  const llm: SwarmLlmPort = {
    ...{ model: 'fixture', contextWindow: 200_000, calls: () => turns, spendUsd: () => 0 },
    complete: async req => {
      seen = req.messages
        .filter(m => m.role !== 'system')
        .map(m => String(m.content ?? ''))
        .join('\n')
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
  const ledgerRow = (path: string) =>
    seen.split('\n').find(l => l.startsWith('{"workerId"') && l.includes(`"${path}"`)) ?? ''
  assert.match(ledgerRow('/auth/callback'), /"effect":"session_cookie_issued"/)
  assert.match(ledgerRow('/private'), /"effect":"sign_in_bounce"/)
})
