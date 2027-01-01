/**
 * AUDIT22 PR B (Rung 1, `$0`, < 5s): the per-hop route tap over the PRODUCTION in-process seam (real `RequestBroker`,
 * live egress, prove host and `codingSwarmEngine`; only the LLM provider and the `127.0.0.1` target are fixtures).
 *
 *   (a) pre-ledger scrub: round mints and host canary markers fold to `:id`, a value spanning segments drops the hop,
 *       and host-internal hops never reach a sink;
 *   (b) engine E2E: floor GETs and proof-round hops reach the ledger from the wire, an explore round's output names them
 *       as `prior:` raw facts, and no plaintext the target received ever reaches the model or the shared plane;
 *   (c) KV prefix: every request extends the previous one byte for byte, and an old output never re-renders differently;
 *   (d) 1x / 2x / 4x workers over the one shared ledger reach strictly more distinct routes with no route sent twice;
 *   (e) `foldProveSightings` / `floorSightings` are gone, and the plane README row states facts, not advice.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'

import { type ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { foldExploreRound } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { type RouteHop, scrubWireRoute } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import {
  ROUTE_LEDGER_FILE,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  createSwarmRunLedger,
  type SwarmLlmPort,
  type SwarmLlmRequest,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { rootCaller, tapHop, tappedHop } from './helpers/route-hops.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { sentRoutes } from './helpers/route-coverage.ts'

const MARKER = `kovo_tc_${'a1b2'.repeat(6)}`
const SLUG = 'note-7f3a9c21d4e8'
const APP = 'http://app-a.test'

const dirs: string[] = []
const received: string[] = []
const server = createServer((req, res) => {
  received.push(`${req.method} ${req.url}`)
  res.statusCode = req.headers['x-persona'] === undefined ? 401 : 200
  res.setHeader('content-type', 'application/json')
  res.end('{"ok":true}')
})
let target = ''
let host: SeamScanSharedHost
before(async () => {
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  server.closeAllConnections()
  server.close()
  await host.dispose()
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const PERSONAS = {
  alice: { headers: { 'x-persona': 'alice' }, tenant: 't1', role: 'member' },
  bob: { headers: { 'x-persona': 'bob' }, tenant: 't2', role: 'member' },
}
const seamRuntime = () =>
  createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target,
      personas: PERSONAS,
      seedTemplates: [{ method: 'GET', pathTemplate: '/api/reports', provenance: 'captured' }],
    },
  )

const ledgerOn = (origin: string) =>
  new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: origin,
    counter: () => {},
    personas: Object.entries(PERSONAS).map(([id, p]) => ({
      ...{ id, authenticated: true, tenant: p.tenant, role: p.role },
    })),
    onAnomaly: () => {},
  })

describe('(a) pre-ledger scrub and host-probe filter', () => {
  test('mints (raw or percent-encoded) and markers fold to :id; other segments are untouched', () => {
    const mints = [SLUG, 'owner+1@x.test']
    assert.equal(scrubWireRoute(`/api/notes/${SLUG}/tags`, mints), '/api/notes/:id/tags')
    assert.equal(scrubWireRoute(`/api/notes/x-${SLUG}.json`, mints), '/api/notes/:id')
    assert.equal(scrubWireRoute('/u/owner%2B1%40x.test', mints), '/u/:id')
    assert.equal(scrubWireRoute(`/api/notes/${MARKER}`, []), '/api/notes/:id')
    assert.equal(scrubWireRoute('/api/notes/%E0%A4%A', []), '/api/notes/:id')
    assert.equal(scrubWireRoute('/api/v1/notes', mints), '/api/v1/notes')
    assert.equal(scrubWireRoute('/files/a/b', ['a/b']), null)
  })

  test('the recorded hop carries origin, fork, opId and the canonical template, never the value', () => {
    const hop = tappedHop({
      ...{ url: `${APP}/api/notes/${SLUG}?q=${SLUG}`, persona: 'alice', status: 200 },
      exchangeId: 'x1',
      req: {
        roundMints: [SLUG],
        forkDial: {
          forkId: 'f1',
          loopbackOrigin: 'http://127.0.0.1:9',
          canonicalOrigin: APP,
          s0Epoch: 's0-1',
          templateId: null,
        },
      },
    })
    assert.deepEqual(hop, {
      lane: { kind: 'settled', workerId: 'root', roundId: 'prove-r1' },
      isProveRound: true,
      ...{ origin: APP, method: 'GET' },
      fork: { kind: 'fork', forkId: 'f1', baselineEpoch: { kind: 'attested', id: 's0-1' } },
      wireRoute: '/api/notes/:id',
      surfacePath: '/api/notes/:id?q', // the parameter's name, never its value
      formPairs: [],
      ...{ opId: 'GET /api/notes/:id', persona: 'alice', status: 200, exchangeId: 'x1' },
      redirectTarget: null,
      requestAuth: 'unattested',
      anonymousCarriers: null,
      credentialBearing: { kind: 'none' },
      allowedMethods: [],
      formActions: [],
      wireObservedServedIdParams: [],
      graphqlEnvelope: { kind: 'none' },
    })
  })

  test('a hop names the operation the ledger keys it under, its opaque ids folded', () => {
    const ledger = ledgerOn(APP)
    const paths = ['/api/items/7', '/api/users/usr_1a2b3c4d5e6f7a8b', '/api/oauth2callback']
    const hops = paths.map((path, i) =>
      tappedHop({ url: `${APP}${path}`, persona: 'alice', status: 200, exchangeId: `x${i}` }),
    )
    for (const hop of hops) ledger.recordHop(hop)
    assert.deepEqual(
      sentRoutes(ledger).map(r => r.op),
      ['GET /api/items/:id', 'GET /api/users/:id', 'GET /api/oauth2callback'],
    )
    assert.deepEqual(
      hops.map(h => h.opId),
      ['GET /api/items/:id', 'GET /api/users/usr_1a2b3c4d5e6f7a8b', 'GET /api/oauth2callback'],
    )
  })

  test('an unscrubbable route is dropped and counted; host-internal legs are dropped', () => {
    const base = { url: `${APP}/files/a/b`, persona: 'alice', status: 200, exchangeId: 'x1' }
    const counted: string[] = []
    const spanning = { ...base, req: { roundMints: ['a/b'] } }
    assert.equal(
      tapHop(spanning, n => counted.push(n)),
      null,
    )
    assert.deepEqual(counted, ['route_ledger.unaligned_hop_route'])
    assert.equal(
      tapHop({ ...spanning, round: 0 })?.wireRoute,
      '/:id',
      'explore: never the raw path',
    )
    // No stamp: a handshake / warm-up / decoy leg. No agent caller: a round the host itself started.
    assert.equal(tapHop({ ...base, req: { routeStamp: undefined } as never }), null)
    assert.equal(tapHop({ ...base, req: { caller: { kind: 'run_session' } } }), null)
  })

  test('live seam: a direct GET is tapped until its subscriber leaves', async () => {
    const rt = await seamRuntime()
    try {
      const hops: RouteHop[] = []
      const stop = rt.hopTap.subscribe(h => hops.push(h))
      await rt.broker.send('alice', {
        method: 'GET',
        url: `/api/notes/${MARKER}`,
        round: { kind: 'no_round', reason: 'test' },
      })
      stop()
      await rt.broker.send('alice', {
        method: 'GET',
        url: '/api/late',
        round: { kind: 'no_round', reason: 'test' },
      })
      assert.deepEqual(
        hops.map(h => [h.opId, h.lane, h.origin]),
        [['GET /api/notes/:id', { kind: 'settled', workerId: 'floor', roundId: 'floor' }, target]],
      )
    } finally {
      await rt.dispose()
    }
  })
})

const EXPLORE = `
await kovo.user('alice').fetch('/api/reports')
await kovo.user('bob').fetch('/api/notes/7')
await kovo.user('bob').fetch('/api/drafts/' + kovo.mint('victimCanary', { format: 'slug' }))
`
const PROVE = `
const canary = kovo.mint('victimCanary', { format: 'slug' })
await kovo.control(() => kovo.user('alice').fetch('/api/notes/' + canary))
await kovo.probe(() => kovo.user('bob').fetch('/api/notes/' + canary))
`

/** The external provider: one scripted tool call per Root turn; every request is kept as sent. */
function scriptedRoot(calls: readonly (readonly [string, object])[]) {
  const requests: string[][] = []
  const llm: SwarmLlmPort = {
    model: 'fixture',
    contextWindow: 200_000,
    calls: () => requests.length,
    spendUsd: () => 0,
    complete: async (req: SwarmLlmRequest) => {
      const [name, args] = calls[Math.min(requests.length, calls.length - 1)]!
      requests.push(req.messages.map(m => JSON.stringify(m)))
      return {
        text: '',
        toolCalls: [
          {
            id: `c${requests.length}`,
            type: 'function' as const,
            function: { name, arguments: JSON.stringify(args) },
          },
        ],
        finishReason: 'tool_calls',
        model: 'fixture',
        usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
      }
    },
  }
  return { llm, requests }
}

describe('(b) + (c) engine E2E over the live seam', () => {
  test('prior names explore and proof hops; no mint leaks; the KV prefix only grows', async () => {
    const rt = await seamRuntime()
    const { llm, requests } = scriptedRoot([
      ['bash', { command: 'kovo-run', stdin: EXPLORE }],
      ['bash', { command: 'kovo-run --prove cross_tenant_read', stdin: PROVE }],
      ['bash', { command: 'kovo-run', stdin: EXPLORE }],
      ['bash', { command: 'kovo-run --json', stdin: EXPLORE }],
      ['bash', { command: `cat /kovo-shared/${ROUTE_LEDGER_FILE}` }],
      ['bash', { command: 'cat /kovo-shared/route-coverage.json' }],
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ])
    const from = received.length
    try {
      const engineRt: SeamCodingSwarmRuntime = { ...rt, llm }
      await codingSwarmEngine.run(engineRt, {
        target: `${target}/`,
        budgetUsd: 50,
        concurrencyTopology: { explicitOverride: 1 },
        deadlineMs: undefined,
        signal: undefined,
      })
    } finally {
      await rt.dispose()
    }
    const outputOf = (turn: number): string =>
      requests[turn + 1]!.slice(requests[turn]!.length)
        .map(m => JSON.parse(m) as { role: string; content: string })
        .filter(m => m.role === 'tool')
        .map(m => m.content)
        .join('\n')
    const priorLines = (text: string) => text.split('\n').filter(l => l.startsWith('prior: '))

    // Round 1: the host sent nothing before it, so nothing had drawn any of its routes.
    const first = outputOf(0)
    assert.deepEqual(priorLines(first), [], first)

    // Round 2, after the proof: its hops were tapped off the wire and fold onto the explored route.
    const notes = priorLines(outputOf(2)).find(l => l.includes('/api/notes/'))
    assert.match(notes ?? '', /^prior: GET \/api\/notes\/:id \(.*bob 200 coordinator:r1.*\)$/)
    assert.match(notes ?? '', /alice 200 coordinator:prove-r1/)

    const json = JSON.parse(
      outputOf(3).slice(outputOf(3).indexOf('{'), outputOf(3).lastIndexOf('}') + 1),
    )
    assert.deepEqual(
      json.prior.map((r: { op: string }) => r.op),
      ['GET /api/reports', 'GET /api/notes/:id', 'GET /api/drafts/:id'],
    )

    const plane = `${outputOf(4)}\n${outputOf(5)}`
    assert.match(plane, /"state": ?\\?"(?:unsent|probed_unserved|acted)/)
    assert.match(plane, /"fork":"canonical","opId":"GET \/api\/notes\/:id"/)
    const minted = received
      .slice(from)
      .flatMap(r => /^GET \/api\/(?:notes|drafts)\/([^/?]+)$/.exec(r)?.[1] ?? [])
      .filter(id => id !== '7')
    assert.ok(minted.length >= 5, 'the target received the proof and explore slugs')
    for (const id of minted) assert.ok(!plane.includes(id), 'a mint reached the shared plane')
    for (const id of minted)
      assert.ok(!priorLines(outputOf(2)).join('\n').includes(id), 'a mint reached a prior line')

    for (let i = 1; i < requests.length; i += 1)
      assert.deepEqual(
        requests[i]!.slice(0, requests[i - 1]!.length),
        requests[i - 1],
        `request ${i} rewrote its prefix`,
      )
  })

  test('an output is a pure render of its own round; no prior, no line', () => {
    const plane = { hostDir: '/nonexistent', mountedAt: '/kovo-shared' }
    const bare: ExploreScriptOutcome = {
      ...{ ok: true, exitCode: 0, consoleLines: [], notes: [], exchanges: [] },
      browserExchanges: 0,
    }
    const sighting = { persona: 'bob', status: 403, workerId: 'w1', roundId: 'r1', exchangeId: 'x' }
    const prior = [{ op: 'GET /api/b', sightings: [{ ...sighting, universe: 'fork' as const }] }]
    const without = renderExploreOutput('r2', bare, plane, false)
    assert.ok(!without.includes('prior'))
    assert.ok(!renderExploreOutput('r2', bare, plane, true).includes('prior'))
    const text = renderExploreOutput('r2', { ...bare, prior }, plane, false)
    assert.deepEqual(
      text.split('\n').filter(l => !without.split('\n').includes(l)),
      ['prior: GET /api/b (bob 403 w1:r1 fork)'],
    )
  })
})

describe('(d) monotonic, non-redundant exploration', () => {
  const ROUNDS = 2
  const CATALOG = Array.from({ length: 12 }, (_, i) => `/api/area${String.fromCharCode(97 + i)}`)

  /** `workers` agents take turns: each round sends the first route the shared ledger lists as discovered and not sent. */
  async function explore(workers: number) {
    const rt = await seamRuntime()
    const dir = mkdtempSync(join(tmpdir(), 'kovo-audit22-'))
    dirs.push(dir)
    const ledger = ledgerOn(target)
    ledger.seedDeclaredRoutes(CATALOG.map(pathTemplate => ({ method: 'GET', pathTemplate })))
    const stop = rt.hopTap.subscribe(h => ledger.recordHop(h))
    const run = async (workerId: string, runTag: string, path: string) => {
      const input = {
        script: `await kovo.user('alice').fetch('${path}')`,
        caller: rootCaller(workerId),
        archive: {
          scratchDir: join(dir, workerId),
          shared: { dir, containerDir: '/kovo-shared' },
          runTag,
        },
      }
      const outcome = await rt.kernel.runExploreScript(input)
      assert.equal(outcome.ok, true, JSON.stringify(outcome.error))
      const personas = rt.personas
      return foldExploreRound({
        landings: [],
        ...{ ledger, input, outcome, personas, sessionWorkerId: 'root', counter: () => {} },
      })
    }
    const from = received.length
    try {
      const priors: number[] = []
      for (let r = 1; r <= ROUNDS; r += 1)
        for (let w = 1; w <= workers; w += 1) {
          const next = ledger.coverage().operations.find(o => o.state === 'unsent')?.op
          assert.ok(next, 'the catalog outlasts the workers')
          const out = await run(`w${w}`, `r${r}`, next.slice('GET '.length))
          priors.push(out.prior?.length ?? 0)
        }
      const sent = received.slice(from).filter(r => r.startsWith('GET /api/area'))
      const repeat = await run('w1', 'r9', CATALOG[0]!)
      const jsonl = readFileSync(join(dir, ROUTE_LEDGER_FILE), 'utf8')
      return { sent, priors, repeat: repeat.prior, jsonl }
    } finally {
      stop()
      await rt.dispose()
    }
  }

  test('distinct routes grow 1x < 2x < 4x with zero repeats; a repeat is named, never blocked', async () => {
    const runs = [await explore(1), await explore(2), await explore(4)]
    assert.deepEqual(
      runs.map(r => new Set(r.sent).size),
      [ROUNDS, 2 * ROUNDS, 4 * ROUNDS],
    )
    for (const r of runs) {
      assert.equal(new Set(r.sent).size, r.sent.length, 'a route was sent twice')
      assert.ok(r.priors.every(n => n === 0))
      assert.deepEqual(
        r.repeat?.map(p => [p.op, p.sightings.map(s => `${s.persona} ${s.status} ${s.workerId}`)]),
        [[`GET ${CATALOG[0]}`, ['alice 200 w1']]],
      )
      assert.equal(r.jsonl.trim().split('\n').length, r.sent.length + 1)
    }
  })
})

describe('(e) deletions', () => {
  test('the post-hoc fold and its floor buffer are gone', () => {
    assert.ok(!('foldProveSightings' in RunSurfaceAdapter.prototype))
    assert.ok(!('floorSightings' in createSwarmRunLedger()))
  })

  test('the confirmed-findings row keeps its schema and drops the advice', () => {
    const readme = renderSharedPlaneReadme()
    assert.match(readme, /raw fact line per kernel-settled unconfirmed prove\n/)
    assert.doesNotMatch(readme, /check it before re-probing|still owes the operation/)
  })
})
