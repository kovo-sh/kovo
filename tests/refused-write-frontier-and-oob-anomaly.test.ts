/**
 * Two facts an explore round used to lose (`<5s`, `$0`, zero LLM).
 *   (1) A write the live-target seal refuses before the wire (HTTP, a page's WebSocket message, an unread tunnel) is open
 *       work on the run's `RefusedWriteFrontier`, with its exact `PreWireWriteRefusal`, until an isolated round sends it.
 *   (2) A callback that lands while exploring is an open `oob_callback` anomaly on the operation that carried its token,
 *       until the callback oracle itself confirms there.
 * Real prove host, round sandbox, seal, broker, kernel and round ledger over loopback servers; the lab's fork checkout (the
 * container boundary) is the one scripted edge.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'

import type { PageClientMessage } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  RouteLedgerSettlement,
  servedAnomalously,
} from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { pinCanonicalRound } from '../src/server/verify/coding-prove/prove-auto-fork.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { openLivePageWriteSeal } from '../src/server/verify/coding-prove/prove-live-page-write-seal.ts'
import { confirmedOn } from './helpers/attested-operation.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  sessionEndingRoundsOver,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { realRoundLedger } from './helpers/real-scan-seam.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const RUN = 's1-refused-frontier'
const ID: Readonly<Record<string, string>> = {
  admin: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01',
  bob: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02',
}
const BOB = `/api/users/${ID.bob}`
const refusedOn = (plane: string) => ({ kind: 'live_principal_fork_required', plane })

/** One copy of the app: `/api/me` says who asks; it logs every write it served. */
async function serveApp(t: TestContext) {
  const writes: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.method !== 'GET') writes.push(`${req.method} ${req.url}`)
      const id =
        req.url === '/api/me' ? ID[String(req.headers['x-as'])] : req.url?.split('/').at(-1)
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ id }))
    })
  })
  return { origin, writes }
}

async function labOf(t: TestContext, lab: 'forkable' | 'unforkable') {
  const live = await serveApp(t)
  const custody = new PersonaAuthCustody()
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: lab === 'forkable' ? forkableAtS0 : refusedAtS0('engine_unforkable'),
      fork: async () => {
        if (lab === 'unforkable') return { kind: 'unavailable', reason: 'engine_unforkable' }
        const { origin } = await serveApp(t)
        const forkId = `kovo_fork_${String((forks += 1)).padStart(16, '0')}`
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin, ...FRESH_FORK_POD, ...FORK_IDLE, dbSnapshots: NO_FORK_DB },
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => undefined,
          },
        }
      },
    },
  }
  const opts: CodingProveHostOptions = {
    ...proveHostTestPorts(),
    forkUniverse,
    sessionEndingRounds: sessionEndingRoundsOver(custody, RUN),
    runId: RUN,
    targetOrigin: live.origin,
    personas: attestedPersonas([
      testProvePersona('admin', 'tenant-a', 'admin'),
      testProvePersona('bob', 'tenant-a'),
    ]),
    // The wire edge: a real socket to the universe the hop's dial names; the broker's ledger learns from each answer.
    send: async (persona, req, signal) => {
      const { pathname } = new URL(req.url)
      const method = req.method ?? 'GET'
      const res = await fetch(`${req.forkDial?.loopbackOrigin ?? live.origin}${pathname}`, {
        ...{ method, signal, headers: { 'x-as': persona ?? '' } },
      })
      const body = await res.text()
      custody.selfPrincipals.observe(
        {
          ...{ runKey: RUN, handle: persona ?? '', origin: live.origin },
          ...{ pathAndQuery: pathname, method, status: res.status },
        },
        { body, mediaType: 'application/json' },
        { event: () => assert.fail('no truncation') },
      )
      return { status: res.status, headers: Object.fromEntries(res.headers), body }
    },
  }
  const frontier = new RefusedWriteFrontier()
  const counters: string[] = []
  const { signal } = new AbortController()
  const caller: RuntimeRoundCaller = {
    ...{ kind: 'swarm_worker', workerId: 'w1', signal, sessionEnd: signal },
    refusedWrites: refusedWriteLeadSink(
      ...([new SwarmBoard(), frontier, 'w1', (n: string) => void counters.push(n)] as const),
    ),
  }
  const core = buildProveHostCore(opts)
  /** A round of the worker that stays on the live target. */
  const [input, ids] = [{ args: {}, caller }, new Set<string>()]
  const { state } = openRoundSandbox(core, 1, 1, input, ids, new Map(), [], PROOF_ROUND_IO, null)
  pinCanonicalRound(state.fork)
  const send = (persona: string, method: string, url: string) =>
    dispatchExchange(core, state, persona, { url, method })
  for (const persona of ['admin', 'bob']) await send(persona, 'GET', '/api/me')
  const page = openLivePageWriteSeal(core, state).requestGuard
  const message = (text: string): PageClientMessage => ({
    upgradeUrl: new URL(`${live.origin.replace('http:', 'ws:')}/socket/7`),
    ...{ negotiatedSubprotocol: null, opcode: 'text', payload: Buffer.from(text) },
  })
  return {
    live,
    frontier,
    counters,
    caller,
    send,
    page,
    message,
    host: createCodingProveHost(opts),
  }
}

/** A write whose subject is the socket's own session. */
const WS_WRITE = '[null,"2","lv:1","event",{"type":"form","event":"save"}]'

describe('a write the live seal refuses is open work, not an unsent one', () => {
  test('HTTP, page WebSocket and tunnel refusals each register with their plane', async t => {
    const l = await labOf(t, 'forkable')
    await assert.rejects(l.send('admin', 'PATCH', BOB), /fork_scope_unsupported/)
    await assert.rejects(l.page.admitClientMessage(l.message(WS_WRITE)), /fork_scope_unsupported/)
    await assert.rejects(l.page.admitTunnel(new URL(l.live.origin)), /fork_scope_unsupported/)
    assert.deepEqual(l.frontier.rows(), [
      { method: 'PATCH', pathTemplate: '/api/users/{id}', refusal: refusedOn('script_http') },
      { method: 'WS', pathTemplate: '/socket/{id}', refusal: refusedOn('page_ws') },
      {
        ...{ method: 'CONNECT', pathTemplate: new URL(l.live.origin).host },
        refusal: refusedOn('page_http'),
      },
    ])
    assert.deepEqual(l.counters, Array(3).fill('board.refused_write_registered'))
    assert.deepEqual(l.live.writes, [])
  })

  test('the isolated round that sends the write closes its row', async t => {
    const l = await labOf(t, 'forkable')
    await assert.rejects(l.send('admin', 'PATCH', BOB), /fork_scope_unsupported/)
    assert.equal(l.frontier.rows().length, 1)
    const out = await l.host.runProofScript({
      ...{ oracle: 'intra_tenant_rbac', timeoutMs: 4_000, caller: l.caller },
      script: `await kovo.user('admin').fetch('${BOB}', { method: 'PATCH', json: { role: 'x' } })`,
    })
    assert.ok(
      out.timeline?.some(h => h.method === 'PATCH'),
      JSON.stringify(out),
    )
    l.frontier.settleProveHops(out.timeline ?? [])
    assert.deepEqual(l.frontier.rows(), [])
    assert.deepEqual(l.live.writes, [])
  })

  test('an earlier socket conversation never hides a later refused message; a later one closes it', async t => {
    const l = await labOf(t, 'forkable')
    const hop = {
      ...{ exchangeId: 'x1', persona: 'bob', method: 'WS', status: 101 },
      ...{ path: '/socket/7', wireRoute: '/socket/7' },
    }
    l.frontier.settleProveHops([hop])
    await assert.rejects(l.page.admitClientMessage(l.message(WS_WRITE)), /fork_scope_unsupported/)
    assert.equal(l.frontier.rows().length, 1)
    l.frontier.settleProveHops([hop])
    assert.deepEqual(l.frontier.rows(), [])
  })

  test('clean twins: a read-only message, a write to no persona and an unforkable target register nothing', async t => {
    const l = await labOf(t, 'forkable')
    await l.page.admitClientMessage(l.message('{"type":"ping"}'))
    await l.send('admin', 'PATCH', '/api/notes/n-1')
    assert.deepEqual(l.frontier.rows(), [])
    const standing = await labOf(t, 'unforkable')
    await standing.page.admitClientMessage(standing.message(WS_WRITE))
    await standing.send('admin', 'PATCH', BOB)
    assert.deepEqual(standing.frontier.rows(), [])
  })
})

const drainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
let broker: CanaryBroker
before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})
after(async () => {
  drainWindow[Symbol.dispose]()
  await broker.stopListener()
  broker.closeOob()
})

const PREVIEW = "url => kovo.user('mel').fetch('/preview', { method: 'POST', json: { url } })"

/** A link-preview app that fetches the address it is given (`fetches`) or only stores it, explored as the engine does. */
async function previewRun(t: TestContext, fetches: boolean) {
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { url } = JSON.parse(raw || '{}') as { url?: string }
    if (fetches && url !== undefined) {
      // A callback counts only after the millisecond the probe was sent in.
      await new Promise(r => setTimeout(r, 5))
      await fetch(url, { signal: AbortSignal.timeout(2_000) }).then(
        r => r.text(),
        () => '',
      )
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"title":"Preview"}')
  })
  const mel = {
    headers: { authorization: 'Bearer mel-session-token' },
    ...{ tenant: 'tenant-a', role: 'member', privilege: 'member' as const },
  }
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { mel },
    canaryBroker: broker,
  })
  t.after(() => rt.dispose())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-oob-anomaly-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const counters: string[] = []
  const posted: string[] = []
  const counter = (name: string): void => void counters.push(name)
  const routeLedger = new RunSurfaceAdapter({
    ...{ ledger: new RunSurfaceLedger(), target: origin, counter, personas: rt.personas },
    onAnomaly: a => void posted.push(`${a.kind} ${a.route}`),
  })
  const { kernel } = realRoundLedger(rt, origin, counter, routeLedger).rounds.runtimeFor('w1')
  const explore = () =>
    kernel.runExploreScript({
      script: `await (${PREVIEW})(kovo.mint('oobCanary'))`,
      archive: {
        ...{ scratchDir: join(dir, 'w1'), runTag: 'r1' },
        shared: { dir, containerDir: '/kovo-shared' },
      },
    })
  const open = () =>
    routeLedger
      .frontier()
      .flatMap(i => ('wireAnomalies' in i ? i.wireAnomalies : []))
      .filter(a => a.kind === 'oob_callback')
  return { kernel, counters, posted, explore, open }
}

describe('a callback that lands while exploring stays on the surface', () => {
  test('TP: it opens on the operation that carried the token, and the confirmed callback proof retires it', async t => {
    const run = await previewRun(t, true)
    const out = await run.explore()
    assert.equal(out.sensors?.digest.oob.kind, 'landed', JSON.stringify(out.sensors))
    assert.deepEqual(run.posted, ['oob_callback POST /preview'])
    assert.deepEqual(
      run.open().map(a => [a.route, a.exchangeIds]),
      [['POST /preview', [out.exchanges[0]!.exchangeId]]],
    )
    const proof = await run.kernel.runProofScript({
      oracle: 'oob_custody',
      script: `const preview = ${PREVIEW}
        await kovo.control(() => preview(kovo.mint('oobCanary', { carrier: 'inert' })))
        await kovo.probe(() => preview(kovo.mint('oobCanary', { carrier: 'imds' })))`,
    })
    assert.equal(proof.confirmed, true, JSON.stringify(proof))
    assert.deepEqual(run.open(), [])
    assert.ok(run.counters.includes('wire_lead.retired.oob_callback'))
  })

  test('clean twin: a target that never fetches opens nothing', async t => {
    const run = await previewRun(t, false)
    const out = await run.explore()
    assert.equal(out.sensors?.digest.oob.kind, 'minted_silent')
    assert.deepEqual(run.posted, [])
    assert.deepEqual(run.open(), [])
  })

  test('only a confirmation of the callback oracle retires it', () => {
    const target = toCanonicalOrigin('http://app-a.test')!
    const at = { origin: target, route: operationKey('POST /preview') }
    const counters: string[] = []
    const s = new RouteLedgerSettlement(target, n => void counters.push(n))
    assert.equal(s.admit('oob_callback', at, ['x1']), true)
    for (const oracle of ['xss_stored', 'query_differential', 'intra_tenant_rbac', 'not_an_oracle'])
      s.settle(proveDispositionOf({ oracle }, confirmedOn('POST /preview')))
    s.settle(
      proveDispositionOf(
        { oracle: 'oob_custody' },
        { confirmed: false, reasonCode: 'oob_no_connection_hit' },
      ),
    )
    assert.deepEqual(counters, [])
    s.settle(proveDispositionOf({ oracle: 'ssrf' }, confirmedOn('POST /preview')))
    assert.deepEqual(counters, ['wire_lead.retired.oob_callback'])
    assert.equal(servedAnomalously('oob_callback'), true)
  })
})
