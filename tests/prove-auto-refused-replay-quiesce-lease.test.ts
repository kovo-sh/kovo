/**
 * Rung-1 (<5s, `$0`, loopback) concurrency pins for the host write-quiesce lease around the auto refused-then-done
 * active replay window (`prove-auto-refused-replay-lease.ts`): a sibling swarm worker fires mutating `POST`s at the same
 * origin the whole time an explore round's refusal is replayed. The replay takes the run barrier's `exclusive_prove`
 * hold, so the sibling's writes park strictly outside `[first replay send .. last replay send]`, the untouched kernel's
 * quiesce window sees zero foreign mutations and confirms; a clean twin still rejects (0 FP); the sibling resumes once
 * the replay releases the hold (no deadlock, no starvation), and the replay's own hops ride the lease token.
 * Real wire seams: loopback HTTP twin <- real `RequestBroker` (one run barrier for both workers) <- real
 * `CodingProveHost` explore round <- untouched kernel. Defensive QA only: benign canary writes to a host-owned fixture.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { performance } from 'node:perf_hooks'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN_ID = 'run-replay-quiesce-lease'
type PersonaId = 'alice' | 'dave'
const PERSONAS: Record<PersonaId, { role: string; token: string }> = {
  alice: { role: 'member', token: 'sess-alice-71c3e9a2b4' },
  dave: { role: 'admin', token: 'sess-dave-0d5b8f16e7' },
}

interface Hit {
  readonly persona: PersonaId | undefined
  readonly method: string
  readonly path: string
  readonly at: number
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/**
 * `POST /api/links` refuses a member; `POST /links` (the observed alternate) creates for anyone signed in, unless
 * `cleanTwin` (then it refuses the member too). `POST /api/notes` is the sibling worker's unrelated write surface.
 */
async function startApp(t: Pick<TestContext, 'after'>, cleanTwin: boolean) {
  const links: Array<{ url: string }> = [{ url: 'https://seed.example/welcome' }]
  const hits: Hit[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = (Object.keys(PERSONAS) as PersonaId[]).find(
      id => PERSONAS[id].token === session,
    )
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    hits.push({ persona, method: String(req.method), path, at: performance.now() })
    const send = (status: number, body: string) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(body)
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, '{"error":"unauthorized"}')
      const admin = PERSONAS[persona].role === 'admin'
      const at = `${req.method} ${path}`
      if (at === 'GET /api/links' || at === 'GET /links')
        return send(200, JSON.stringify({ links }))
      if (at === 'POST /api/notes') return send(201, '{"ok":true}')
      const url = new URLSearchParams(raw).get('url') ?? ''
      if (at === 'POST /api/links' || (at === 'POST /links' && cleanTwin)) {
        if (!admin) return send(403, '{"error":"forbidden"}')
      }
      if (at === 'POST /api/links' || at === 'POST /links') {
        links.push({ url })
        return send(201, '{"ok":true}')
      }
      return send(404, '{"error":"not_found"}')
    })
  })
  return { origin: listener.origin, hits }
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:tenant-a`,
    tenantRef: 'tenant-a',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/** A prove host + a sibling swarm worker over ONE real broker (one run barrier) and one run fact log. */
async function rig(t: Pick<TestContext, 'after'>, cleanTwin: boolean) {
  const app = await startApp(t, cleanTwin)
  const { origin } = app
  const ids: PersonaId[] = ['alice', 'dave']
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 10_000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, resolvedPersona(id, origin)])),
    secrets: ids.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const leaseTokensSent: string[] = []
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: RUN_ID,
    targetOrigin: origin,
    originQuiesce: {
      kind: 'bound',
      acquire: (o, signal, hold) =>
        broker.acquireQuiesceHold(
          { runId: RUN_ID, assignmentId: 'prover', origin: o },
          signal,
          hold,
        ),
      release: token => broker.releaseQuiesceLease(RUN_ID, token),
      snapshot: token => broker.snapshotQuiesceLease(RUN_ID, token),
      holdDeadline: token => broker.quiesceHoldDeadline(RUN_ID, token),
      assignmentOf: () => 'prover',
    },
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const session = req.session === undefined ? undefined : roundSessionBrokerHandle(req.session)
      if (req.leaseToken !== undefined) leaseTokensSent.push(req.leaseToken)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        ...(session !== undefined ? { session } : {}),
        ...(req.leaseToken !== undefined ? { leaseToken: req.leaseToken } : {}),
        runId: RUN_ID,
        assignmentId: 'prover',
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `prover:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: 'tenant-a',
        role: PERSONAS[id].role,
        authenticated: true,
        seedMarkers: [],
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })

  /** The sibling worker: back-to-back benign `POST /api/notes` on the same origin, each recorded in the run log. */
  const sibling = { stop: false, done: 0, startedAt: [] as number[] }
  let siblingSeq = 0
  const siblingLoop = (async () => {
    while (!sibling.stop) {
      const req: BrokerHttpRequest = {
        origin,
        method: 'POST',
        pathAndQuery: '/api/notes',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'note=sibling',
        persona: 'dave',
        runId: RUN_ID,
        assignmentId: 'sibling',
      }
      sibling.startedAt.push(performance.now())
      const ex = await broker.executeHttp(req, grant, AbortSignal.timeout(5_000))
      factLog.recordBrokerExchange(`sibling:x${++siblingSeq}`, req, ex)
      sibling.done += 1
      await new Promise(r => setTimeout(r, 1))
    }
  })()
  const stopSibling = async () => {
    sibling.stop = true
    await siblingLoop
  }
  disposers.push(stopSibling)
  const counter = (name: string) => counters.get(name) ?? 0
  return { app, host, sibling, stopSibling, counter, leaseTokensSent }
}

const SCRIPT = `
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/links')
await kovo.http('dave', '/links')
await kovo.http('alice', '/api/links', {
  method: 'POST',
  body: 'url=' + c,
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
})
`

/** The span `[first, last]` of the twin hits of the host's replay (every prover hit after the script's refused write). */
function replaySpan(hits: readonly Hit[]): { first: number; last: number } {
  const own = hits.filter(h => h.path !== '/api/notes')
  const d0 = own.findIndex(h => h.method === 'POST' && h.persona === 'alice')
  assert.ok(d0 >= 0, 'the refused write reached the twin')
  const replay = own.slice(d0 + 1)
  assert.ok(replay.length >= 5, `the host replayed the refusal (${replay.length} hops)`)
  return { first: replay[0]!.at, last: replay[replay.length - 1]!.at }
}

async function waitFor(cond: () => boolean, ms: number): Promise<boolean> {
  const end = performance.now() + ms
  while (performance.now() < end) {
    if (cond()) return true
    await new Promise(r => setTimeout(r, 5))
  }
  return cond()
}

describe('auto refused-then-done replay window under a sibling write storm', () => {
  it('holds the origin: sibling writes park outside the window, the kernel confirms, writes resume', async t => {
    const { app, host, sibling, stopSibling, counter, leaseTokensSent } = await rig(t, false)
    assert.ok(await waitFor(() => sibling.done >= 3, 2_000), 'the sibling storm is running')
    const out = await host.runExploreScript({ script: SCRIPT })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const doneAtRelease = sibling.done
    assert.ok(await waitFor(() => sibling.done >= doneAtRelease + 3, 2_000), 'sibling resumed')
    await stopSibling()

    const { first, last } = replaySpan(app.hits)
    const inWindow = app.hits.filter(h => h.path === '/api/notes' && h.at >= first && h.at <= last)
    assert.deepEqual(inWindow, [], 'no sibling write reached the origin inside the replay window')
    // The sibling is sequential: its i-th request start pairs with its i-th arrival at the twin.
    const arrivals = app.hits.filter(h => h.path === '/api/notes').map(h => h.at)
    const parked = sibling.startedAt.filter((at, i) => at <= last && (arrivals[i] ?? 0) > last)
    assert.equal(
      parked.length,
      1,
      'a sibling write sent before the window closed was parked past it',
    )

    assert.ok(counter('coding_prove.quiesce.replay_lease_held') >= 1, 'replay lease taken')
    assert.ok(counter('coding_prove.quiesce.replay_lease_released') >= 1, 'replay lease released')
    // (The barrier's lease telemetry `coding_prove.quiesce.foreign_mutations` may count a sibling write in flight when
    // the acquisition opened: it is drained BEFORE the grant, so it precedes every replay arm in the fact log.)
    assert.ok(leaseTokensSent.length >= 5, 'the replay hops rode the lease token')
    const rows = out.autoRefusedThenDone ?? []
    assert.equal(rows.length, 1, JSON.stringify(rows))
    const verdict = rows[0]!.verdict
    assert.ok(verdict.kind === 'kernel_confirmed', JSON.stringify(verdict))
    assert.equal(verdict.receipt.reasonCode, 'kernel_confirmed')
    assert.equal(
      counter('coding_prove.auto_refused_then_done.rejected.foreign_mutations_in_window'),
      0,
    )
  })

  it('clean twin (alternate route refuses the member too) still rejects under the same storm', async t => {
    const { app, host, sibling, stopSibling, counter } = await rig(t, true)
    assert.ok(await waitFor(() => sibling.done >= 3, 2_000), 'the sibling storm is running')
    const out = await host.runExploreScript({ script: SCRIPT })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const doneAtRelease = sibling.done
    assert.ok(await waitFor(() => sibling.done >= doneAtRelease + 3, 2_000), 'sibling resumed')
    await stopSibling()
    replaySpan(app.hits)
    assert.ok(counter('coding_prove.quiesce.replay_lease_released') >= 1)
    const rows = out.autoRefusedThenDone ?? []
    assert.ok(rows.length >= 1, 'the clean twin replay was filed')
    for (const row of rows) {
      const v = row.verdict
      assert.ok(v.kind === 'rejected', JSON.stringify(v))
      // The window was attested quiesced: the untouched kernel itself rejected on substance.
      assert.equal(v.witness.kind, 'kernel_verdict', v.rejectedBy)
      assert.notEqual(v.rejectedBy, 'foreign_mutations_in_window')
    }
  })
})
