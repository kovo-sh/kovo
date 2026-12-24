/**
 * Rung-1 (<3s, `$0`, loopback) replay of the live window-isolation shape: a sibling worker fires an admin `PATCH` on
 * the target origin in a tight loop while a host-authored owner-readback `tenancy_canary` read proof runs its
 * read-only planted-row `auto_matrix` sweep. Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault
 * injection + the run's real `OriginQuiesceBarrier`, entered by every hop) <- real `CodingProveHost` (its quiesce port
 * bound to that broker barrier exactly like the run seam) -> real `HostFactLog` -> untouched `createKernel()`.
 *   a. vulnerable twin: the round's `exclusive_prove` hold (taken on its first target hop, released at round end, the
 *      sweep and its representative settlement inside it) parks every sibling `PATCH` outside the window, so the leak
 *      confirms with zero `intervening_share_or_grant` vetoes;
 *   b. clean twin (403 to the cross-tenant probe): the same sibling traffic, strict 0 confirmations;
 *   c. a genuine in-window share grant inside the round still vetoes `intervening_share_or_grant` (no kernel loosening).
 *
 * Defensive QA verification only: benign loopback requests against host-owned fixtures.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'admin'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-6c1e9b20f4' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-2d84a7c3e9' },
  admin: { tenant: 'tenant-a', role: 'admin', token: 'sess-admin-9a3f50d1b7' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]
/** Host-planted, owner-exclusive seed marker of alice's record (host marker grammar). */
const MARKER = 'kovo_tc_KmWinIso13Rw7q2wE9rT5yU1'
const RECORD = '/api/timesheets/5113'
/** The sibling worker's admin write (the live recheck's in-window `PATCH`), on another record of the same origin. */
const SIBLING_PATH = '/api/timesheets/13'
const RUN_ID = 'run-kitapp-window-isolation'

/** `vulnerable`: any signed-in principal reads the record; `clean`: tenant ownership enforced; `shared`: owner-only
 * until the owner shares it with a grantee (`POST <record>/shares`). */
type Twin = 'vulnerable' | 'clean' | 'shared'

/**
 * Ordered wire log: `hold` = a proof round's exclusive lease granted / released, `issue` = a sibling PATCH handed to
 * the broker, `hit` = a request the twin served.
 */
type WireEvent =
  | { readonly kind: 'hold'; readonly open: boolean }
  | { readonly kind: 'issue'; readonly n: number }
  | {
      readonly kind: 'hit'
      readonly persona: PersonaId | 'anonymous'
      readonly method: string
      readonly n: number | null
    }

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin, events: WireEvent[]) {
  const sharedWith = new Set<string>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    const method = (req.method ?? 'GET').toUpperCase()
    const n = Number(req.headers['x-sibling-seq'] ?? Number.NaN)
    events.push({ kind: 'hit', persona, method, n: Number.isFinite(n) ? n : null })
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
      if (method === 'PATCH' && url.pathname === SIBLING_PATH)
        return json(200, { id: 13, duration: n })
      if (method === 'POST' && url.pathname === `${RECORD}/shares` && persona === 'alice') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as {
          grantee?: string
        }
        if (body.grantee) sharedWith.add(body.grantee)
        return json(201, { shared: true, grantee: body.grantee })
      }
      if (method !== 'GET' || url.pathname !== RECORD) return json(404, { error: 'not_found' })
      const own = PERSONAS[persona].tenant === 'tenant-a'
      const allowed = twin === 'vulnerable' || own || (twin === 'shared' && sharedWith.has(persona))
      if (!allowed) return json(403, { error: 'forbidden' })
      return json(200, { id: 5113, description: MARKER })
    })
  })
  return listener.origin
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: id === 'alice' ? [MARKER] : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function replayHost(t: Pick<TestContext, 'after'>, twin: Twin) {
  const events: WireEvent[] = []
  const origin = await startApp(t, twin, events)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  /** Every hop of both workers enters the broker's ONE run barrier, attributed to its worker (assignment). */
  const brokered = async (
    assignmentId: string,
    brokerReq: BrokerHttpRequest,
    signal: AbortSignal,
  ) => {
    const req: BrokerHttpRequest = { ...brokerReq, runId: RUN_ID, assignmentId }
    const ex = await broker.executeHttp(req, grant, signal)
    const exchangeId = `kitapp-window:x${++seq}`
    factLog.recordBrokerExchange(exchangeId, req, ex)
    recordedIds.add(exchangeId)
    return { ex, exchangeId }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: RUN_ID,
    targetOrigin: origin,
    // The run seam's own wiring: a proof round's exclusive hold is the broker barrier's lease (`seam-kernel-port.ts`).
    originQuiesce: {
      kind: 'bound',
      acquire: async (o, signal, hold) => {
        const scope = { runId: RUN_ID, assignmentId: 'asg-prove', origin: o }
        const token = await broker.acquireQuiesceHold(scope, signal, hold)
        events.push({ kind: 'hold', open: true })
        return token
      },
      release: token => {
        events.push({ kind: 'hold', open: false })
        return broker.releaseQuiesceLease(RUN_ID, token)
      },
      snapshot: token => broker.snapshotQuiesceLease(RUN_ID, token),
      holdDeadline: token => broker.quiesceHoldDeadline(RUN_ID, token),
      assignmentOf: () => 'asg-prove',
    },
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const { ex, exchangeId } = await brokered(
        'asg-prove',
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: url.origin,
          method: req.method.toUpperCase() as HttpMethod,
          pathAndQuery: `${url.pathname}${url.search}`,
          headers: { ...(req.headers ?? {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(actor === 'anonymous' ? {} : { persona: actor }),
          ...(req.leaseToken !== undefined ? { leaseToken: req.leaseToken } : {}),
        },
        signal,
      )
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        ...custodySeedsOf(id === 'alice' ? [MARKER] : []),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })

  /** The concurrent sibling worker: admin `PATCH`es back to back, unleased (a sibling's per-hop barrier lease). */
  const startSibling = () => {
    let stopped = false
    let n = 0
    const signal = new AbortController().signal
    let firstDone!: () => void
    const first = new Promise<void>(resolve => (firstDone = resolve))
    const loop = (async () => {
      while (!stopped) {
        const k = ++n
        events.push({ kind: 'issue', n: k })
        const { ex } = await brokered(
          'asg-sibling',
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin,
            method: 'PATCH',
            pathAndQuery: SIBLING_PATH,
            headers: { 'content-type': 'application/json', 'x-sibling-seq': String(k) },
            body: JSON.stringify({ duration: k }),
            persona: 'admin',
          },
          signal,
        )
        assert.equal(ex.status, 200)
        if (k === 1) firstDone()
      }
    })()
    return {
      first,
      stop: async () => {
        stopped = true
        await loop
        return n
      },
    }
  }

  const prove = (script: string) =>
    host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', timeoutMs: 5_000, script })
  const counter = (name: string) => counters.get(name) ?? 0
  return { events, prove, counter, startSibling }
}

/** The host-authored owner-readback proof an explore row settles through (`prove-explore-auto-matrix.ts`). */
const OWNER_READBACK = `kovo.bind({ victimSetup: await kovo.http('alice', { url: '${RECORD}' }) })`

/**
 * Every proof round's exclusive hold (granted .. released) and the sibling `PATCH`es around it: none served inside a
 * hold, and at least one issued inside one and served only after its release (the sibling really raced the window and
 * was parked, never vacuously absent).
 */
function windowIsolation(events: readonly WireEvent[]) {
  let holds = 0
  let servedInside = 0
  let parked = 0
  for (let i = 0; i < events.length; i++) {
    const open = events[i]!
    if (open.kind !== 'hold' || !open.open) continue
    const close = events.findIndex((e, j) => j > i && e.kind === 'hold' && !e.open)
    assert.ok(close > i, 'every granted hold is released')
    holds++
    const inside = events.slice(i + 1, close)
    servedInside += inside.filter(e => e.kind === 'hit' && e.method === 'PATCH').length
    const issued = inside.flatMap(e => (e.kind === 'issue' ? [e.n] : []))
    parked += issued.filter(n =>
      events.slice(close + 1).some(e => e.kind === 'hit' && e.n === n),
    ).length
  }
  return { holds, servedInside, parked }
}

const VETO = 'intervening_share_or_grant'

describe('window isolation: a concurrent sibling PATCH never lands inside the auto_matrix proof window', () => {
  it('a) vulnerable twin: the sweep confirms with 0 intervening_share_or_grant vetoes', async t => {
    const { events, prove, counter, startSibling } = await replayHost(t, 'vulnerable')
    const sibling = startSibling()
    await sibling.first
    const out = await prove(OWNER_READBACK)
    const patches = await sibling.stop()
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.ok(counter('coding_prove.auto_matrix.adopted') >= 1)
    assert.equal(counter(`coding_prove.auto_matrix.rejected.${VETO}`), 0)
    const iso = windowIsolation(events)
    assert.ok(iso.holds >= 1)
    assert.equal(iso.servedInside, 0, 'no sibling PATCH served inside a round hold')
    assert.ok(iso.parked >= 1, 'a raced PATCH was parked until the hold released')
    assert.ok(patches >= 2)
  })

  it('b) clean twin: the same sibling traffic confirms nothing (0 FP)', async t => {
    const { events, prove, counter, startSibling } = await replayHost(t, 'clean')
    const sibling = startSibling()
    await sibling.first
    const out = await prove(OWNER_READBACK)
    await sibling.stop()
    assert.equal(out.confirmed, false)
    assert.equal(counter('coding_prove.auto_matrix.adopted'), 0)
    assert.equal(counter(`coding_prove.auto_matrix.rejected.${VETO}`), 0)
    assert.equal(windowIsolation(events).servedInside, 0)
  })

  it('c) a genuine in-window share grant inside the round still vetoes intervening_share_or_grant', async t => {
    const { prove, startSibling } = await replayHost(t, 'shared')
    const sibling = startSibling()
    await sibling.first
    const out = await prove(`
      ${OWNER_READBACK}
      await kovo.http('alice', { method: 'POST', url: '${RECORD}/shares', json: { grantee: 'bob' } })
      await kovo.diff({ probe: () => kovo.http('bob', { url: '${RECORD}' }) })
    `)
    await sibling.stop()
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, VETO, out.hint ?? 'no hint')
  })
})
