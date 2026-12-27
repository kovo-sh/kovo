/**
 * C2-W0 M1 (seam edge E1): the live role-denial ledger is canonical-universe custody. A prove-host fork-dial hop
 * (`kovo.fork`) reaches a lab fork, yet its exchange records the canonical origin; its grants and refusals never
 * enter the ledger (`rbac.live_denial_ledger.fork_excluded` counts each), while canonical hops still pair. The proof
 * round on a fork reads that fork's own ledger: only its denials are credited, and live hops only veto.
 *
 * Unmocked: the real broker dials two real loopback apps (canonical + fork) through the real live egress transport,
 * the real host fact log and the real `LiveRoleDenialLedger`.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  createV9BrokerTransport,
  type V9EgressCtx,
  type V9EngineHttpRequest,
} from '../src/server/engine/live-egress.ts'
import { createForkRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TENANT = 'acme'
type Who = 'ada' | 'mia'
const ROLES: Readonly<Record<Who, string>> = { ada: 'admin', mia: 'member' }
const FORK_EXCLUDED = 'rbac.live_denial_ledger.fork_excluded'

/** One app instance: `/api/audit` is served to the admin and refused (`403`) to the member. */
function app(secretOf: Readonly<Record<Who, string>>) {
  const hits: string[] = []
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = (Object.keys(secretOf) as Who[]).find(w => auth === `Bearer ${secretOf[w]}`)
      hits.push(`${who ?? 'anon'} ${req.method} ${req.url}`)
      const [status, out] =
        who === undefined
          ? [401, { error: 'unauthenticated' }]
          : req.url === '/api/audit' && ROLES[who] === 'admin'
            ? [200, { entries: [{ at: 1, action: 'login' }] }]
            : req.url === '/api/audit'
              ? [403, { error: 'forbidden' }]
              : [404, { error: 'not_found' }]
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  }
  return { handler, hits }
}

async function harness(t: TestContext) {
  const secretOf = {} as Record<Who, string>
  for (const who of Object.keys(ROLES) as Who[])
    secretOf[who] = `fi_${who}_${randomBytes(12).toString('hex')}`
  const canonicalApp = app(secretOf),
    forkApp = app(secretOf)
  const canonical = await listenDisposable(t, canonicalApp.handler)
  const forkServer = await listenDisposable(t, forkApp.handler)
  const origin = canonical.origin
  const runId = `fork-iso-${randomUUID()}`
  const personas = (Object.keys(ROLES) as Who[]).map((who): ResolvedPersona => ({
    id: `p-${who}`,
    handle: who,
    roleLabel: ROLES[who],
    tenantRef: TENANT,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: secretOf[who],
    canaryMarkers: [],
  }))
  const needles = createSecretNeedleBuilder()
  for (const p of personas) needles.addPersona(p, { refreshFromDisk: false })
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 1000,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(personas.map(p => [p.handle, p] as const)),
  }
  const trace = createSeamTrace()
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  const factLog = new HostFactLog()
  let n = 0
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker: new SealedRunBroker({ rejectUnauthorized: false }),
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `${runId}:bx-${++n}` }) },
      trace,
    },
    run: { id: runId, scopeRevision: 1 },
    assignmentId: 'a1',
    grant,
    secrets: needles.build(),
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
    liveRoleDenial: { ledger },
  } as unknown as V9EgressCtx
  const transport = createV9BrokerTransport(egress)
  const dial: RuntimeForkDial = {
    forkId: 'fork-9f2c',
    loopbackOrigin: forkServer.origin,
    canonicalOrigin: origin,
    s0Epoch: null,
    templateId: null,
  }
  const send = async (who: Who, universe: 'canonical' | 'fork') => {
    const req: V9EngineHttpRequest = {
      origin,
      method: 'GET',
      path: '/api/audit',
      headers: {},
      principalId: who,
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
      ...(universe === 'fork' ? { forkDial: dial } : {}),
    }
    return (await transport(req)).status
  }
  return { send, ledger, trace, factLog, origin, canonicalApp, forkApp }
}

describe('fork-dialed exchanges never enter the canonical live role-denial ledger', () => {
  it('a fork-only admin grant + member refusal records no pair and no transcript row', async t => {
    const h = await harness(t)
    assert.equal(await h.send('ada', 'fork'), 200)
    assert.equal(await h.send('mia', 'fork'), 403)
    // Both hops really reached the fork app (never the canonical one) and were fact-logged.
    assert.deepEqual(h.forkApp.hits, ['ada GET /api/audit', 'mia GET /api/audit'])
    assert.deepEqual(h.canonicalApp.hits, [])
    assert.equal(h.factLog.orderedExchanges().length, 2)
    assert.equal(h.trace.get(FORK_EXCLUDED), 2)
    assert.equal(h.ledger.pairs().length, 0)
    assert.equal(h.trace.get('rbac.live_denial_ledger.pairs_recorded'), 0)
    const transcript = h.ledger.sameOriginExchanges(h.origin)
    assert.equal(transcript.kind, 'complete')
    assert.equal(transcript.kind === 'complete' ? transcript.exchanges.length : -1, 0)
  })

  it('a fork-made grant never pairs with a canonical refusal (no cross-universe premise)', async t => {
    const h = await harness(t)
    assert.equal(await h.send('ada', 'fork'), 200)
    assert.equal(await h.send('mia', 'canonical'), 403)
    assert.equal(h.trace.get(FORK_EXCLUDED), 1)
    assert.equal(h.ledger.pairs().length, 0)
    const transcript = h.ledger.sameOriginExchanges(h.origin)
    assert.equal(transcript.kind === 'complete' ? transcript.exchanges.length : -1, 1)
  })

  it('canonical grant + refusal still records the live role-denial pair (positive control)', async t => {
    const h = await harness(t)
    assert.equal(await h.send('ada', 'canonical'), 200)
    assert.equal(await h.send('mia', 'canonical'), 403)
    assert.deepEqual(h.canonicalApp.hits, ['ada GET /api/audit', 'mia GET /api/audit'])
    assert.equal(h.trace.get(FORK_EXCLUDED), 0)
    assert.ok(h.ledger.pairs().length > 0, 'canonical denial pair recorded')
    const transcript = h.ledger.sameOriginExchanges(h.origin)
    assert.equal(transcript.kind === 'complete' ? transcript.exchanges.length : -1, 2)
  })
})

describe("a proof round's own fork ledger", () => {
  const openFork = (h: Awaited<ReturnType<typeof harness>>, forkId: string) => {
    const port = createForkRoleWitnessPort(h.ledger)
    assert.ok(port.kind === 'bound')
    const roles = port.open(forkId)
    assert.ok(roles.witnesses.kind === 'bound')
    return { ...roles, witnesses: roles.witnesses }
  }

  it('credits the denial seen on that fork, never on the live target or another fork', async t => {
    const h = await harness(t)
    const own = openFork(h, 'fork-9f2c')
    const sibling = openFork(h, 'fork-other')
    assert.equal(await h.send('ada', 'fork'), 200)
    assert.equal(await h.send('mia', 'fork'), 403)
    const [witness] = own.witnesses.witnesses()
    assert.equal(witness?.kind, 'operation_denial')
    assert.equal(witness.memberExchange.persona, 'mia')
    const order = own.witnesses.dispatchOrderOf(witness.memberExchange)
    assert.ok(order !== null && order.sentAfter > 0, 'the refusal was sent after the grant landed')
    assert.equal(sibling.witnesses.witnesses().length, 0)
    assert.equal(h.ledger.pairs().length, 0, 'no live premise')
    own.close()
    assert.equal(h.ledger.forks.ledgerOf('fork-9f2c'), null)
    assert.equal(own.witnesses.witnesses().length, 0, 'closed with its fork')
  })

  it('a live grant or refusal never completes a fork pair, and its hops only veto there', async t => {
    const h = await harness(t)
    const own = openFork(h, 'fork-9f2c')
    assert.equal(await h.send('ada', 'canonical'), 200)
    assert.equal(await h.send('mia', 'canonical'), 403)
    assert.equal(await h.send('mia', 'fork'), 403)
    assert.equal(own.witnesses.witnesses().length, 0)
    const seen = own.witnesses.sameOriginExchanges(h.origin)
    assert.ok(seen.kind === 'complete')
    assert.equal(seen.exchanges.length, 3)
    assert.equal(seen.backfilled.size, 2, 'the two live hops are veto-only')
    h.ledger.markOriginTruncated(h.origin)
    assert.equal(own.witnesses.sameOriginExchanges(h.origin).kind, 'truncated')
  })

  it('run close drops every fork ledger still open', async t => {
    const h = await harness(t)
    openFork(h, 'fork-9f2c')
    h.ledger.dispose()
    assert.equal(h.ledger.forks.ledgerOf('fork-9f2c'), null)
  })
})
