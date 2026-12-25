/**
 * Rung 1 (<5s, `$0`): a proof round on its own fork knows the login identities the run learned on the live target, so a
 * same-tenant RBAC proof of opaque-token personas confirms there without repeating the peer's self read.
 *
 * Unmocked: real `CodingProveHost` -> seam send -> `RequestBroker` fork dial -> live egress -> `HostFactLog` + the fork's
 * own `LiveRoleDenialLedger` -> untouched kernel, over one loopback app per universe; the lab's fork checkout (the
 * container boundary) is the one scripted edge. No vault record attests an identity: the only source is what the live
 * ledger learned from both personas' `/api/me`.
 *   - vulnerable twin confirms; the clean twin (delete gated) never does;
 *   - nothing learned live, or an id the member itself sent live: the fork round stays unanchored;
 *   - ledger level: withdrawals and conflicts carry over, a live self read never does.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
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
import {
  createForkRoleWitnessPort,
  createRoleWitnessPort,
} from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_ALIVE, NO_WARM_RESET } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TENANT = 'acme'
type Who = 'ada' | 'mia'
const ROLES: Readonly<Record<Who, string>> = { ada: 'manager', mia: 'member' }
const WHO = Object.keys(ROLES) as Who[]
const USERS: Readonly<Record<Who, { readonly id: string; readonly username: string }>> = {
  ada: { id: randomUUID(), username: 'ada.lovell' },
  mia: { id: randomUUID(), username: 'mia.torres' },
}
type Twin = 'vulnerable' | 'clean'

/** One universe: the listing is manager-only; the vulnerable twin leaves the item delete ungated. */
async function serveUniverse(t: TestContext, twin: Twin, secretOf: Readonly<Record<Who, string>>) {
  const items = new Map<string, { id: string; comment: string }>()
  const hops: string[] = []
  const route = (
    who: Who | undefined,
    method: string,
    path: string,
  ): readonly [number, unknown] => {
    if (!who) return [401, { error: 'unauthenticated' }]
    if (path === '/api/me') return [200, USERS[who]]
    if (path === '/api/items' && who === 'mia') return [403, { error: 'forbidden' }]
    if (path === '/api/items' && method === 'POST') {
      const made = { id: randomUUID(), comment: 'fresh' }
      items.set(made.id, made)
      return [201, made]
    }
    if (path === '/api/items') return [200, { items: [...items.values()] }]
    const item = items.get(path.split('/').at(-1) ?? '')
    if (!item) return [404, { error: 'not_found' }]
    if (method === 'DELETE') {
      if (who === 'mia' && twin === 'clean') return [403, { error: 'forbidden' }]
      items.delete(item.id)
    }
    return [200, item]
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      const who = WHO.find(w => req.headers.authorization === `Bearer ${secretOf[w]}`)
      const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
      hops.push(`${who ?? 'anonymous'} ${req.method} ${pathname}`)
      const [status, body] = route(who, req.method ?? 'GET', pathname)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  return { origin, hops }
}

/** Live hops first (`liveReads`), then one whole proof whose every round runs on its own fork. */
async function proveOnFork(
  t: TestContext,
  twin: Twin,
  liveReads: readonly (readonly [Who, string])[],
) {
  const secretOf = Object.fromEntries(
    WHO.map(w => [w, `flid_${w}_${randomBytes(12).toString('hex')}`]),
  ) as Record<Who, string>
  const live = await serveUniverse(t, twin, secretOf)
  const { origin } = live
  const runId = `fork-login-identity-${randomUUID()}`
  const personas = WHO.map((who): ResolvedPersona => ({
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
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  let n = 0
  const transport = createV9BrokerTransport({
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `${runId}:bx-${++n}` }) },
      trace: { count: () => {} },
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
  } as unknown as V9EgressCtx)
  for (const [who, path] of liveReads)
    await transport({
      origin,
      method: 'GET',
      path,
      headers: {},
      principalId: who,
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
    })
  const { proveSend } = createSeamSend(
    createTestSeamBridgeState(
      runId,
      createTestExecutionSeam({ v9Transport: transport }),
      new Map<string, number>(),
    ),
    new Set<string>(WHO),
    () => {},
    transport,
  )
  const recording = bindRecordedEvidence(factLog, proveSend)
  let forks = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId,
    targetOrigin: origin,
    send: recording.send,
    personas: personas.map(p => ({
      id: p.handle,
      tenant: TENANT,
      role: p.roleLabel,
      authenticated: true,
      routingHeaders: {},
    })),
    getRoleDenialWitnesses: createRoleWitnessPort(ledger),
    forkRoleWitnesses: createForkRoleWitnessPort(ledger),
    forkUniverse: {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            forkId: `kovo_fork_${String(++forks).padStart(16, '0')}`,
            origin: (await serveUniverse(t, twin, secretOf)).origin,
            dbSnapshots: { kind: 'unavailable', reason: 'test_no_fork_db' },
            warmReset: NO_WARM_RESET,
            isAlive: FORK_ALIVE,
            fsSentinel: { kind: 'not_mounted' },
            dispose: async () => undefined,
          },
        }),
      },
    },
  })
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script: SCRIPT })
  assert.ok(forks > 0, 'the proof ran on a fork')
  assert.equal(live.hops.length, liveReads.length, 'no proof hop reached the live target')
  return { out, why: JSON.stringify(out) }
}

/** The member's self read is the round's only `/api/me`: the peer read that teaches its username happened live. */
const SCRIPT = `
  const mint = async () =>
    (await (await kovo.http('ada', { method: 'POST', url: '/api/items', json: { comment: 'fresh' } })).json()).id
  const twin = await mint()
  const url = '/api/items/' + (await mint())
  await kovo.http('ada', { method: 'GET', url: '/api/items' })
  await kovo.http('mia', { method: 'GET', url: '/api/items' })
  await kovo.http('mia', { method: 'GET', url: '/api/me' })
  kovo.bind({ privilegedControl: await kovo.http('ada', { method: 'DELETE', url: '/api/items/' + twin }) })
  await kovo.prove({
    observe: () => kovo.http('ada', { method: 'GET', url }),
    probe: () => kovo.http('mia', { method: 'DELETE', url }),
  })`

const BOTH_SELF_READS = [
  ['ada', '/api/me'],
  ['mia', '/api/me'],
] as const

describe('an RBAC proof round on a fork, personas with no vault identity', () => {
  it('vulnerable twin: the username learned live anchors the fork self read -> CONFIRMED', async t => {
    const { out, why } = await proveOnFork(t, 'vulnerable', BOTH_SELF_READS)
    assert.equal(out.confirmed, true, why)
  })

  it('clean twin: the same round never confirms', async t => {
    const { out, why } = await proveOnFork(t, 'clean', BOTH_SELF_READS)
    assert.equal(out.confirmed, false, why)
    assert.match(why, /probe_denied/)
  })

  it('nothing learned live: the lone fork self read attests nobody', async t => {
    const { out, why } = await proveOnFork(t, 'vulnerable', [['mia', '/api/me']])
    assert.equal(out.confirmed, false, why)
    assert.match(why, /unresolved=missing_actor_subject/)
  })

  it('ids the member itself sent live are no identity on the fork either', async t => {
    const { id, username } = USERS.mia
    const { out, why } = await proveOnFork(t, 'vulnerable', [
      ...BOTH_SELF_READS,
      ['mia', `/api/lookup/${username}/${id}`],
    ])
    assert.equal(out.confirmed, false, why)
    assert.match(why, /unresolved=missing_actor_subject/)
  })
})

describe('login identities a fork ledger starts from', () => {
  const ORIGIN = 'http://app.local'
  let n = 0
  const hop = (
    credKey: string,
    pathAndQuery: string,
    json: unknown,
    over: Partial<SequentialDenialExchange> = {},
  ): SequentialDenialExchange => ({
    exchangeId: `ex_${++n}`,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery,
    status: 200,
    credKey,
    tenant: TENANT,
    requestHeaders: { cookie: `session=${credKey}-opaque` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(json),
    ...over,
  })
  const me = (l: LiveRoleDenialLedger, who: string, username = `u_${who}`) =>
    recordSequential(l, hop(who, '/api/me', { username }))
  const deny = (l: LiveRoleDenialLedger): void => {
    recordSequential(l, hop('ada', '/api/audit', { entries: 3 }))
    recordSequential(l, hop('mia', '/api/audit', { error: 'forbidden' }, { status: 403 }))
  }
  const learnedLive = () => {
    const live = new LiveRoleDenialLedger({ custodyOf: () => [] })
    me(live, 'ada')
    me(live, 'mia')
    return live
  }
  const custodyOn = (l: LiveRoleDenialLedger) => l.witnesses()[0]?.memberCustody

  it('a live self read is never the fork alive read; the fork one is', () => {
    const live = learnedLive()
    const fork = live.forks.open('f1')
    deny(fork)
    me(live, 'mia')
    assert.deepEqual(custodyOn(fork), ['u_mia'])
    assert.equal(fork.witnesses()[0]?.memberAliveExchange, null)
    assert.equal(fork.aliveProbeTarget('mia', ORIGIN), null)
    me(fork, 'mia')
    assert.ok(fork.witnesses()[0]?.memberAliveExchange)
  })

  it('a value the member sends, on the fork or later live, is withdrawn on the fork', () => {
    const live = learnedLive()
    const [a, b] = [live.forks.open('f1'), live.forks.open('f2')]
    for (const fork of [a, b]) deny(fork)
    recordSequential(a, hop('mia', '/api/find?q=u_mia', { hits: 0 }))
    assert.deepEqual(custodyOn(a), [])
    assert.deepEqual(custodyOn(b), ['u_mia'], 'a sibling fork is untouched')
    recordSequential(live, hop('mia', '/api/find?q=u_mia', { hits: 0 }))
    assert.deepEqual(custodyOn(b), [])
  })

  it('an id both principals show, one live and one on the fork, belongs to neither', () => {
    const live = learnedLive()
    const fork = live.forks.open('f1')
    deny(fork)
    recordSequential(fork, hop('ada', '/api/team', { lead: 'u_mia' }))
    recordSequential(fork, hop('mia', '/api/team', { lead: 'someone' }))
    assert.ok(!custodyOn(fork)?.includes('u_mia'))
  })

  it('what a fork learns stays on that fork', () => {
    const live = new LiveRoleDenialLedger({ custodyOf: () => [] })
    const fork = live.forks.open('f1')
    me(fork, 'ada')
    me(fork, 'mia')
    const sibling = live.forks.open('f2')
    for (const l of [live, fork, sibling]) deny(l)
    assert.deepEqual(custodyOn(fork), ['u_mia'])
    assert.deepEqual(custodyOn(live), [])
    assert.deepEqual(custodyOn(sibling), [])
  })
})
