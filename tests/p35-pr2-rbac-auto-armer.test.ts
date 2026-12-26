/**
 * RBAC pre-probe witness armer over a real 127.0.0.1 server and the real live role-denial ledger:
 *   (a) the parent collection of `/<collection>/<id>/<tail>` is peeled by segment shape alone (any tail);
 *   (b) a witness read whose 2xx only stores cookies still pairs; a cleared cookie or a non-2xx one never does, and a
 *       clean twin (nobody, or everybody, is served) mints no denial witness;
 *   (c) next-round arms are attempted once per run across per-round ports, never leak into another run, and the
 *       pre-probe pair still goes out once in every round.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'

import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  brokerPreProbeParentWitness,
  ensureParentCollectionWitness,
} from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import {
  brokerPreProbeRoleRestriction,
  completeRbacCausalArms,
  type RbacArmBrokerDeps,
} from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const TENANT = 'tenant-a'
const COLLECTION = '/api/items'
const JSON_HDR = { 'content-type': 'application/json' }
const LISTING = JSON.stringify([{ id: 'it-7' }, { id: 'it-8' }])

interface App {
  readonly served: ReadonlySet<string>
  /** `Set-Cookie` lines every answer carries. */
  readonly cookies?: readonly string[]
}

/** One run over a live app: its ledger, the hops it sent, and a fresh per-round port on demand. */
async function startRun(t: Pick<TestContext, 'after'>, app: App) {
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const ok = app.served.has(String(req.headers['x-persona'] ?? ''))
    if (app.cookies) res.setHeader('set-cookie', [...app.cookies])
    res.writeHead(ok ? 200 : 403, JSON_HDR)
    res.end(ok ? LISTING : '{"error":"forbidden"}')
  })
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  const hops: string[] = []
  let n = 0
  const roundPort = (): RbacMemberAlivePort => ({
    kind: 'bound',
    budgetMs: () => 2_000,
    send: async (req, signal) => {
      const res = await fetch(`${origin}${req.pathAndQuery}`, {
        headers: { 'x-persona': req.credKey },
        redirect: 'manual',
        signal,
      })
      const ex: RecordedRequestExchange = {
        exchangeId: `x-${(n += 1)}`,
        origin,
        method: 'GET',
        pathAndQuery: req.pathAndQuery,
        persona: req.credKey,
        requestHeaders: { accept: 'application/json' },
        status: res.status,
        responseHeaders: Object.fromEntries(res.headers.entries()),
        responseBody: await res.text(),
        timestampMs: n,
      }
      hops.push(`${req.credKey} ${req.pathAndQuery} ${ex.status}`)
      ledger.recordExchange({
        ...ex,
        ...custodyStamps({}),
        credKey: req.credKey,
        tenant: TENANT,
        dispatchedAfter: n - 1,
      })
      return ex
    },
  })
  return { origin, ledger, hops, roundPort, attempts: newRoleWitnessAttempts() }
}
type Run = Awaited<ReturnType<typeof startRun>>

const probeOf = (
  origin: string,
  pathAndQuery: string,
  over: Partial<RecordedProveExchange> = {},
): RecordedProveExchange =>
  ({
    exchangeId: 'probe',
    seq: 1,
    origin,
    method: 'POST',
    path: pathAndQuery.split('?', 1)[0]!,
    pathAndQuery,
    query: {},
    rawRequestUrl: pathAndQuery,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: { accept: 'application/json' },
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: JSON_HDR,
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'member',
    actorTenant: TENANT,
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    roleTag: 'probe',
    usedHandles: [],
    ...over,
  }) satisfies RecordedProveExchange

const ensureParent = (run: Run, probe: RecordedProveExchange, attempts = run.attempts) =>
  ensureParentCollectionWitness({
    probe,
    unresolved: 'no_denial_witnesses',
    witnesses: [],
    ownerCredKey: 'owner',
    observedIdsOf: () => new Set(),
    attempts,
    port: run.roundPort(),
    onCounter: () => {},
  })

const OWNER_ONLY = new Set(['owner'])
const PAIR = [`owner ${COLLECTION} 200`, `member ${COLLECTION} 403`]

describe('(a) parent collection of an action-tail route', () => {
  for (const tail of ['edit', 'custom-op', 'zq', 'v2', 'bearbeiten#x'])
    test(`/<id>/${tail} witnesses the collection above the id`, async t => {
      const run = await startRun(t, { served: OWNER_ONLY })
      const out = await ensureParent(run, probeOf(run.origin, `${COLLECTION}/it-7/${tail}`))
      assert.equal(out.kind, 'brokered')
      assert.deepEqual(run.hops, PAIR)
    })

  test('the scoping query of an action-tail route rides its collection read', async t => {
    const run = await startRun(t, { served: OWNER_ONLY })
    await ensureParent(run, probeOf(run.origin, `${COLLECTION}/it-7/bearbeiten?dry=1#x`))
    assert.deepEqual(run.hops, [`owner ${COLLECTION}?dry=1 200`, `member ${COLLECTION}?dry=1 403`])
  })

  test('an id leaf keeps its direct parent, nested or not', async t => {
    const run = await startRun(t, { served: OWNER_ONLY })
    await ensureParent(run, probeOf(run.origin, `${COLLECTION}/it-7`))
    await ensureParent(run, probeOf(run.origin, `${COLLECTION}/it-7/notes/n-1`))
    assert.deepEqual(run.hops, [
      ...PAIR,
      `owner ${COLLECTION}/it-7/notes 200`,
      `member ${COLLECTION}/it-7/notes 403`,
    ])
  })

  test('no id at the leaf or right before the tail, or no collection above it, sends nothing', async t => {
    const run = await startRun(t, { served: OWNER_ONLY })
    const paths = [
      `${COLLECTION}/settings`,
      `${COLLECTION}/it-7/notes/export`,
      '/it-7/edit',
      '/api/v1/export',
      `${COLLECTION}/%E0%A4%A7/edit`,
      '/',
    ]
    for (const path of paths)
      assert.deepEqual(
        await ensureParent(run, probeOf(run.origin, path)),
        { kind: 'not_armed', reason: 'no_concrete_id_leaf' },
        path,
      )
    assert.deepEqual(run.hops, [])
  })
})

describe('(b) Set-Cookie on a witness read', () => {
  const FUTURE = 'Expires=Wed, 01 Jan 2997 00:00:00 GMT'
  const ROTATION = [`sid=rolled; Path=/; HttpOnly; ${FUTURE}`, 'anti-forgery=abc; Path=/']

  test('a 2xx that only stores cookies still pairs, and the ledger holds the denial', async t => {
    const run = await startRun(t, { served: OWNER_ONLY, cookies: ROTATION })
    const probe = probeOf(run.origin, `${COLLECTION}/it-7`, {
      responseHeaders: { ...JSON_HDR, 'set-cookie': ROTATION.join('\n') },
    })
    assert.equal((await ensureParent(run, probe)).kind, 'brokered')
    assert.deepEqual(run.hops, PAIR)
    assert.equal(run.ledger.pairsRecorded, 1)
  })

  test('clean twins: nobody served stops at the owner; everybody served mints no denial', async t => {
    const refused = await startRun(t, { served: new Set(), cookies: ROTATION })
    const a = await ensureParent(refused, probeOf(refused.origin, `${COLLECTION}/it-7/op`))
    assert.deepEqual(a, { kind: 'owner_not_served', status: 403 })
    assert.equal(refused.hops.length, 1)
    const open = await startRun(t, { served: new Set(['owner', 'member']), cookies: ROTATION })
    const b = await ensureParent(open, probeOf(open.origin, `${COLLECTION}/it-7/op`))
    assert.ok(b.kind === 'brokered' && b.memberStatus === 200)
    assert.equal(refused.ledger.pairsRecorded + open.ledger.pairsRecorded, 0)
  })

  test('an owner read that clears any cookie, or sets an unreadable one, never reaches the member', async t => {
    const mutations = [
      ['sid=; Path=/'],
      ['sid=x; Max-Age=0'],
      ['sid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT'],
      ['theme=dark', 'sid=; Max-Age=0'],
      ['nameless'],
    ]
    for (const cookies of mutations) {
      const run = await startRun(t, { served: OWNER_ONLY, cookies })
      const out = await ensureParent(run, probeOf(run.origin, `${COLLECTION}/it-7`))
      assert.equal(out.kind, 'owner_cookie_mutating', cookies.join())
      assert.deepEqual(run.hops, PAIR.slice(0, 1))
    }
  })

  test('a probe that ended its session, or set a cookie outside a 2xx, sends nothing', async t => {
    const run = await startRun(t, { served: OWNER_ONLY })
    const mutated: Partial<RecordedProveExchange>[] = [
      { responseHeaders: { 'set-cookie': 'sid=; Max-Age=0' } },
      { responseHeaders: { 'clear-site-data': '"cookies"' } },
      { status: 302, responseHeaders: { 'set-cookie': 'sid=fresh' } },
      { status: 401, responseHeaders: { 'set-cookie': 'sid=fresh' } },
    ]
    for (const over of mutated)
      assert.deepEqual(await ensureParent(run, probeOf(run.origin, `${COLLECTION}/it-7`, over)), {
        kind: 'not_armed',
        reason: 'cookie_mutating_read',
      })
    assert.deepEqual(run.hops, [])
  })
})

describe('(c) run-scoped attempts', () => {
  const ATTEMPTED = { kind: 'not_armed', reason: 'already_attempted' }

  test('two rounds (two ports) of one run share the attempt; another run is isolated', async t => {
    const run = await startRun(t, { served: OWNER_ONLY })
    const probe = probeOf(run.origin, `${COLLECTION}/it-7/op`)
    assert.equal((await ensureParent(run, probe)).kind, 'brokered')
    assert.deepEqual(await ensureParent(run, probe), ATTEMPTED)
    assert.equal(run.hops.length, 2)
    assert.equal((await ensureParent(run, probe, newRoleWitnessAttempts())).kind, 'brokered')
    assert.equal(run.hops.length, 4)
  })

  test('the pre-probe pair goes out once in every round and spends the next-round arm', async t => {
    const run = await startRun(t, { served: OWNER_ONLY })
    const probe = probeOf(run.origin, `${COLLECTION}/it-7/op`)
    const preProbe = (port: RbacMemberAlivePort, roundPairs: Set<string>) =>
      brokerPreProbeParentWitness({
        probe,
        ownerCredKeyOf: () => 'owner',
        observedIdsOf: () => new Set(),
        attempts: run.attempts,
        port,
        roundPairs,
        onCounter: () => {},
      })
    const round1 = run.roundPort()
    const pairs1 = new Set<string>()
    assert.equal((await preProbe(round1, pairs1)).kind, 'brokered')
    assert.deepEqual(await preProbe(round1, pairs1), ATTEMPTED)
    assert.deepEqual(await ensureParent(run, probe), ATTEMPTED)
    assert.equal((await preProbe(run.roundPort(), new Set())).kind, 'brokered')
    assert.equal(run.hops.length, 4)
  })

  test('live wiring: the arm broker keys both legs on the run ledger, not the round port', async t => {
    const run = await startRun(t, { served: new Set() })
    // A rank-2 delete: the settlement never brokers the pair for a rank-1 write.
    const probe = probeOf(run.origin, `${COLLECTION}/it-7/op`, { method: 'DELETE' })
    const persona = (id: string) => ({ id, tenant: TENANT, role: id })
    const round = async (
      ledger: LiveRoleDenialLedger,
      roleWitnesses = createRoleWitnessPort(ledger),
    ) => {
      const counters: string[] = []
      const deps: RbacArmBrokerDeps = {
        personas: [persona('owner'), persona('member')],
        personaInfoOf: persona,
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses,
        memberAlive: run.roundPort(),
        factLogSeqOf: () => null,
        onCounter: name => void counters.push(name),
      }
      const outranks = (a: string, b: string) => a === 'owner' && b === 'member'
      await completeRbacCausalArms(deps, probe, [probe], TENANT, () => outranks, null)
      const settled = counters.filter(c => c.includes('rbac_parent_witness'))
      counters.length = 0
      await brokerPreProbeRoleRestriction(deps, probe, new Set(), [])
      return [...settled, ...counters.filter(c => c.includes('rbac_parent_witness'))]
    }
    const PARENT = 'coding_prove.auto_armer.rbac_parent_witness'
    const port = createRoleWitnessPort(run.ledger)
    assert.deepEqual(await round(run.ledger, port), [
      `${PARENT}.owner_not_served`,
      `${PARENT}.owner_not_served`,
    ])
    assert.deepEqual(await round(run.ledger, port), [
      `${PARENT}.already_attempted`,
      `${PARENT}.owner_not_served`,
    ])
    const otherRun = new LiveRoleDenialLedger({ custodyOf: () => [] })
    assert.deepEqual(await round(otherRun), [
      `${PARENT}.owner_not_served`,
      `${PARENT}.owner_not_served`,
    ])
  })
})
