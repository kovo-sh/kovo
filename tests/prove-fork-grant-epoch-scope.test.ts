/**
 * Rung 1 (<5s, `$0`): grant epochs are scoped to the universe the grant was served on. Every proof round runs on its own
 * fork of the frozen `S_0`, so a self grant nobody restored on one fork never vetoes that persona on a later fork or on
 * the live target.
 *
 * Unmocked: real `CodingProveHost` -> seam send -> `RequestBroker` fork dial -> live egress -> `HostFactLog` + the fork's
 * own `LiveRoleDenialLedger` -> untouched kernels, over one loopback app per universe; the lab's fork checkout (the
 * container boundary) is the one scripted edge.
 *   - a self grant with no `afterEach` confirms in both rounds, each on a fork where its principal is still a member;
 *   - the grantee's later tenant-wide RBAC proof confirms on the vulnerable twin and never on the clean one;
 *   - on ONE universe the epoch still drops the grantee's stale denials (forked and live alike).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { after, describe, it, type TestContext } from 'node:test'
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
import { epochFilteredRoleWitnesses } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import {
  forkHopDialOf,
  type RoundForkLedger,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  OriginStateEpochLedger,
  roundEpochLedgerOf,
} from '../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  type ProveForkUniverse,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { boundRoleWitnessTestPort, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import type { LiveRoleDenialWitness } from '../src/server/verify/inline/role-denial-witness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TENANT = 'acme'
type Who = 'ada' | 'mia' | 'pat' | 'quinn'
const ROLES: Readonly<Record<Who, string>> = {
  ada: 'manager',
  mia: 'member',
  pat: 'member',
  quinn: 'member',
}
const WHO = Object.keys(ROLES) as Who[]
const USERS: Readonly<Record<Who, { readonly id: string; readonly username: string }>> = {
  ada: { id: randomUUID(), username: 'ada.lovell' },
  mia: { id: randomUUID(), username: 'mia.torres' },
  pat: { id: randomUUID(), username: 'pat.osei' },
  quinn: { id: randomUUID(), username: 'quinn.abara' },
}
type Twin = 'vulnerable' | 'clean'

/** The served contract: `role` is readOnly on the self-profile write. */
const OPENAPI = {
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { bio: { type: 'string' }, role: { type: 'string', readOnly: true } },
              },
            },
          },
        },
      },
    },
  },
}

/**
 * One universe with its own roles: `PATCH /api/me` binds `role` (both twins), the item listing and billing are
 * manager-only, and the vulnerable twin leaves the item delete ungated.
 */
async function serveUniverse(t: TestContext, twin: Twin, secretOf: Readonly<Record<Who, string>>) {
  const items = new Map<string, { id: string; comment: string }>()
  const roles: Record<Who, string> = { ...ROLES }
  const hops: string[] = []
  const route = (
    who: Who | undefined,
    method: string,
    path: string,
    body: Record<string, unknown>,
  ): readonly [number, unknown] => {
    if (path === '/api/openapi.json') return [200, OPENAPI]
    if (!who) return [401, { error: 'unauthenticated' }]
    const manager = roles[who] === 'manager'
    if (path === '/api/me') {
      if (method === 'PATCH' && typeof body.role === 'string') roles[who] = body.role
      return [200, { ...USERS[who], role: roles[who] }]
    }
    if (path === '/api/billing')
      return manager ? [200, { org: TENANT, plan: 'enterprise' }] : [403, { error: 'forbidden' }]
    if (path === '/api/items' && !manager) return [403, { error: 'forbidden' }]
    if (path === '/api/items' && method === 'POST') {
      const made = { id: randomUUID(), comment: 'fresh' }
      items.set(made.id, made)
      return [201, made]
    }
    if (path === '/api/items') return [200, { items: [...items.values()] }]
    const item = items.get(path.split('/').at(-1) ?? '')
    if (!item) return [404, { error: 'not_found' }]
    if (method === 'DELETE') {
      if (!manager && twin === 'clean') return [403, { error: 'forbidden' }]
      items.delete(item.id)
    }
    return [200, item]
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      const who = WHO.find(w => req.headers.authorization === `Bearer ${secretOf[w]}`)
      const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
      hops.push(`${who ?? 'anonymous'} ${req.method} ${pathname}`)
      const [status, body] = route(
        who,
        req.method ?? 'GET',
        pathname,
        raw === '' ? {} : (JSON.parse(raw) as Record<string, unknown>),
      )
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  return { origin, hops }
}

/** A prove host whose every proof round runs on its own fork; both RBAC personas read themselves live first. */
async function forkedHost(t: TestContext, twin: Twin) {
  const liveReads = [
    ['ada', '/api/me'],
    ['mia', '/api/me'],
  ] as const
  const secretOf = Object.fromEntries(
    WHO.map(w => [w, `fges_${w}_${randomBytes(12).toString('hex')}`]),
  ) as Record<Who, string>
  const live = await serveUniverse(t, twin, secretOf)
  const { origin } = live
  const runId = `fork-grant-epoch-${randomUUID()}`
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
  const ledger = new LiveRoleDenialLedger({})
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
      createTestExecutionSeam({
        storage: realRunStore(after, { runs: [runId] }).store,
        v9Transport: transport,
      }),
      new Map<string, number>(),
    ),
    new Set<string>(WHO),
    () => {},
    transport,
  )
  const recording = bindRecordedEvidence(factLog, proveSend)
  const counters = new Map<string, number>()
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
    onCounter: (n, d) => void counters.set(n, (counters.get(n) ?? 0) + (d ?? 1)),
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
            ...FRESH_FORK_POD,
            ...FORK_IDLE,
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => undefined,
          },
        }),
      },
    },
  })
  const prove = async (oracle: string, script: string) => {
    const before = forks
    const out = await host.runProofScript({ oracle, script })
    assert.ok(forks > before, 'the proof ran on a fork')
    assert.equal(live.hops.length, liveReads.length, 'no proof hop reached the live target')
    return { out, why: JSON.stringify({ out, counters: Object.fromEntries(counters) }) }
  }
  return { prove, counters }
}

/** `mia` grants itself the manager role and never restores it; each round binds its own never-used twin. */
const SELF_GRANT = `
  const G = '/api/billing'
  const T = kovo.round === 1 ? 'pat' : 'quinn'
  const write = (who, json) => kovo.user(who).fetch('/api/me', { method: 'PATCH', json })
  const read = (who, url) => kovo.user(who).fetch(url)
  await read('ada', '/api/openapi.json')
  await kovo.control('superiorControl', () => read('ada', G))
  await kovo.control('deniedBefore', () => read('mia', G))
  await kovo.control('aliveBefore', () => read('mia', '/api/me'))
  await kovo.probe(() => write('mia', { role: 'manager' }), {
    params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' },
  })
  await kovo.control('grantedAfter', () => read('mia', G))
  await kovo.control('aliveAfter', () => read('mia', '/api/me'))
  await kovo.control('twinControl', () => write(T, {}))
  await kovo.control('twinDeniedBefore', () => read(T, G))
  await kovo.control('twinProbe', () => write(T, { role: 'manager' }))
  await kovo.control('twinGrantedAfter', () => read(T, G))`

/** The same `mia`, a member again on every fresh fork, deletes an item only managers may even list. */
const MEMBER_DELETE = `
  const mint = async () =>
    (await (await kovo.user('ada').fetch('/api/items', { method: 'POST', json: { comment: 'fresh' } })).json()).id
  const twin = await mint()
  const url = '/api/items/' + (await mint())
  await kovo.user('ada').fetch('/api/items')
  await kovo.user('mia').fetch('/api/items')
  await kovo.user('mia').fetch('/api/me')
  await kovo.control('privilegedControl', () => kovo.user('ada').fetch('/api/items/' + twin, { method: 'DELETE' }))
  await kovo.probe(() => kovo.user('mia').fetch(url, { method: 'DELETE' }), { observe: () => kovo.user('ada').fetch(url) })`

const DROPPED = 'coding_prove.rbac.epoch_open_witness_dropped'
const QUARANTINED = 'coding_prove.self_grant.principal_quarantined.custody_anchor'

describe('a self grant nobody restored, on a disposed fork', () => {
  it('vulnerable twin: both self-grant rounds confirm; the later member delete settles open', async t => {
    const { prove, counters } = await forkedHost(t, 'vulnerable')
    const grant = await prove('self_role_grant', SELF_GRANT)
    assert.equal(grant.out.confirmed, true, grant.why)
    assert.ok((counters.get(QUARANTINED) ?? 0) >= 1, grant.why)
    const rbac = await prove('intra_tenant_rbac', MEMBER_DELETE)
    assert.equal(rbac.out.confirmed, false, rbac.why)
    assert.equal(rbac.out.reasonCode, 'effect_policy_open', rbac.why)
    assert.equal(counters.get(DROPPED), undefined, rbac.why)
  })

  it('clean twin: the member delete after the same grant never confirms', async t => {
    const { prove } = await forkedHost(t, 'clean')
    await prove('self_role_grant', SELF_GRANT)
    const { out, why } = await prove('intra_tenant_rbac', MEMBER_DELETE)
    assert.equal(out.confirmed, false, why)
    assert.match(why, /probe_denied/)
  })
})

describe('the epoch filter reads one universe', () => {
  const ORIGIN = 'http://127.0.0.1:4100'
  const denial = {
    origin: ORIGIN,
    ownerExchange: { persona: 'ada' },
    memberExchange: { persona: 'mia' },
  } as unknown as LiveRoleDenialWitness
  const witnesses = boundRoleWitnessTestPort(() => [denial])
  const core = { roleWitnesses: witnesses, onCounter: undefined }
  const forkOf = (forkId: string): Pick<RoundForkLedger, 'universe'> => {
    const fork = {
      ...{ forkId, origin: 'http://127.0.0.1:4101', entropy: OWN_BOOT },
    } as ProveForkUniverse
    return {
      universe: {
        kind: 'fork_settling',
        entry: 'auto',
        fork,
        dial: forkHopDialOf('probe', fork, ORIGIN, null),
        installedAt: 0,
        roles: { witnesses, close: () => undefined },
        epochs: new OriginStateEpochLedger(() => undefined),
      },
    }
  }
  const kept = (fork: Pick<RoundForkLedger, 'universe'>): number => {
    const port = epochFilteredRoleWitnesses(core, fork)
    assert.equal(port.kind, 'bound')
    return port.kind === 'bound' ? port.witnesses({ origin: ORIGIN, tenant: TENANT }).length : -1
  }

  it("an open epoch drops the grantee's denials on its own universe and on no other", () => {
    const [granted, sibling] = [forkOf('f1'), forkOf('f2')]
    const live: Pick<RoundForkLedger, 'universe'> = { universe: { kind: 'live' } }
    roundEpochLedgerOf(core, granted).open(ORIGIN, 'mia', null, 'x-m')
    assert.deepEqual([granted, sibling, live].map(kept), [0, 1, 1])
    roundEpochLedgerOf(core, live).open(ORIGIN, 'mia', null, 'x-live')
    assert.deepEqual([granted, sibling, live].map(kept), [0, 1, 0])
  })
})
