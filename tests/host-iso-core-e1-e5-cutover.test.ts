/**
 * Host-Isolation Core cutover (`<5s`, `$0`): M1-M3 run unconditionally ON (no pipeline flag) and every loopback seam
 * edge they own fires on ONE run's production path. One real loopback HTTP server, served on two origins
 * (`127.0.0.1` and `localhost`), is ONE shared backing store:
 *
 *   E1  roster -> prove host: `resolvePersonas` (over `rosterPersonasOf`) is the one membership `kovo.personas`
 *       (`sandboxPersonaViews`) renders, in configured order.
 *   E2  custody -> boot floor + tenancy scope: a `recon_only` lane keeps `prove_lane` accounts out of the boot floor, and
 *       a recon/prove pair on one tenantRef fails closed (`PERSONA_CUSTODY_TENANT_COLLISION`).
 *   E3  state plane -> round quiesce: a proof round's lease holds the whole plane domain (both origins), so a sibling's
 *       foreign write on the OTHER origin parks until round end.
 *   E4  tight window end: a foreign write before the LAST verdict control is counted and the untouched kernel rejects.
 *   E5  worker identity: a swarm worker's Round 0 explore and Round 1-2 proof hops ride the real seam send, which
 *       stamps each hop with that worker's caller.
 *
 * Clean twins (no foreign write, a lease-held window) never reject: 0 FP.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import assert from 'node:assert/strict'
import { createServer, request, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type {
  ExploreScriptInput,
  ProofScriptInput,
  RuntimeHttpRequest,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createSeamSend,
  resolvePersonas,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { withWorkerIdentity } from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
import { exploreReconPersonasOf } from '../src/server/verify/coding-prove/support/boot-persona-custody.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import type { V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { sandboxPersonaViews } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  releaseRoundQuiesce,
  roundQuiesceHoldOf,
} from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  type ProveQuiesceSpan,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  PersonaCustodyTenantCollision,
  rosterPersonasOf,
} from '../src/server/verify/coding-prove/support/host-persona-directory.ts'
import { barrierQuiescePort, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'

type Edge = 'E1' | 'E2' | 'E3' | 'E4' | 'E5'
const edges: Record<Edge, number> = { E1: 0, E2: 0, E3: 0, E4: 0, E5: 0 }
/** Clean-twin rejections (must stay 0) and clean-twin windows evaluated (must be > 0). */
const cleanTwin = { evaluated: 0, rejected: 0 }

let server: Server
let rows: string[] = []
let A = '' // http://127.0.0.1:<port>
let B = '' // http://localhost:<port>: same server, same store

before(async () => {
  server = createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      if (req.method === 'POST') rows.push(body)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(rows))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  A = `http://127.0.0.1:${port}`
  B = `http://localhost:${port}`
})
after(() => {
  server.closeAllConnections()
  return new Promise<void>(resolve => server.close(() => resolve()))
})

/** One raw loopback HTTP exchange (IPv4 for both origins: `localhost` resolves to the same listener). */
function loopback(origin: string, method: string, path: string, body = ''): Promise<string> {
  const url = new URL(path, origin)
  return new Promise<string>((resolve, reject) => {
    const req = request(
      { hostname: url.hostname, port: url.port, path: url.pathname, method, family: 4 },
      res => {
        let out = ''
        res.on('data', c => (out += c))
        res.on('end', () => resolve(out))
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

const grantPersona = (
  id: string,
  tenant: string,
  custody: PersonaCustodyPolicy,
): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel: 'member',
  tenantRef: tenant,
  custody,
  lifecycle: 'shared',
  originAllowlist: ['http://127.0.0.1:1'],
  authKind: 'header',
  headerName: 'x-api-key',
  secret: `secret-${id}`,
  canaryMarkers: [],
})

/** Two recon accounts (tenant-a, tenant-b) + two prove-lane accounts (tenant-c, tenant-d). */
const GRANT = [
  grantPersona('a-user', 'tenant-a', 'recon_only'),
  grantPersona('b-user', 'tenant-b', 'recon_only'),
  grantPersona('c-user', 'tenant-c', 'prove_lane'),
  grantPersona('d-user', 'tenant-d', 'prove_lane'),
]

function seamOf(grant: readonly ResolvedPersona[]): V9Option7ExecutionSeam {
  return createTestExecutionSeam({
    storage: realRunStore(after).store,
    swarmRuntime: { personas: new Map(grant.map(p => [p.id, p])), persistSwarmLead: () => {} },
    principals: grant.map(p => ({
      id: p.id,
      privilegeTier: 'low',
      tenantId: p.tenantRef ?? 'unresolved',
      role: 'member',
      authState: 'active',
      multiTenant: false,
    })),
  })
}

/** The run's ONE fact log hop: dispatched + recorded through the dispatch ledger, sent on the real wire. */
async function recordedHop(
  log: HostFactLog,
  origin: string,
  method: 'GET' | 'POST',
  exchangeId: string,
  body = '',
): Promise<{ readonly ex: RecordedProveExchange; readonly rows: string[] }> {
  const d = originDispatchLedgerOf(log).dispatch(origin, method, { kind: 'canonical' })
  d.admitted()
  const text = await loopback(origin, method, '/rows', body)
  d.recorded(log.recordExchange({ exchangeId, method, origin, pathAndQuery: '/rows', status: 200 }))
  d.settle()
  const ex = { exchangeId, seq: 0, origin, method, path: '/rows', pathAndQuery: '/rows' } as never
  return { ex, rows: JSON.parse(text) as string[] }
}

const recorded = (log: HostFactLog) =>
  ({ kind: 'recorded', factLog: log, recordedIds: new Set<string>() }) as const

function windowOf(
  log: HostFactLog,
  round: readonly RecordedProveExchange[],
  span: ProveQuiesceSpan,
) {
  const scope = {
    inScopeOrigins: new Set([A, B]),
    signInCredit: NO_SIGN_IN_CREDIT,
    leaseWindowOf: () => ({ kind: 'hop_lease' }) as const,
  }
  const w = proveOriginQuiesceWindow(recorded(log), round, span, scope)
  if (w.kind !== 'run_window' || w.proof.kind !== 'broker_origin_quiesced')
    throw new Error('broker_origin_quiesced run window expected')
  return w.proof
}

/** A clean-twin window: must hold (the untouched kernel never rejects it). */
function assertCleanTwin(proof: ReturnType<typeof windowOf>): void {
  cleanTwin.evaluated++
  const reject = originQuiesceReject(proof, 'write')
  if (reject !== null) cleanTwin.rejected++
  assert.equal(proof.foreignMutationsInWindow, 0)
  assert.equal(reject, null)
}

describe('M1: one roster, custody-scoped recon lane', () => {
  it('E1: kovo.personas renders exactly the shared roster, in configured order', () => {
    const seam = seamOf(GRANT)
    const { prove } = resolvePersonas(seam)
    const roster = rosterPersonasOf(new Map(GRANT.map(p => [p.id, p])), [])
    assert.deepEqual(
      prove.map(p => p.id),
      roster,
    )
    const views = sandboxPersonaViews(prove, 'shared_recon_readonly').filter(v => v.authenticated)
    assert.deepEqual(
      views.map(v => v.id),
      roster,
    )
    edges.E1 += views.length
  })

  it('E2: a recon lane keeps prove-lane accounts out of recon; a shared recon/prove tenant fails closed', () => {
    const { summaries } = resolvePersonas(seamOf(GRANT))
    const booted = exploreReconPersonasOf(summaries).map(p => p.id)
    assert.deepEqual(booted, ['anonymous', 'a-user', 'b-user'])
    edges.E2 += summaries.filter(s => !booted.includes(s.id)).length
    const collision = [...GRANT, grantPersona('a-prover', 'tenant-a', 'prove_lane')]
    assert.throws(() => resolvePersonas(seamOf(collision)), PersonaCustodyTenantCollision)
    edges.E2++
  })
})

describe('M2: multi-origin shared-store quiesce, tight window end', () => {
  it('E3: the round lease holds both origins; a sibling-origin write parks until round end (clean twin)', async () => {
    rows = []
    const log = new HostFactLog()
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('host-iso-cutover')
    const counters: string[] = []
    const core = testProveHostCore({
      targetOrigin: A,
      evidence: recorded(log),
      allowedOrigins: [A, B],
      originQuiesce: barrierQuiescePort(barrier, 'w0'),
      onCounter: name => void counters.push(name),
    })
    const clock = { holdForQueueWait: () => () => ({ creditedMs: 0, uncreditedMs: 0 }) }
    const round = { session: 'round-1', clock, caller: { kind: 'test' } } as never
    const signal = AbortSignal.timeout(5_000)
    const leaseToken = await roundQuiesceHoldOf(
      core,
      round,
      A,
      signal,
      'exclusive_prove',
      CANONICAL_DIAL,
    )
    assert.ok(leaseToken)
    const held = [...core.roundLeases.get('round-1')!.keys()].sort()
    assert.deepEqual(held, [A, B].sort())
    assert.ok(counters.includes('coding_prove.quiesce.plane_domain_lease'))
    edges.E3 += held.length
    const foreignLease = barrier.openLease({ origin: B, workerId: 'w-foreign' })
    let foreignLanded = false
    const foreign = barrier
      .enterHop({
        origin: B,
        leaseToken: foreignLease,
        workerId: 'w-foreign',
        signal,
        mode: 'EXPLORE_MUTATION',
      })
      .then(async hop => {
        foreignLanded = true
        await recordedHop(log, B, 'POST', 'f1', 'foreign-row')
        hop.release()
        barrier.releaseLease(foreignLease)
      })
    const hop = await barrier.enterHop({
      ...{ origin: A, leaseToken, workerId: 'w0', signal },
      ...{ mode: 'EXCLUSIVE_PROVE', mutating: true },
    })
    const w1 = await recordedHop(log, A, 'POST', 'w1', 'owner-row')
    hop.release()
    const r1 = await recordedHop(log, A, 'GET', 'r1')
    assert.equal(foreignLanded, false)
    assert.deepEqual(r1.rows, ['owner-row'])
    const judged = [w1.ex, r1.ex]
    assertCleanTwin(windowOf(log, judged, judgedQuiesceSpan(judged)))
    releaseRoundQuiesce(core, 'round-1')
    await foreign
    assert.deepEqual(rows, ['owner-row', 'foreign-row'], 'the two origins front one store')
    barrier.dispose()
  })

  it('E4: a foreign write before the last verdict control is counted and rejected; its clean twin holds', async () => {
    rows = []
    const log = new HostFactLog()
    const w1 = await recordedHop(log, A, 'POST', 'w1', 'owner-row')
    const r1 = await recordedHop(log, A, 'GET', 'r1')
    await recordedHop(log, B, 'POST', 'f1', 'foreign-row')
    const c1 = await recordedHop(log, A, 'GET', 'c1')
    const judged = [w1.ex, r1.ex]
    const proof = windowOf(log, [...judged, c1.ex], { judged, verdictControls: [c1.ex] })
    assert.equal(proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof, 'write'), 'foreign_mutations_in_window')
    edges.E4 += proof.foreignMutationsInWindow

    rows = []
    const twin = new HostFactLog()
    const tw = await recordedHop(twin, A, 'POST', 'w1', 'owner-row')
    const tr = await recordedHop(twin, A, 'GET', 'r1')
    const tc = await recordedHop(twin, A, 'GET', 'c1')
    const twinJudged = [tw.ex, tr.ex]
    assertCleanTwin(
      windowOf(twin, [...twinJudged, tc.ex], { judged: twinJudged, verdictControls: [tc.ex] }),
    )
  })
})

describe('M3: worker identity across Rounds 0-2 on the real seam send', () => {
  it('E5: Round 0 explore and Round 1-2 proof hops carry the worker caller on the seam send', async () => {
    const { prove } = resolvePersonas(seamOf(GRANT))
    const personaIds = new Set(prove.map(p => p.id))
    const counters = new Map<string, number>()
    const wired: V9EngineHttpRequest[] = []
    let seq = 0
    const transport = async (wire: V9EngineHttpRequest) => {
      wired.push(wire)
      const bodyText = await loopback(wire.origin, wire.method, wire.path, wire.body ?? '')
      return { exchangeId: `x${++seq}`, status: 200, headers: {}, bodyText }
    }
    const st = createTestSeamBridgeState(
      'host-iso-cutover',
      createTestExecutionSeam({
        storage: realRunStore(after, { runs: ['host-iso-cutover'] }).store,
        v9Transport: transport,
      }),
      counters,
    )
    const { send } = createSeamSend(st, personaIds, () => {}, transport)
    const hop = (persona: string, caller: RuntimeHttpRequest['caller']) =>
      send(persona, {
        method: 'GET',
        url: `${A}/rows`,
        caller,
        round: { kind: 'no_round', reason: 'test' },
      })
    const rt = {
      broker: { send },
      kernel: {
        runExploreScript: async (input: ExploreScriptInput) => {
          await hop('a-user', input.caller)
          return {}
        },
        runProofScript: async (input: ProofScriptInput) => {
          await hop('b-user', input.caller)
          await hop('c-user', input.caller)
          return { confirmed: false }
        },
      },
    } as unknown as MinimalSwarmRuntime
    const worker = withWorkerIdentity(
      rt,
      'w1',
      new AbortController().signal,
      new AbortController().signal,
      {
        refusedWrite: () => {},
      },
    )
    await worker.kernel.runExploreScript!({} as ExploreScriptInput)
    await worker.kernel.runProofScript({} as ProofScriptInput)
    await worker.broker.send('a-user', {
      method: 'GET',
      url: `${B}/rows`,
      round: { kind: 'no_round', reason: 'test' },
    })
    const stamped = wired.filter(
      w => w.caller?.kind === 'swarm_worker' && w.caller.workerId === 'w1',
    )
    assert.deepEqual([wired.length, stamped.length], [4, 4])
    edges.E5 += stamped.length
  })
})

describe('cutover verdict', () => {
  it('every seam edge E1..E5 fired, and clean twins never rejected (0 FP)', () => {
    for (const [edge, count] of Object.entries(edges)) assert.ok(count > 0, `${edge} = ${count}`)
    assert.ok(cleanTwin.evaluated > 0)
    assert.equal(cleanTwin.rejected, 0)
  })
})
