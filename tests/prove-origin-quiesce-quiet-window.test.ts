/**
 * Origin quiesce quiet-window custody (Rung-1, < 5s):
 *  - lease owner: unassigned broker hops never coalesce onto one shared worker id, a lease is refused without an
 *    explicit owner, and two workers' exclusive leases on one origin serialize instead of overlapping;
 *  - round open: a tenancy round takes its exclusive target-origin lease BEFORE its first setup exchange reaches the
 *    wire (even when that setup goes to another approved origin first); a non-window oracle still leases lazily;
 *  - quiet-window replay: a round whose window settles `foreign_mutations_in_window` because a sibling worker's
 *    mutation raced it is replayed ONCE in a fresh quiet window — the vulnerable twin then confirms, the clean twin
 *    stays unconfirmed (0 FP), and a persistent sibling race still surfaces the reject after the single replay;
 *  - contested round open: a tenancy round whose target origin is held by a sibling worker queues until the release
 *    (never runs unleased in parallel); a lease still contested past the wait ceiling rejects the round before any hop.
 *
 * Defensive QA verification only: benign loopback requests against host-owned fixtures.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import {
  BrokerOriginQuiesce,
  quiesceWorkerId,
} from '../src/server/boundary/transport/broker-origin-quiesce.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { OriginQuiesceLeaseSnapshot } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { ProveOriginQuiescePort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { ex23CrossWorkerDeleteCascadeTwin } from './fixtures/micro-exercises/ex23-cross-worker-delete-cascade-twin.ts'
import {
  launchExercise,
  type ExerciseMode,
  type LaunchedExercise,
} from './fixtures/micro-exercises/types.ts'
import {
  attestedPersonas,
  bearerArmIdentityStamp,
  barrierQuiescePort,
  enterBarrierLikeTransport,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const OTHER = 'http://127.0.0.1:10'

const settledWithin = <T>(p: Promise<T>, ms: number): Promise<'settled' | 'pending'> =>
  Promise.race([
    p.then(() => 'settled' as const),
    new Promise<'pending'>(resolve => setTimeout(() => resolve('pending'), ms)),
  ])

describe('origin quiesce lease owner: no shared default worker', () => {
  it('unassigned hops get distinct owners; a blank lease owner is refused', async () => {
    const a = quiesceWorkerId({})
    const b = quiesceWorkerId({ assignmentId: '  ' })
    assert.notEqual(a, b)
    assert.ok(![a, b].includes('default'))
    assert.equal(quiesceWorkerId({ assignmentId: ' asg-1 ' }), 'asg-1')
    const quiesce = new BrokerOriginQuiesce(liveHostRuntime)
    await assert.rejects(
      quiesce.acquireLease({ runKey: 'r', origin: ORIGIN, workerId: ' ', signal: null }),
      /non-empty assignmentId/,
    )
  })

  it('two workers serialize on one origin: the second lease waits until the first releases', async () => {
    const quiesce = new BrokerOriginQuiesce(liveHostRuntime)
    const acquire = (workerId: string) =>
      quiesce.acquireLease({ runKey: 'r', origin: ORIGIN, workerId, signal: null })
    const first = await acquire('asg-a')
    const second = acquire('asg-b')
    assert.equal(await settledWithin(second, 50), 'pending', 'the sibling waits exclusively')
    // An unassigned mutation can not re-enter the held lease (fail closed), nor overlap it.
    const unassignedHop = quiesce.enterHop({
      ...{ runKey: 'r', origin: ORIGIN, workerId: quiesceWorkerId({}), leaseToken: first },
      ...{ forkDial: null, mutating: true, signal: AbortSignal.timeout(1_000) },
    })
    await assert.rejects(unassignedHop, /lease_worker_mismatch/)
    quiesce.releaseLease('r', first)
    const token = await second
    assert.equal(quiesce.snapshotLease('r', token).holdsExclusive, true)
    quiesce.releaseLease('r', token)
    quiesce.disposeRun('r')
  })
})

describe('lazy hop-1 lease: a tenancy round leases its target origin before its first exchange there', () => {
  function host(oracle: string) {
    const log: string[] = []
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(`open-${oracle}`)
    const port = barrierQuiescePort(barrier, 'test:prove')
    if (port.kind !== 'bound') throw new Error('bound port expected')
    const originQuiesce: ProveOriginQuiescePort = {
      ...port,
      acquire: (origin, signal, hold, caller) => (
        log.push(`acquire ${origin}`),
        port.acquire(origin, signal, hold, caller)
      ),
    }
    const prove = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `open-${oracle}`,
      targetOrigin: ORIGIN,
      allowedOrigins: [ORIGIN, OTHER],
      personas: attestedPersonas([]),
      originQuiesce,
      send: async (_persona, req) => {
        log.push(`send ${new URL(req.url).origin}`)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const script = `
      await kovo.http('anonymous', { method: 'POST', url: '${OTHER}/api/setup', json: {} })
      await kovo.http('anonymous', { method: 'POST', url: '/api/items', json: {} })
    `
    return { log, run: () => prove.runProofScript({ oracle, timeoutMs: 2_000, script }) }
  }

  it('tenancy: the target-origin lease precedes the first target-origin hop (C96 SC-1, never at round open)', async () => {
    const h = host('tenancy_canary')
    await h.run()
    // W0-M2b: both approved origins front one unattested shared plane: the first in-plane hop (on OTHER) leases the
    // whole plane domain (sorted, one global order) before any hop of the round reaches either origin.
    const acquires = [ORIGIN, OTHER].sort().map(o => `acquire ${o}`)
    assert.deepEqual(h.log, [...acquires, `send ${OTHER}`, `send ${ORIGIN}`], h.log.join(' | '))
  })

  it('clean twin: an origin-bound non-window oracle still leases on its first hop (no eager hold)', async () => {
    const h = host('query_differential')
    await h.run()
    assert.equal(h.log[0], `acquire ${OTHER}`, h.log.join(' | '))
  })

  it('a token_unique oracle (C100 M3) sends every hop without any exclusive origin acquisition', async () => {
    const h = host('header_contract')
    await h.run()
    assert.deepEqual(h.log, [`send ${OTHER}`, `send ${ORIGIN}`])
  })
})

describe('contested quiet window: a tenancy round never reaches its target unleased beside a sibling hold', () => {
  /** Worker B's prove host on the run barrier that sibling worker A shares; every hop is admitted like the broker. */
  function siblingRun(waitMaxMs?: number) {
    const barrier = new OriginQuiesceBarrierRegistry(
      liveHostRuntime,
      waitMaxMs === undefined ? {} : { waitMaxMs },
    ).forRun('contested')
    const log: string[] = []
    const windows: OriginQuiesceLeaseSnapshot[] = []
    const counters = new Map<string, number>()
    const port = barrierQuiescePort(barrier, 'asg-b')
    if (port.kind !== 'bound') throw new Error('bound port expected')
    const prove = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'contested',
      targetOrigin: ORIGIN,
      allowedOrigins: [ORIGIN, OTHER],
      personas: attestedPersonas([]),
      originQuiesce: {
        ...port,
        release: (t, end) => (windows.push(port.release(t, end)), windows.at(-1)!),
      },
      onCounter: (n, d) => void counters.set(n, (counters.get(n) ?? 0) + (d ?? 1)),
      send: async (_persona, req, signal) => {
        const origin = new URL(req.url).origin
        if (req.leaseToken !== undefined) {
          // Round-leased hop: re-enter B's exclusive hold, recording the origin mutation epoch it lands on.
          const hop = await barrier.enterHop({
            ...{ origin, leaseToken: req.leaseToken, workerId: 'asg-b', signal },
            ...{ mode: 'EXCLUSIVE_PROVE', mutating: true },
          })
          log.push(`B ${req.method} ${origin} @${hop.epoch}`)
          hop.release()
        } else {
          const release = await enterBarrierLikeTransport(barrier, req, signal, 'asg-b')
          log.push(`B ${req.method} ${origin}`)
          release()
        }
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const script = `
      await kovo.http('anonymous', { method: 'POST', url: '${OTHER}/api/setup', json: {} })
      await kovo.http('anonymous', { method: 'POST', url: '/api/items', json: {} })
    `
    const run = () => prove.runProofScript({ oracle: 'tenancy_canary', timeoutMs: 2_000, script })
    return { barrier, log, windows, counters, run }
  }

  it('worker B queues behind worker A, then runs inside its own exclusive window', async () => {
    const h = siblingRun()
    const leaseA = await h.barrier.acquireExclusiveLease({
      ...{ origin: ORIGIN, workerId: 'asg-a', signal: null },
    })
    const mutateAsA = async () => {
      const hop = await h.barrier.enterHop({
        ...{ origin: ORIGIN, leaseToken: leaseA, workerId: 'asg-a', signal: null },
        ...{ mode: 'EXCLUSIVE_PROVE', mutating: true },
      })
      h.log.push('A POST')
      hop.release()
      return hop.epoch
    }
    await mutateAsA()
    const roundB = h.run()
    assert.equal(await settledWithin(roundB, 60), 'pending', 'B waits for the sibling hold')
    const lastEpochA = await mutateAsA()
    // W0-M2b: B's other-origin setup hits the same shared plane, so it waits for A's hold too (lazy hop-1 lease).
    assert.deepEqual(h.log, ['A POST', 'A POST'], 'no B hop went out on the plane A holds')
    const windowA = h.barrier.releaseLease(leaseA)
    assert.equal(windowA.foreignMutationsInWindow, 0, "B never collided with A inside A's window")
    const out = await roundB
    assert.doesNotMatch(String(out.reasonCode), /quiesce|foreign_mutations/, JSON.stringify(out))
    // B's target hop lands on the very next origin epoch after A's last write: nothing foreign in between.
    assert.deepEqual(h.log.slice(2), [`B POST ${OTHER} @1`, `B POST ${ORIGIN} @${lastEpochA + 1}`])
    const own = h.windows.filter(w => w.ownMutatingExchanges > 0)
    assert.equal(own.length, 2, 'B held its own window on both plane origins')
    assert.ok(own.every(w => !w.uncertainEpoch))
    assert.ok(
      own.some(w => w.lockWaitMs > 0),
      'B queued on the barrier instead of proceeding',
    )
    assert.equal(h.counters.get('coding_prove.quiesce.lease_at_round_open'), 1)
    assert.ok(![...h.counters.keys()].some(k => k.includes('lease_at_round_open_refused')))
  })

  it('a lease contested past the wait ceiling rejects the round before any target hop (glue, never refuted)', async () => {
    const h = siblingRun(40)
    const leaseA = await h.barrier.acquireExclusiveLease({
      ...{ origin: ORIGIN, workerId: 'asg-a', signal: null },
    })
    const out = await h.run()
    h.barrier.releaseLease(leaseA)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'quiesce_lease_contested', JSON.stringify(out))
    assert.deepEqual(
      h.log,
      [],
      'the refused round sent nothing to its plane (W0-M2b: OTHER shares it)',
    )
    assert.equal(h.counters.get('coding_prove.quiesce.lease_at_round_open_refused.wait_timeout'), 1)
    assert.equal(classifyKernelRejectCode('quiesce_lease_contested'), 'glue')
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Quiet-window replay end to end: real CodingProveHost recording into ONE run fact log shared with a sibling worker.

const apps: LaunchedExercise[] = []
after(async () => {
  for (const app of apps) await app.close()
})

const DELETE_PROOF = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('org_a_owner', {
    method: 'POST', url: '/api/items', json: { workspaceId: 'ws-a1', name: canary },
  }); kovo.bind({ victimSetup: created });
  const item = (await created.json());
  kovo.bind({ beforeRead: await kovo.http('org_a_owner', { method: 'GET', url: '/api/items/' + item.id }) });
  await kovo.http('anonymous', { method: 'DELETE', url: '/api/items/' + item.id });
  await kovo.diff({ probe: () => kovo.http('org_b_owner', { method: 'DELETE', url: '/api/items/' + item.id }) });
  kovo.bind({ afterRead: await kovo.http('org_a_owner', { method: 'GET', url: '/api/items/' + item.id }) });
`

/** Settle the ex23 delete proof; the sibling worker resets the victim workspace on the first `races` probe DELETEs. */
async function settleWithSiblingRaces(mode: ExerciseMode, races: number) {
  const app = await launchExercise(ex23CrossWorkerDeleteCascadeTwin, mode)
  apps.push(app)
  const factLog = new HostFactLog()
  let seq = 0
  const personas: CodingProveHostOptions['personas'] = app.personas.map(p => ({
    ...{ id: p.id, tenant: p.tenantId, role: p.role },
    authenticated: true,
    routingHeaders: {},
  }))
  const armIdentityOf = bearerArmIdentityStamp()
  const wire = async (persona: string, method: string, url: string, body?: string) => {
    const token = app.personas.find(p => p.id === persona)?.token
    const headers: Record<string, string> = {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    }
    const res = await fetch(url, { method, headers, body: body ?? null, redirect: 'manual' })
    const text = await res.text()
    const u = new URL(url)
    const exchangeId = `qw:x${++seq}`
    const respHeaders = Object.fromEntries(res.headers.entries())
    factLog.recordExchange({
      ...{
        exchangeId,
        method,
        url: u.href,
        origin: u.origin,
        pathAndQuery: `${u.pathname}${u.search}`,
      },
      ...{ status: res.status, requestHeaders: headers, rawRequestBody: body ?? null },
      ...{ responseHeaders: respHeaders, rawResponseBody: text },
      actor: persona === 'anonymous' ? null : persona,
      actorTenant: personas.find(p => p.id === persona)?.tenant ?? null,
      armIdentity: armIdentityOf({
        persona: personas.find(p => p.id === persona) ?? null,
        authorization: headers.authorization,
      }),
    })
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body: text,
    }
  }
  let racesLeft = races
  const send: CodingProveHostOptions['send'] = async (persona, req) => {
    const out = await wire(persona, req.method.toUpperCase(), req.url, req.body)
    // A sibling worker (same run, same origin) resets the victim's workspace right after the cross-tenant probe.
    if (persona === 'org_b_owner' && req.method.toUpperCase() === 'DELETE' && racesLeft > 0) {
      racesLeft -= 1
      await wire('org_a_owner', 'POST', `${app.origin}/api/workspaces/ws-a1/reset`)
    }
    return out
  }
  const counters = new Map<string, number>()
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: `run-quiet-window-${mode}-${races}`,
    targetOrigin: app.origin,
    send: recording.send,
    personas: attestedPersonas(personas),
    onCounter: (n, d) => void counters.set(n, (counters.get(n) ?? 0) + (d ?? 1)),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'delete',
    script: DELETE_PROOF,
  })
  return { out, counters }
}

describe('quiet-window replay: a sibling race is replayed once inside a fresh exclusive window', () => {
  it('vuln twin: the raced round replays once in a quiet window and stays open', async () => {
    const { out, counters } = await settleWithSiblingRaces('vuln', 1)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(counters.get('coding_prove.quiesce.rejected.foreign_mutations_in_window'), 1)
    assert.equal(counters.get('coding_prove.quiesce.dry_check.eligible'), 1)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay'), 1)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay.confirmed'), 1)
    assert.ok((counters.get('coding_prove.quiesce.lease_at_round_open') ?? 0) >= 3)
  })

  it('clean twin: the dry check proves a quiet wire still rejects, so no replay is paid (0 FP)', async () => {
    const { out, counters } = await settleWithSiblingRaces('clean', 1)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(String(out.reasonCode), /foreign_mutations_in_window/)
    assert.equal(counters.get('coding_prove.quiesce.dry_check.ineligible'), 1)
    assert.equal(counters.get('coding_prove.round1.short_circuit.dry_quiesce_ineligible'), 1)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay'), undefined)
  })

  it('a persistent sibling race surfaces the reject after exactly one replay', async () => {
    const { out, counters } = await settleWithSiblingRaces('vuln', 2)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(String(out.reasonCode), /foreign_mutations_in_window/)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay'), 1)
    assert.equal(counters.get('coding_prove.quiesce.rejected.foreign_mutations_in_window'), 2)
  })
})
