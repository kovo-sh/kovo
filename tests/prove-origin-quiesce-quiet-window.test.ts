/**
 * Origin quiesce quiet-window custody (Rung-1, < 5s):
 *  - lease owner: unassigned broker hops never coalesce onto one shared worker id, a lease is refused without an
 *    explicit owner, and two workers' exclusive leases on one origin serialize instead of overlapping;
 *  - round open: a tenancy round takes its exclusive target-origin lease BEFORE its first setup exchange reaches the
 *    wire (even when that setup goes to another approved origin first); a non-window oracle still leases lazily;
 *  - quiet-window replay: a round whose window settles `foreign_mutations_in_window` because a sibling worker's
 *    mutation raced it is replayed ONCE in a fresh quiet window — the vulnerable twin then confirms, the clean twin
 *    stays unconfirmed (0 FP), and a persistent sibling race still surfaces the reject after the single replay.
 *
 * Defensive QA verification only: benign loopback requests against host-owned fixtures.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import {
  BrokerOriginQuiesce,
  quiesceWorkerId,
} from '../src/server/boundary/transport/broker-origin-quiesce.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ProveOriginQuiescePort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { ex23CrossWorkerDeleteCascadeTwin } from './fixtures/micro-exercises/ex23-cross-worker-delete-cascade-twin.ts'
import {
  launchExercise,
  type ExerciseMode,
  type LaunchedExercise,
} from './fixtures/micro-exercises/types.ts'
import { barrierQuiescePort, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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
    const quiesce = new BrokerOriginQuiesce()
    await assert.rejects(
      quiesce.acquireLease({ runKey: 'r', origin: ORIGIN, workerId: ' ', signal: null }),
      /non-empty assignmentId/,
    )
  })

  it('two workers serialize on one origin: the second lease waits until the first releases', async () => {
    const quiesce = new BrokerOriginQuiesce()
    const acquire = (workerId: string) =>
      quiesce.acquireLease({ runKey: 'r', origin: ORIGIN, workerId, signal: null })
    const first = await acquire('asg-a')
    const second = acquire('asg-b')
    assert.equal(await settledWithin(second, 50), 'pending', 'the sibling waits exclusively')
    // An unassigned mutation can not re-enter the held lease (fail closed), nor overlap it.
    const unassignedHop = quiesce.enterHop({
      ...{ runKey: 'r', origin: ORIGIN, workerId: quiesceWorkerId({}), leaseToken: first },
      ...{ mutating: true, signal: AbortSignal.timeout(1_000) },
    })
    await assert.rejects(unassignedHop, /lease_worker_mismatch/)
    quiesce.releaseLease('r', first)
    const token = await second
    assert.equal(quiesce.snapshotLease('r', token).holdsExclusive, true)
    quiesce.releaseLease('r', token)
    quiesce.disposeRun('r')
  })
})

describe('round open: a tenancy round leases its target origin before any setup exchange', () => {
  function host(oracle: string) {
    const log: string[] = []
    const barrier = new OriginQuiesceBarrierRegistry().forRun(`open-${oracle}`)
    const port = barrierQuiescePort(barrier, 'test:prove')
    if (port.kind !== 'bound') throw new Error('bound port expected')
    const originQuiesce: ProveOriginQuiescePort = {
      ...port,
      acquire: (origin, signal) => (log.push(`acquire ${origin}`), port.acquire(origin, signal)),
    }
    const prove = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `open-${oracle}`,
      targetOrigin: ORIGIN,
      allowedOrigins: [ORIGIN, OTHER],
      personas: [],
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

  it('tenancy: the target-origin lease precedes the first (other-origin) setup hop', async () => {
    const h = host('tenancy_canary')
    await h.run()
    assert.equal(h.log[0], `acquire ${ORIGIN}`, h.log.join(' | '))
    assert.ok(h.log.includes(`send ${OTHER}`), h.log.join(' | '))
  })

  it('clean twin: a non-window oracle still leases on its first hop (no eager hold)', async () => {
    const h = host('header_contract')
    await h.run()
    assert.equal(h.log[0], `acquire ${OTHER}`, h.log.join(' | '))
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
    method: 'POST', url: '/api/items', json: { workspaceId: 'ws-a1', name: canary }, role: 'victimSetup',
  });
  const item = created.json();
  await kovo.http('org_a_owner', { method: 'GET', url: '/api/items/' + item.id, role: 'beforeRead' });
  await kovo.http('anonymous', { method: 'DELETE', url: '/api/items/' + item.id, role: 'anon' });
  await kovo.http('org_b_owner', { method: 'DELETE', url: '/api/items/' + item.id, role: 'probe' });
  await kovo.http('org_a_owner', { method: 'GET', url: '/api/items/' + item.id, role: 'afterRead' });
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
  }))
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
    personas,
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
  it('vuln twin: the raced round replays once in a quiet window and confirms', async () => {
    const { out, counters } = await settleWithSiblingRaces('vuln', 1)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(counters.get('coding_prove.quiesce.rejected.foreign_mutations_in_window'), 1)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay'), 1)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay.confirmed'), 1)
    assert.ok((counters.get('coding_prove.quiesce.lease_at_round_open') ?? 0) >= 3)
  })

  it('clean twin: the replayed round stays unconfirmed (0 FP)', async () => {
    const { out, counters } = await settleWithSiblingRaces('clean', 1)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.doesNotMatch(String(out.reasonCode), /foreign_mutations/)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay'), 1)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay.rejected'), 1)
  })

  it('a persistent sibling race surfaces the reject after exactly one replay', async () => {
    const { out, counters } = await settleWithSiblingRaces('vuln', 2)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(String(out.reasonCode), /foreign_mutations_in_window/)
    assert.equal(counters.get('coding_prove.quiesce.quiet_window_replay'), 1)
    assert.equal(counters.get('coding_prove.quiesce.rejected.foreign_mutations_in_window'), 2)
  })
})
