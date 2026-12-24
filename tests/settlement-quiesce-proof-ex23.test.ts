/**
 * C47 W1-S3b Rung-1: every tenancy / secondary-FK / RBAC settlement mints the kernel `OriginQuiesceProof` from the
 * run-wide fact log over the proof window (anchor .. readback, by fact-log `seq`), never from the round transcript alone.
 *  - unit: `proveOriginQuiesceWindow` counts own vs foreign (sibling-worker) mutating hops on the anchor's origin, and
 *    fails closed (`unquiesced: intervening_mutations_not_excluded`) when a window member is unrecorded or forged;
 *  - SE-08: a quiesced live settlement reports `kernel.tenancy.quiesce_proof_verified`;
 *  - ex23 (cross-worker cascade-delete twin): a sibling worker's legitimate workspace reset inside the delete probe's
 *    window rejects both twins (`foreign_mutations_in_window`); quiesced, the vuln twin confirms and the clean twin
 *    stays unconfirmed (0 FP);
 *  - RBAC: the host gate rejects a minted proof with foreign mutations before the RBAC kernel runs.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { BoundKernel } from '../src/server/kernel/index.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  type ProveQuiesceWindow,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ex23CrossWorkerDeleteCascadeTwin } from './fixtures/micro-exercises/ex23-cross-worker-delete-cascade-twin.ts'
import {
  launchExercise,
  type ExerciseMode,
  type LaunchedExercise,
} from './fixtures/micro-exercises/types.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  attestedPersonas,
  bearerArmIdentityStamp,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4100'

function exchange(id: string, method: string, path: string): RecordedProveExchange {
  return {
    exchangeId: id,
    seq: 0,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'org_a_owner',
    actorTenant: 'org_a',
    actorRole: 'owner',
    credentialFingerprint: 'fp-a',
    usedHandles: [],
  }
}

/** A run fact log holding `hops` in order (`[id, method, path, origin?]`). */
function runLog(hops: readonly (readonly [string, string, string, string?])[]): HostFactLog {
  const log = new HostFactLog()
  for (const [exchangeId, method, path, origin = ORIGIN] of hops)
    log.recordExchange({ exchangeId, method, origin, pathAndQuery: path, status: 200 })
  return log
}

const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

const proofOf = (w: ProveQuiesceWindow) => {
  assert.equal(w.kind, 'run_window')
  return w.kind === 'run_window' ? w.proof : null
}

describe('proveOriginQuiesceWindow: run-wide fact-log window (unit)', () => {
  const anchor = exchange('a1', 'POST', '/api/items')
  const probe = exchange('a2', 'DELETE', '/api/items/it-9')
  const readback = exchange('a3', 'GET', '/api/items/it-9')
  const round = [anchor, probe, readback]

  it('no bound run log => single-worker transcript (legacy kernel input)', () => {
    const w = proveOriginQuiesceWindow(
      { kind: 'unbound', reason: 'test' },
      round,
      judgedQuiesceSpan(round),
      {
        inScopeOrigins: new Set(),
        leaseWindowOf: () => ({
          kind: 'hop_lease',
        }),
      },
    )
    assert.deepEqual(w, { kind: 'single_worker_transcript', reason: 'test' })
  })

  it('own hops only => quiesced, epoch span = own mutations, kernel accepts', () => {
    const log = runLog([
      ['s0', 'POST', '/api/x'], // a sibling mutation BEFORE the anchor: advances epochStart only
      ['a1', 'POST', '/api/items'],
      ['s1', 'GET', '/api/workspaces'], // a sibling read inside the window never advances the epoch
      ['a2', 'DELETE', '/api/items/it-9'],
      ['s2', 'POST', '/api/x', 'http://127.0.0.1:4200'], // another origin's lane
      ['a3', 'GET', '/api/items/it-9'],
      ['s3', 'POST', '/api/x'], // after the readback: outside the window
    ])
    const proof = proofOf(
      proveOriginQuiesceWindow(recorded(log), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      }),
    )
    assert.deepEqual(proof, {
      kind: 'broker_origin_quiesced',
      epochStart: 1,
      epochEnd: 3,
      ownMutatingExchanges: 2,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    })
    assert.equal(originQuiesceReject(proof!, 'delete'), null)
  })

  it('a sibling mutation inside [anchor .. readback] => foreign_mutations_in_window', () => {
    const log = runLog([
      ['a1', 'POST', '/api/items'],
      ['a2', 'DELETE', '/api/items/it-9'],
      ['s1', 'POST', '/api/workspaces/ws-a1/reset'],
      ['a3', 'GET', '/api/items/it-9'],
    ])
    const proof = proofOf(
      proveOriginQuiesceWindow(recorded(log), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      }),
    )
    assert.equal(proof?.kind === 'broker_origin_quiesced' && proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof!, 'delete'), 'foreign_mutations_in_window')
  })

  it('an unrecorded or forged window member can not bound the window (fail closed)', () => {
    const log = runLog([
      ['a1', 'POST', '/api/items'],
      ['a2', 'GET', '/api/items/it-9'], // the recorded fact disagrees with the round's DELETE (forged id)
    ])
    for (const members of [round, [anchor, probe], []]) {
      const proof = proofOf(
        proveOriginQuiesceWindow(recorded(log), round, judgedQuiesceSpan(members), {
          inScopeOrigins: new Set(),
          leaseWindowOf: () => ({ kind: 'hop_lease' }),
        }),
      )
      assert.deepEqual(proof, { kind: 'unquiesced', reason: 'intervening_mutations_not_excluded' })
      assert.equal(originQuiesceReject(proof!, 'delete'), 'origin_unquiesced')
    }
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// ex23 end to end: real CodingProveHost, recording transport on ONE run fact log shared with a sibling worker.

const apps: LaunchedExercise[] = []
after(async () => {
  for (const app of apps) await app.close()
})

/** Victim item carries the host canary; an anon same-object delete is denied; the outsider deletes it; owner reads back. */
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

async function settleEx23(mode: ExerciseMode, noisyNeighbor: boolean) {
  const app = await launchExercise(ex23CrossWorkerDeleteCascadeTwin, mode)
  apps.push(app)
  const factLog = new HostFactLog()
  let seq = 0
  const personas: CodingProveHostOptions['personas'] = app.personas.map(p => ({
    id: p.id,
    tenant: p.tenantId,
    role: p.role,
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
    const exchangeId = `ex23:x${++seq}`
    const respHeaders = Object.fromEntries(res.headers.entries())
    factLog.recordExchange({
      exchangeId,
      method,
      url: u.href,
      origin: u.origin,
      pathAndQuery: `${u.pathname}${u.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: text,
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
  const send: CodingProveHostOptions['send'] = async (persona, req) => {
    const out = await wire(persona, req.method.toUpperCase(), req.url, req.body)
    // A sibling worker (same run, same origin) legitimately resets the victim's workspace right after the probe.
    if (noisyNeighbor && req.method.toUpperCase() === 'DELETE')
      await wire('org_a_owner', 'POST', `${app.origin}/api/workspaces/ws-a1/reset`)
    return out
  }
  const counters = new Map<string, number>()
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: `run-ex23-${mode}-${noisyNeighbor ? 'noisy' : 'quiet'}`,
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

describe('ex23 cross-worker cascade-delete twin: settlement origin quiescence (SE-08, 0 FP)', () => {
  it('quiesced: vuln twin confirms and reports kernel.tenancy.quiesce_proof_verified (SE-08)', async () => {
    const { out, counters } = await settleEx23('vuln', false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(
      (counters.get('kernel.tenancy.quiesce_proof_verified') ?? 0) > 0,
      JSON.stringify([...counters]),
    )
  })

  it('quiesced: clean twin stays unconfirmed (0 FP)', async () => {
    const { out, counters } = await settleEx23('clean', false)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.doesNotMatch(String(out.reasonCode), /quiesce|foreign_mutations/)
    assert.ok((counters.get('kernel.tenancy.quiesce_proof_verified') ?? 0) > 0)
  })

  for (const mode of ['clean', 'vuln'] as const) {
    it(`unquiesced: a sibling reset inside the window rejects the ${mode} twin (intervening mutations not excluded)`, async () => {
      const { out, counters } = await settleEx23(mode, true)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(String(out.reasonCode), /foreign_mutations_in_window/, JSON.stringify(out))
      assert.equal(counters.get('kernel.tenancy.quiesce_proof_verified'), undefined)
      assert.ok(
        (counters.get('coding_prove.quiesce.rejected.foreign_mutations_in_window') ?? 0) > 0,
      )
    })
  }
})

describe('RBAC settlement: host quiesce gate (the RBAC kernel takes no proof)', () => {
  it('a minted proof with a foreign mutation in the window rejects before the RBAC kernel', async () => {
    const as = (id: string, persona: string) => ({
      ...exchange(id, 'PATCH', '/api/settings'),
      ...{ actorPersona: persona, actorRole: null, credentialFingerprint: `fp-${persona}` },
    })
    const control = { ...as('r1', 'lead'), roleTag: 'privilegedControl' }
    const probe = { ...as('r2', 'reader'), roleTag: 'probe', seq: 1 }
    const personas = [
      { id: 'lead', tenant: 'org_a', role: 'editor' },
      { id: 'reader', tenant: 'org_a', role: 'viewer' },
    ]
    let kernelRan = false
    let seen: { window: string[]; mode: string } | null = null
    const kernel = {
      evaluateIntraTenantRbac: () => {
        kernelRan = true
        return {
          confirmed: false,
          rejectedBy: 'stub',
          reason: 'stub',
          oracleId: 'intra_tenant_rbac',
        }
      },
    } as unknown as BoundKernel
    const out = await settleProveIntraTenantRbac(
      {
        kernel,
        personas,
        personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
        ensureAnonControl: async () => undefined,
        scriptGuardAnchor: null,
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
        onCounter: () => undefined,
        hostOrder: () => ({ sentOrder: null, doneOrder: null }),
        factLogSeqOf: () => null,
        memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        armIdentityOf: NO_ARM_IDENTITY,
        originQuiesce: (window, mode) => {
          seen = { window: window.map(e => e.exchangeId), mode }
          const proof = {
            kind: 'broker_origin_quiesced',
            ...{ epochStart: 4, epochEnd: 7, ownMutatingExchanges: 2, foreignMutationsInWindow: 1 },
            uncertainEpoch: false,
          } as const
          return { kind: 'run_window', proof }
        },
      },
      [control, probe],
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      undefined,
      [],
    )
    assert.deepEqual(seen, { window: ['r1', 'r2'], mode: 'write' })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'foreign_mutations_in_window')
    assert.equal(kernelRan, false)
  })
})
