/**
 * Rung-1 (<5s) guards for two outcomes that used to retire an unproved operation:
 *   a) an RBAC probe the target never served (`500` / `429`), or a role-premise miss with no premise facts attached,
 *      stays `open`; only a served probe judged over >= 1 checked denial witness settles `not_applicable`;
 *   b) a kernel-confirmed proof the host cannot persist carries a closed `HostReceiptRefusalCode`, classified
 *      `host_unarmed` (never `kernel_open` or `not_applicable`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyProveOutcome,
  proveGapKindOf,
  REASON_CLASS,
  rolePremiseGapKeptOpen,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostReceiptRefusalCode } from '../src/server/core/ports/reject-reason-codes.ts'
import { hostReceiptIdentity } from '../src/server/engine/coding-swarm/seam-receipt-identity.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import {
  boundRoleWitnessTestPort,
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
} from './helpers/prove-host-test-ports.ts'

const GAP = 'missing_role_restriction_premise'
const ORIGIN = 'http://app-a.test'
const PERSONAS = [
  { id: 'lead', tenant: 'tenant-a', role: 'owner' },
  { id: 'reader', tenant: 'tenant-a', role: 'viewer' },
]

const hop = (
  exchangeId: string,
  seq: number,
  persona: string,
  status: number,
  roleTag?: string,
): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path: '/settings/7',
  pathAndQuery: '/settings/7',
  query: {},
  rawRequestUrl: '/settings/7',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status === 200 ? '{"id":7}' : '{"error":"unavailable"}',
  responseJson: status === 200 ? { id: 7 } : { error: 'unavailable' },
  actorPersona: persona,
  actorTenant: 'tenant-a',
  actorRole: PERSONAS.find(p => p.id === persona)?.role ?? null,
  credentialFingerprint: `fp-${persona}`,
  usedHandles: [],
  ...(roleTag === undefined ? {} : { roleTag }),
})

/** The real RBAC settlement over the real kernel: the lead is served, the reader's probe is answered `status`. */
const settleProbe = (status: number) =>
  settleProveIntraTenantRbac(
    {
      kernel: createKernel(),
      personas: PERSONAS,
      personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: boundRoleWitnessTestPort(() => []),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: () => {},
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    [hop('control', 1, 'lead', 200), hop('probe', 2, 'reader', status, 'probe')],
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    undefined,
    [],
  )

const missWith = (fact: unknown): ProveOutcomeEvidence => {
  const witness = { kind: 'typed_fact', fact }
  return { confirmed: false, reasonCode: GAP, failedStage: GAP, rejectionFacts: { witness } }
}

describe('a role-premise miss settles only over a served probe and checked evidence', () => {
  for (const status of [500, 429]) {
    test(`a probe answered ${status} attaches probeServed=false and stays open`, async () => {
      const out = await settleProbe(status)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, GAP)
      const gap = out.facts?.kind === 'role_premise_gap' ? out.facts : null
      assert.equal(gap?.probeServed, false, JSON.stringify(out))
      assert.deepEqual([gap?.peerPivot, gap?.crossTenantPivot], [null, null])
      assert.equal(out.intentReview, undefined, 'an unserved probe is no observed allow')
      // Even beside checked denial witnesses, an unserved probe never retires the operation.
      for (const fact of [gap, { ...gap, denialWitnessCount: 2 }]) {
        assert.equal(classifyProveOutcome(missWith(fact)), 'open')
        assert.equal(rolePremiseGapKeptOpen(missWith(fact)), true)
      }
    })
  }

  test('a served probe attaches probeServed=true and keeps its intent-review cell', async () => {
    const out = await settleProbe(200)
    assert.equal(out.confirmed, false, 'the kernel never infers a premise (0 FP)')
    const gap = out.facts?.kind === 'role_premise_gap' ? out.facts : null
    assert.equal(gap?.probeServed, true, JSON.stringify(out))
    assert.notEqual(out.intentReview, undefined)
    assert.equal(classifyProveOutcome(missWith(gap)), 'open', 'zero denial witnesses')
    const checked = missWith({ ...gap, denialWitnessCount: 1 })
    assert.equal(classifyProveOutcome(checked), 'not_applicable')
    assert.equal(rolePremiseGapKeptOpen(checked), false)
  })

  test('a miss with no premise facts attached stays open', () => {
    const bare: ProveOutcomeEvidence = { confirmed: false, reasonCode: GAP }
    const noWitness = { ...bare, rejectionFacts: { witness: null } }
    for (const ev of [bare, noWitness, missWith(null), missWith({ kind: 'grant_veto' })]) {
      assert.equal(classifyProveOutcome(ev), 'open')
      assert.equal(rolePremiseGapKeptOpen(ev), true)
    }
  })

  test('an unreadable witness count stays open', () => {
    const fact = { kind: 'role_premise_gap', probeServed: true, denialWitnessCount: 'two' }
    assert.equal(classifyProveOutcome(missWith(fact)), 'open')
  })
})

const REFUSALS = Object.keys({
  host_receipt_sink_unbound: true,
  host_receipt_target_unrecorded: true,
  oracle_not_settled_identity: true,
  finding_sink_persist_failed: true,
} satisfies Record<HostReceiptRefusalCode, true>) as HostReceiptRefusalCode[]

describe('a confirmed proof the host cannot persist is a host fault', () => {
  const sinkReject = (reasonCode: string): ProveOutcomeEvidence => ({
    confirmed: false,
    failedStage: 'finding_sink_settlement',
    reasonCode,
  })
  const confirmed = (oracle: string, round2: Record<string, unknown> = {}): ProofScriptOutcome => ({
    confirmed: true,
    oracle,
    round: 2,
    receipt: { round1: {}, round2 },
  })
  const noHostRoute = (): boolean => false

  test('every HostReceiptRefusalCode is host_unarmed and leaves the operation open', () => {
    assert.equal(REFUSALS.length, 4)
    for (const code of REFUSALS) {
      assert.equal(REASON_CLASS[code], 'host_unarmed', code)
      assert.equal(classifyProveOutcome(sinkReject(code)), 'open', code)
      assert.equal(proveGapKindOf(sinkReject(code)), 'host_unarmed', code)
    }
  })

  test('a kernel reject is still kernel_open and an unroutable oracle still not_applicable', () => {
    const judged = { confirmed: false, reasonCode: 'terminal_oracle_rejected' }
    assert.equal(proveGapKindOf(judged), 'kernel_open')
    const unroutable = { confirmed: false, reasonCode: 'oracle_not_routable' }
    assert.equal(classifyProveOutcome(unroutable), 'not_applicable')
  })

  test('a confirmation no route resolves is oracle_not_settled_identity, never oracle_not_routable', () => {
    const settledElsewhere = { witness: { kind: 'settled', oracle: 'made_up_oracle' } }
    for (const [declared, outcome] of [
      ['made_up_oracle', confirmed('made_up_oracle')],
      ['universal', confirmed('universal', settledElsewhere)],
      ['universal', confirmed('universal')],
    ] as const) {
      const identity = hostReceiptIdentity(noHostRoute, declared, outcome)
      assert.deepEqual(identity, { kind: 'refused', reasonCode: 'oracle_not_settled_identity' })
      assert.equal(identity.kind === 'refused' && REASON_CLASS[identity.reasonCode], 'host_unarmed')
    }
  })

  test('a routed or host-settled confirmation keeps its persisted identity', () => {
    assert.deepEqual(
      hostReceiptIdentity(noHostRoute, 'path_traversal', confirmed('path_traversal')),
      { kind: 'settled', oracle: 'file_boundary', vulnClass: 'path_traversal' },
    )
    assert.deepEqual(
      hostReceiptIdentity(o => o === 'host_family', 'host_family', confirmed('host_family')),
      { kind: 'settled', oracle: 'host_family', vulnClass: 'host_family' },
    )
  })
})
