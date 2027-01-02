/**
 * Rung-1 (<5s) pins for the typed `RolePremiseGap` split of `missing_role_restriction_premise` (c88 W0-A):
 *   - a host pre-kernel slot gap / unresolved citation (`resource_scoped_rbac.*`, `self_role_grant.*` exact stages)
 *     stays an `open` coverage obligation and the settlement counts `coverage.rbac.premise_gap_kept_open`;
 *   - an elevated self-grant writer says nothing about the route's other personas: `open`, `host_unarmed`, never retired;
 *   - the kernel's own settled absence over checked evidence still classifies `not_applicable`;
 *   - a confirmed verdict and every other reason code classify exactly as before.
 */
import { decisiveOn } from './helpers/attested-operation.ts'
import assert from 'node:assert/strict'
import { carriedMarkerForTest } from './helpers/rbac-marker-mint.ts'
import { stubRoundEnvelope } from './helpers/stub-round-envelope.ts'
import { describe, test } from 'node:test'
import {
  classifyProveOutcome,
  PREMISE_GAP_KEPT_OPEN_COUNTER,
  proofSettlementStateOf,
  proveGapKindOf,
  rolePremiseGapKeptOpen,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  RESOURCE_RBAC_KERNEL_EVALUATED,
  settleResourceScopedRbac,
} from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'

const GAP = 'missing_role_restriction_premise'
const gap = (failedStage?: string): ProveOutcomeEvidence => ({
  confirmed: false,
  reasonCode: GAP,
  ...(failedStage === undefined ? {} : { failedStage }),
})

describe('role-premise gap classifier: retryable host gaps stay open', () => {
  test('every resource_scoped_rbac / self_role_grant slot or citation stage is open', () => {
    for (const stage of [
      'resource_scoped_rbac.resource_scope_ambiguous',
      'resource_scoped_rbac.resource_custody_unbound',
      'resource_scoped_rbac.readback_unbound',
      'resource_scoped_rbac.premise_unbound',
      'self_role_grant.premise_unbound',
      'self_role_grant.premise_twin_not_host_minted',
      'self_role_grant.premise_writer_unverified',
      'self_role_grant.premise_whitebox_malformed',
      'self_role_grant.premise_restriction_unresolved',
      'self_role_grant.premise_kind_mismatch',
      'self_role_grant.premise_subject_not_writer',
      'self_role_grant.premise_restriction_not_authority',
    ]) {
      assert.equal(classifyProveOutcome(gap(stage)), 'open', stage)
      assert.equal(rolePremiseGapKeptOpen(gap(stage)), true, stage)
      assert.equal(proveGapKindOf(gap(stage)), 'host_unarmed', stage)
    }
  })

  test('an elevated writer attempt never retires the route for other personas', () => {
    const failedStage = 'self_role_grant.premise_writer_elevated'
    const ev = { confirmed: false, reasonCode: GAP, failedStage }
    assert.equal(classifyProveOutcome(ev), 'open')
    assert.equal(rolePremiseGapKeptOpen(ev), true)
    assert.equal(proveGapKindOf(ev), 'host_unarmed')
    assert.deepEqual(proofSettlementStateOf(ev), { kind: 'host_unarmed', outcome: 'open' })
    const d = proveDispositionOf(
      { oracle: 'intra_tenant_rbac' },
      { ...ev, ...decisiveOn('PATCH /api/me') },
    )
    assert.equal(d.kind, 'host_unarmed')
    assert.equal(settlesOperation(d), false)
  })

  test('a rejected guard-anchor candidate stays open (until W2-A1 retires its producer)', () => {
    assert.equal(classifyProveOutcome(gap('guard_anchor_vacuous_guard')), 'open')
    assert.equal(rolePremiseGapKeptOpen(gap('guard_anchor_vacuous_guard')), true)
  })
})

describe('role-premise gap classifier: settled cells classify cleanly', () => {
  test("the kernel's own checked premise absence is not_applicable", () => {
    const fact = { kind: 'role_premise_gap', probeServed: true, denialWitnessCount: 1 }
    const rejectionFacts = { witness: { kind: 'typed_fact', fact } }
    for (const ev of [
      { ...gap(), rejectionFacts },
      { ...gap(GAP), rejectionFacts },
      { ...gap('kernel_prove'), rejectionFacts },
    ]) {
      assert.equal(classifyProveOutcome(ev), 'not_applicable', String(ev.failedStage))
      assert.equal(rolePremiseGapKeptOpen(ev), false, String(ev.failedStage))
    }
  })

  test('the stage table never reads another reason code or a confirmed verdict', () => {
    const stage = 'resource_scoped_rbac.premise_unbound'
    assert.equal(
      rolePremiseGapKeptOpen({ confirmed: false, reasonCode: 'probe_not_ok', failedStage: stage }),
      false,
    )
    assert.equal(
      classifyProveOutcome({ confirmed: false, reasonCode: 'probe_not_ok', failedStage: stage }),
      'enforced_control',
    )
    const confirmed = { confirmed: true, reasonCode: GAP, failedStage: stage, receiptId: 'rcpt_1' }
    assert.equal(rolePremiseGapKeptOpen(confirmed), false)
    assert.equal(classifyProveOutcome(confirmed), 'confirmed')
  })
})

const ORIGIN = 'http://127.0.0.1:4417'
const TENANT = 'org-a'
const R2 = 'prj_q4Wn8Zr'
const P2 = `/api/projects/${R2}`
const MARK = 'kovo_rb_c88_7d1e5a20'
const CTL = 'kovo_rb_c88_ctl_93b0c6f1'
const DENIED = { error: 'forbidden' }

function ex(
  seq: number,
  id: string,
  actor: string,
  method: string,
  path: string,
  status: number,
  resp: unknown,
  body?: unknown,
  roleTag?: string,
): RecordedProveExchange {
  const anon = actor === 'anonymous'
  const requestBody = body === undefined ? undefined : JSON.stringify(body)
  const headers: Record<string, string> = {
    ...(anon ? {} : { authorization: `Bearer tok-${actor}-c88` }),
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: headers,
    rawRequestBody: requestBody,
    requestHeaders: headers,
    requestBody,
    requestJson: body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(resp),
    responseJson: resp,
    ...(anon ? {} : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' } }),
    actorPersona: actor,
    actorTenant: anon ? null : TENANT,
    actorRole: anon ? null : 'member',
    credentialFingerprint: anon ? null : `fp-${actor}`,
    usedHandles: [],
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}

/** bob owns R2, both org `member`s; alice's write on R2 (no baseline / readback tags = a readback slot gap). */
function scopedWriteRound(opts: { readbackTagged: boolean }): RecordedProveExchange[] {
  const view = (title: string) => ({ id: R2, name: 'Plan', title })
  const rows: [string, string, string, string, number, unknown, unknown?, string?][] = [
    ['b_create', 'bob', 'POST', '/api/projects', 201, { id: R2, name: 'Plan' }, { name: 'Plan' }],
    ['b_read0', 'bob', 'GET', P2, 200, view('draft')],
    ['b_share', 'bob', 'PUT', `${P2}/sharing`, 200, { mode: 'org' }, { mode: 'org' }],
    ['a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, { mode: 'org' }],
    ['b_ctl', 'bob', 'PATCH', P2, 200, view(CTL), { title: CTL }, 'privilegedControl'],
    ['a_me', 'alice', 'GET', '/api/me', 200, { id: 'usr_a1', handle: 'alice' }],
    ['anon', 'anonymous', 'PATCH', P2, 401, { error: 'unauthenticated' }, { title: MARK }],
    [
      'b_base',
      'bob',
      'GET',
      P2,
      200,
      view(CTL),
      undefined,
      opts.readbackTagged ? 'beforeRead' : undefined,
    ],
    ['probe', 'alice', 'PATCH', P2, 200, view(MARK), { title: MARK }, 'probe'],
    [
      'b_rb',
      'bob',
      'GET',
      P2,
      200,
      view(MARK),
      undefined,
      opts.readbackTagged ? 'afterRead' : undefined,
    ],
  ]
  return rows.map(([id, actor, method, path, status, resp, body, tag], i) =>
    ex(i + 1, id, actor, method, path, status, resp, body, tag),
  )
}

function settle(xs: RecordedProveExchange[]) {
  const counters: string[] = []
  const tag = (t: string) => xs.find(e => e.roleTag === t)
  const out = settleResourceScopedRbac({
    kernel: createProveHostKernel(),
    exchanges: xs,
    probe: tag('probe')!,
    privControl: tag('privilegedControl'),
    beforeRead: tag('beforeRead'),
    afterRead: tag('afterRead'),
    mutationMarker: carriedMarkerForTest(MARK),
    tenantGlobalWitnesses: [],
    selfTokensOf: p => [p],
    quiesce: () => ({
      kind: 'run_window',
      proof: {
        kind: 'broker_origin_quiesced',
        epochStart: 0,
        epochEnd: 1,
        ownMutatingExchanges: 1,
        foreignMutationsInWindow: 0,
        uncertainEpoch: false,
      },
    }),
    priorRunGrantEpochs: [],
    envelope: stubRoundEnvelope(xs),
    onCounter: n => void counters.push(n),
  })
  return { out, counters }
}

describe('resource_scoped_rbac settlement: a premise slot gap is kept open and counted', () => {
  test('an untagged readback is a retryable slot gap: open, counted, kernel never evaluated', () => {
    const { out, counters } = settle(scopedWriteRound({ readbackTagged: false }))
    assert.equal(out.kind, 'settled')
    if (out.kind !== 'settled') return
    assert.equal(out.result.reasonCode, GAP)
    assert.equal(out.result.failedStage, 'resource_scoped_rbac.readback_unbound')
    assert.equal(classifyProveOutcome(out.result), 'open')
    assert.ok(counters.filter(c => c === PREMISE_GAP_KEPT_OPEN_COUNTER).length > 0)
    assert.ok(!counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED))
  })

  test('an unbound restriction premise is open and counted; an anon-denial slot gap is neither', () => {
    const tagged = settle(scopedWriteRound({ readbackTagged: true }))
    assert.equal(
      tagged.out.kind === 'settled' && tagged.out.result.failedStage,
      'resource_scoped_rbac.premise_unbound',
    )
    assert.equal(tagged.out.kind === 'settled' && classifyProveOutcome(tagged.out.result), 'open')
    assert.ok(tagged.counters.includes(PREMISE_GAP_KEPT_OPEN_COUNTER))
    const noAnon = settle(
      scopedWriteRound({ readbackTagged: true }).filter(e => e.exchangeId !== 'anon'),
    )
    assert.equal(noAnon.out.kind, 'settled')
    if (noAnon.out.kind !== 'settled') return
    assert.equal(noAnon.out.result.reasonCode, 'anon_denial_unbound')
    assert.equal(rolePremiseGapKeptOpen(noAnon.out.result), false)
    assert.ok(!noAnon.counters.includes(PREMISE_GAP_KEPT_OPEN_COUNTER))
  })
})
