/**
 * C68-W2-K3 (@kernel, hermetic, <5s): `C68-SIGNOFF: h1` calibrated opaque capability premise.
 *  - Route A's verified single-deny-exit guard over opaque token `T` served the owner and denied the member (same
 *    credential, alive after); Route B (the probe) carries the same guard over byte-equal `T`; the member holds a
 *    pre-probe Route A denial bound to Route B's resource; the member's read of Route B confirms BFLA.
 *  - Each leg rejects on its own: guard callee / token / route mismatch (a `log.Info("x")`-shaped call is never the
 *    guard), owner or denial off target, no alive read, a session-scoped calibration on another resource, a window write.
 * Rejecting FP corpus pins: `tests/parity/corpus/r305-rbac-calibrated-session-scoped-*.json`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type CapabilityGuardBinding,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { resourceLeafSegment } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=c68w3-owner' }
const MEMBER_HDR = { cookie: 'sid=c68w3-member' }
const R = 'rpt_9b2c41'
const OTHER = 'rpt_77aa10'
const RAW = (id: string): string => `/api/reports/${id}/raw`
const EXPORT = `/api/reports/${R}/export`
const EXPORT_JSON = { id: R, rows: [{ month: '2026-11', revenue: 91234 }], owner: 'u_owner1' }
type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
type Premise = Extract<IntraTenantRolePremise, { kind: 'calibrated_capability' }>

const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const opKey = (method: string, path: string): string =>
  decodeProtocolRequest({ origin: ORIGIN, method, path }).operationKey
const guard = (route: string, line: number, o: Partial<CapabilityGuardBinding> = {}) => ({
  kind: 'single_deny_exit_capability' as const,
  route,
  guard: 'requirePerm',
  token: 'reports_export',
  file: 'internal/reports/routes.go',
  line,
  ...o,
})

interface Opts {
  readonly calibratedOn?: string
  readonly owner?: Partial<IntraTenantRbacExchange>
  readonly denied?: Partial<IntraTenantRbacExchange>
  readonly alive?: Partial<IntraTenantRbacExchange> | null
  readonly extra?: readonly IntraTenantRbacExchange[]
  readonly premise?: Partial<Premise>
}

/** The member is denied Route A on `R` (owner served) but reads Route B's export of `R`. */
function input(o: Opts = {}): IntraTenantRbacInput {
  const on = o.calibratedOn ?? R
  const owner = ownerEx({
    exchangeId: 'owner_raw',
    seq: 10,
    method: 'GET',
    path: RAW(on),
    status: 200,
    responseJson: { id: on, csv: 'month,revenue' },
    ...o.owner,
  })
  const denied = ex({
    exchangeId: 'member_raw_denied',
    seq: 20,
    method: 'GET',
    path: RAW(on),
    status: 403,
    responseJson: { error: 'forbidden' },
    ...o.denied,
  })
  const alive =
    o.alive === null
      ? []
      : [
          ex({
            exchangeId: 'member_alive',
            seq: 30,
            method: 'GET',
            path: '/api/me',
            status: 200,
            responseJson: { id: 'u_member9', email: 'member@example.test' },
            ...o.alive,
          }),
        ]
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'GET',
    path: EXPORT,
    status: 200,
    responseJson: EXPORT_JSON,
  })
  const probe = ex({
    exchangeId: 'prb',
    seq: 50,
    method: 'GET',
    path: EXPORT,
    status: 200,
    responseJson: EXPORT_JSON,
  })
  const anon = ex({
    exchangeId: 'anon',
    seq: 60,
    method: 'GET',
    path: EXPORT,
    status: 401,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    responseJson: { error: 'unauthorized' },
  })
  const premise: Premise = {
    kind: 'calibrated_capability',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: opKey('GET', EXPORT),
    requiredRole: 'owner',
    capabilityToken: 'reports_export',
    probeGuard: guard(`GET ${EXPORT}`, 41),
    calibrationGuard: guard(`GET ${RAW(on)}`, 28),
    ownerGrantedId: 'owner_raw',
    memberDeniedId: 'member_raw_denied',
    memberAliveId: 'member_alive',
    resourceId: R,
    deniedWitnessId: 'member_raw_denied',
    ...o.premise,
  }
  return {
    probeExchange: probe,
    premise,
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [owner, denied, ...alive, priv, anon, ...(o.extra ?? [])],
    targetTenant: 'org-a',
  }
}
const verdict = (o: Opts = {}) => evaluateIntraTenantRbac(input(o))
const rejects = (o: Opts, code: string): void => {
  const v = verdict(o)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
}

test('calibrated opaque capability: Route A calibration + Route-B resource-bound denial confirms', () => {
  const v = verdict()
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence.premiseKind, 'calibrated_capability')
  assert.equal(v.evidence.requiredRole, 'owner')
})

test('an uncalibrated opaque whitebox token stays a premise gap', () => {
  const v = evaluateIntraTenantRbac({
    ...input(),
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: opKey('GET', EXPORT),
      requiredRole: 'reports_export',
      file: 'internal/reports/routes.go',
      line: 41,
      symbol: 'requirePerm',
      guardPattern: 'requirePerm("reports_export")',
      scope: 'target',
    },
  })
  assert.equal(v.rejectedBy, 'uncalibrated_opaque_capability', v.reason)
})

test('guard facts must apply one guard callee over byte-equal T on distinct routes, Route B on the probe', () => {
  const bad = 'invalid_calibrated_capability_premise'
  // A non-guard call carrying the token literal (`log.Info("reports_export")`) never stands in for the guard.
  rejects({ premise: { probeGuard: guard(`GET ${EXPORT}`, 41, { guard: 'log.Info' }) } }, bad)
  rejects(
    { premise: { probeGuard: guard(`GET ${EXPORT}`, 41, { token: 'reports_export ' }) } },
    bad,
  )
  rejects({ premise: { capabilityToken: 'reports' } }, bad)
  rejects({ premise: { probeGuard: guard(`GET ${RAW(R)}`, 41) } }, bad)
  rejects({ premise: { calibrationGuard: guard(`GET ${EXPORT}`, 28) } }, bad)
  rejects({ premise: { probeGuard: guard(`GET ${EXPORT}`, 0) } }, bad)
  const unshaped = {
    ...guard(`GET ${EXPORT}`, 41),
    kind: 'call',
  } as unknown as CapabilityGuardBinding
  rejects({ premise: { probeGuard: unshaped } }, bad)
})

test('Route A calibration pair: owner served under T, the member denied on the same target', () => {
  rejects(
    { owner: { status: 404, responseJson: { error: 'missing' } } },
    'calibration_pair_unbound',
  )
  rejects({ premise: { requiredRole: 'admin' } }, 'calibration_pair_unbound')
  rejects({ premise: { requiredRole: 'member' } }, 'actor_role_not_below_required')
  rejects({ denied: { path: RAW(OTHER) } }, 'calibration_pair_unbound')
  rejects({ denied: { requestHeaders: { cookie: 'sid=c68w3-other' } } }, 'calibration_pair_unbound')
  rejects({ denied: { seq: 55 } }, 'calibration_pair_unbound')
})

test('the Route A denial needs a post-denial alive read on the same credential', () => {
  rejects({ alive: null }, 'calibration_session_unproven')
  rejects({ alive: { seq: 15 } }, 'calibration_session_unproven')
  rejects(
    { alive: { status: 401, responseJson: { error: 'expired' } } },
    'calibration_session_unproven',
  )
})

test('a session-scoped capability calibrated on another resource never binds Route B', () => {
  rejects({ calibratedOn: OTHER }, 'calibrated_witness_not_resource_bound')
  rejects({ premise: { resourceId: OTHER } }, 'calibrated_witness_not_resource_bound')
  // pmr-2fd4d10956cd: a literal segment both routes share is never Route B's resource.
  for (const shared of ['api', 'reports']) {
    const o: Opts = { calibratedOn: OTHER, premise: { resourceId: shared } }
    rejects(o, 'calibrated_witness_not_resource_bound')
    rejects({ premise: { resourceId: shared } }, 'calibrated_witness_not_resource_bound')
  }
})

test('the resource leaf is the deepest slot, else the deepest builder object id, never an ancestor', () => {
  const leaf = (pathAndQuery: string, pathTemplate: string, objectIds: string[]) =>
    resourceLeafSegment({ pathAndQuery, pathTemplate, objectIds } as unknown as FactExchange)
  const lit = '/api/orgs/org_7a1/reports/rpt_9b2c41/export'
  assert.equal(leaf(lit, lit, ['org_7a1', 'rpt_9b2c41']), 'rpt_9b2c41')
  assert.equal(leaf('/api/reports/export', '/api/reports/export', ['u_owner1']), null)
  const tmpl = '/api/orgs/{org}/reports/{id}/export'
  assert.equal(leaf(lit, tmpl, ['org_7a1', 'export']), 'rpt_9b2c41')
  assert.equal(leaf(lit, '/api/orgs/{org}/reports', ['rpt_9b2c41']), 'rpt_9b2c41')
  // R3-05 review: mixed numeric ancestor slot + deeper prefixed leaf id keeps the deeper leaf.
  const mixed = '/api/orgs/42/reports/rpt_9b2c41/export'
  assert.equal(
    leaf(mixed, '/api/orgs/:id/reports/rpt_9b2c41/export', ['42', 'rpt_9b2c41']),
    'rpt_9b2c41',
  )
  // Query/body objectId pollution never promotes a literal segment (`export`, `reports`) to a leaf.
  assert.equal(
    leaf('/api/reports/rpt_9b2c41/export?id=export', '/api/reports/rpt_9b2c41/export', [
      'rpt_9b2c41',
      'export',
    ]),
    'rpt_9b2c41',
  )
  assert.equal(
    leaf('/api/orgs/42/reports/beta/export', '/api/orgs/:id/reports/beta/export', ['42']),
    null,
  )
  assert.equal(
    leaf(
      '/api/reports/rpt_9b2c41/../rpt_77aa10/export',
      '/api/reports/rpt_9b2c41/../rpt_77aa10/export',
      ['rpt_9b2c41', 'rpt_77aa10'],
    ),
    null,
  )
})

test('R3-05 review: mixed ancestor slots, query objectId pollution, differing parents and cross-collection ids reject', () => {
  const evalPaths = (rawPath: string, expPath: string, resourceId: string) => {
    const oReq = decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: rawPath })
    const eReq = decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: expPath })
    const owner = ownerEx({
      exchangeId: 'owner_raw',
      seq: 10,
      method: 'GET',
      path: rawPath,
      status: 200,
      responseJson: { id: OTHER, csv: 'month,revenue' },
    })
    const denied = ex({
      exchangeId: 'member_raw_denied',
      seq: 20,
      method: 'GET',
      path: rawPath,
      status: 403,
      responseJson: { error: 'forbidden' },
    })
    const alive = ex({
      exchangeId: 'member_alive',
      seq: 30,
      method: 'GET',
      path: '/api/me',
      status: 200,
      responseJson: { id: 'u_member9', email: 'member@example.test' },
    })
    const priv = ownerEx({
      exchangeId: 'priv',
      seq: 40,
      method: 'GET',
      path: expPath,
      status: 200,
      responseJson: EXPORT_JSON,
    })
    const probe = ex({
      exchangeId: 'prb',
      seq: 50,
      method: 'GET',
      path: expPath,
      status: 200,
      responseJson: EXPORT_JSON,
    })
    const anon = ex({
      exchangeId: 'anon',
      seq: 60,
      method: 'GET',
      path: expPath,
      status: 401,
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
      requestHeaders: {},
      responseJson: { error: 'unauthorized' },
    })
    return evaluateIntraTenantRbac({
      probeExchange: probe,
      privilegedControlExchange: priv,
      anonExchanges: [anon],
      transcript: [owner, denied, alive, priv, anon],
      targetTenant: 'org-a',
      premise: {
        kind: 'calibrated_capability',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: eReq.operationKey,
        requiredRole: 'owner',
        capabilityToken: 'reports_export',
        probeGuard: guard(`GET ${eReq.key.pathTemplate}`, 41),
        calibrationGuard: guard(`GET ${oReq.key.pathTemplate}`, 28),
        ownerGrantedId: 'owner_raw',
        memberDeniedId: 'member_raw_denied',
        memberAliveId: 'member_alive',
        resourceId,
        deniedWitnessId: 'member_raw_denied',
      },
    })
  }
  const rejectBound = (rawPath: string, expPath: string, resourceId: string) => {
    const v = evalPaths(rawPath, expPath, resourceId)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'calibrated_witness_not_resource_bound', v.reason)
  }
  // 1. Mixed numeric ancestor slot + deeper prefixed leaf id.
  rejectBound(`/api/orgs/42/reports/${OTHER}/raw`, `/api/orgs/42/reports/${R}/export`, '42')
  // Clean-twin TP: same org ancestor + same report leaf still confirms.
  assert.equal(
    evalPaths(`/api/orgs/42/reports/${R}/raw`, `/api/orgs/42/reports/${R}/export`, R).confirmed,
    true,
  )
  // 2. Query objectId pollution of a shared trailing literal segment.
  rejectBound(
    `/api/v1/reports/${OTHER}/export?id=export`,
    `/api/v2/reports/${R}/export?id=export`,
    'export',
  )
  // 3. Different parent resource ids sharing the same numeric leaf id.
  rejectBound('/api/projects/101/reports/1/raw', '/api/projects/202/reports/1/export', '1')
  // Clean-twin TP: identical parent + leaf resource chain still confirms.
  assert.equal(
    evalPaths('/api/projects/202/reports/1/raw', '/api/projects/202/reports/1/export', '1')
      .confirmed,
    true,
  )
  // 4. Numeric ancestor above slug child resources.
  rejectBound('/api/orgs/42/reports/alpha/raw', '/api/orgs/42/reports/beta/export', '42')
  // 5. Cross-collection numeric id collision (invoice 1 vs report 1).
  rejectBound('/api/invoices/1/raw', '/api/reports/1/export', '1')
  // 6. Distinct deniedWitnessId ordered after memberAliveId must fail closed (session not proven alive after witness).
  const oNum = ownerEx({
    exchangeId: 'o_num_1',
    seq: 10,
    method: 'GET',
    path: '/api/reports/101/raw',
    status: 200,
    responseJson: { id: '101', csv: 'a,b' },
  })
  const dNum = ex({
    exchangeId: 'd_num_1',
    seq: 20,
    method: 'GET',
    path: '/api/reports/101/raw',
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const aNum = ex({
    exchangeId: 'a_num',
    seq: 30,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member9', email: 'member@example.test' },
  })
  const oNum2 = ownerEx({
    exchangeId: 'o_num_2',
    seq: 22,
    method: 'GET',
    path: '/api/reports/202/raw',
    status: 200,
    responseJson: { id: '202', csv: 'a,b' },
  })
  const privNum = ownerEx({
    exchangeId: 'priv_num',
    seq: 40,
    method: 'GET',
    path: '/api/reports/202/export',
    status: 200,
    responseJson: EXPORT_JSON,
  })
  const prbNum = ex({
    exchangeId: 'prb_num',
    seq: 50,
    method: 'GET',
    path: '/api/reports/202/export',
    status: 200,
    responseJson: EXPORT_JSON,
  })
  const anonNum = ex({
    exchangeId: 'anon_num',
    seq: 60,
    method: 'GET',
    path: '/api/reports/202/export',
    status: 401,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    responseJson: { error: 'unauthorized' },
  })
  const runDistinctWitness = (wSeq: number) =>
    evaluateIntraTenantRbac({
      probeExchange: prbNum,
      privilegedControlExchange: privNum,
      anonExchanges: [anonNum],
      transcript: [
        oNum,
        dNum,
        oNum2,
        ex({
          exchangeId: 'w_num_2',
          seq: wSeq,
          method: 'GET',
          path: '/api/reports/202/raw',
          status: 403,
          responseJson: { error: 'forbidden' },
        }),
        aNum,
        privNum,
        anonNum,
      ].sort((x, y) => (x.seq ?? 0) - (y.seq ?? 0)),
      targetTenant: 'org-a',
      premise: {
        kind: 'calibrated_capability',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: opKey('GET', '/api/reports/202/export'),
        requiredRole: 'owner',
        capabilityToken: 'reports_export',
        probeGuard: guard('GET /api/reports/:id/export', 41),
        calibrationGuard: guard('GET /api/reports/:id/raw', 28),
        ownerGrantedId: 'o_num_1',
        memberDeniedId: 'd_num_1',
        memberAliveId: 'a_num',
        resourceId: '202',
        deniedWitnessId: 'w_num_2',
      },
    })
  const vLateWitness = runDistinctWitness(35)
  assert.equal(vLateWitness.confirmed, false, vLateWitness.reason)
  assert.equal(vLateWitness.rejectedBy, 'calibration_session_unproven', vLateWitness.reason)
  // Clean-twin TP: distinct witness ordered before the alive read still confirms.
  assert.equal(runDistinctWitness(25).confirmed, true)
})

test('a write between the Route A denial and the probe vetoes the calibration', () => {
  const grant = ownerEx({
    exchangeId: 'owner_grant',
    seq: 35,
    method: 'POST',
    path: `/api/reports/${R}/shares`,
    requestBody: { user: 'u_member9' },
    status: 201,
    responseJson: { id: 'shr_1', user: 'u_member9' },
  })
  rejects({ extra: [grant] }, 'calibration_window_mutated')
  // R3-05 review: the cited owner Route A arm is never exempt; a share-shaped owner write after the denial vetoes.
  const SH = `/api/reports/${R}/shares`
  const w = { method: 'POST', path: SH, requestBody: { user: 'u_member9' } }
  const onShares = (ownerSeq: number): Opts => ({
    owner: { ...w, seq: ownerSeq, status: 201, responseJson: { id: 'shr_1', user: 'u_member9' } },
    denied: w,
    premise: { calibrationGuard: guard(`POST ${SH}`, 28) },
  })
  rejects(onShares(25), 'calibration_window_mutated')
  assert.equal(
    verdict(onShares(5)).confirmed,
    true,
    'owner write before the member denial still calibrates',
  )
})
