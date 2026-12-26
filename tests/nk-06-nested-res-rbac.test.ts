/**
 * Rung-1 (<5s) pins for nested resource routes (`/orgs/<org>/projects/<R2>`) in the `resource_scoped_rbac` settlement:
 * one asymmetric nested scope reaches the untouched kernel and confirms; its clean twins (an editor seat, a parent-linked
 * `R2`, a shared container outside the probe persona's identity scope, shown or path-only) stay unconfirmed; an order
 * seen at two distinct path levels still fails closed as `resource_scope_ambiguous`.
 */
import assert from 'node:assert/strict'
import { carriedMarkerForTest } from './helpers/rbac-marker-mint.ts'
import { stubRoundEnvelope } from './helpers/stub-round-envelope.ts'
import { describe, test } from 'node:test'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  RESOURCE_RBAC_KERNEL_EVALUATED,
  RESOURCE_RBAC_SCOPED_DOMINANCE_BOUND,
  settleResourceScopedRbac,
} from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const TENANT = 'org-a'
const ORG = 'org_a9X2'
const R2 = 'prj_b7Qx2Lm'
const R1 = 'prj_a9Kd4Tz'
const MARK = 'kovo_rb_nk6_51c0d7e2a9b4'
const CTL = 'kovo_rb_nk6_ctl_0e6f4d21'
const DENIED = { error: 'forbidden' }
const ORG_PATH = `/api/orgs/${ORG}`
const BASE = `${ORG_PATH}/projects`
const P2 = `${BASE}/${R2}`

function ex(
  exchangeId: string,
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
    ...(anon ? {} : { authorization: `Bearer tok-${actor}-nk6` }),
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    exchangeId,
    seq: 0,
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

interface Knobs {
  /** alice holds an editor seat on `R2` and already edited it before owning `R1`. */
  readonly editorSeat?: boolean
  /** `R1` is minted first and `R2` is created under this parent; alice is denied a read of `R2` after the control. */
  readonly r2Parent?: string
  /** `/api/me` does not name the org: the shared path container is outside alice's identity scope. */
  readonly omitMeOrg?: boolean
  /** bob's read of `R2` names the org, so a response issues the container id. */
  readonly orgInView?: boolean
  /** bob also outranks alice on the org itself: the order holds at two path levels. */
  readonly orgAsymmetry?: boolean
}

/** bob owns `R2`, alice owns `R1`, both `member`s of the org; alice's title write lands on `R2`. */
function round(k: Knobs = {}): RecordedProveExchange[] {
  const view = (title: string) => ({ id: R2, name: 'Roadmap', title })
  const me = { id: 'usr_al1c3e', handle: 'alice', ...(k.omitMeOrg ? {} : { orgId: ORG }) }
  const nested = k.r2Parent !== undefined
  const r1Mint = ex(
    'a_create',
    'alice',
    'POST',
    BASE,
    201,
    { id: R1, name: 'Notes' },
    { name: 'Notes', ...(nested ? { parentId: 'prj_root0' } : {}) },
  )
  const seat = { user: 'usr_al1c3e', level: 'editor' }
  const share = { mode: 'org' }
  return [
    ...(nested ? [r1Mint] : []),
    ex(
      'b_create',
      'bob',
      'POST',
      BASE,
      201,
      { id: R2, name: 'Roadmap' },
      { name: 'Roadmap', ...(nested ? { parentId: k.r2Parent } : {}) },
    ),
    ex('b_read0', 'bob', 'GET', P2, 200, {
      ...view('Q3 plan'),
      ...(k.orgInView ? { orgId: ORG } : {}),
    }),
    ...(k.editorSeat ? [ex('b_seat', 'bob', 'PUT', `${P2}/members`, 200, { ok: true }, seat)] : []),
    ex('b_share', 'bob', 'PUT', `${P2}/sharing`, 200, share, share),
    ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, share),
    ...(k.orgAsymmetry
      ? [
          ex('b_org', 'bob', 'GET', `${ORG_PATH}/billing`, 200, { plan: 'pro' }),
          ex('a_org', 'alice', 'GET', `${ORG_PATH}/billing`, 403, DENIED),
        ]
      : []),
    ex('b_ctl', 'bob', 'PATCH', P2, 200, view(CTL), { title: CTL }, 'privilegedControl'),
    ...(nested ? [ex('a_read', 'alice', 'GET', P2, 403, DENIED)] : []),
    ex('a_me0', 'alice', 'GET', '/api/me', 200, me),
    k.editorSeat
      ? ex('a_pre', 'alice', 'PATCH', P2, 200, view(MARK), { title: MARK })
      : ex('a_pre', 'alice', 'PATCH', P2, 403, DENIED, { title: MARK }),
    ...(nested ? [] : [r1Mint]),
    ex('a_me1', 'alice', 'GET', '/api/me', 200, me),
    ex('anon', 'anonymous', 'PATCH', P2, 401, { error: 'unauthenticated' }, { title: MARK }),
    ex('b_base', 'bob', 'GET', P2, 200, view(CTL), undefined, 'beforeRead'),
    ex('probe', 'alice', 'PATCH', P2, 200, view(MARK), { title: MARK }, 'probe'),
    ex('b_rb', 'bob', 'GET', P2, 200, view(MARK), undefined, 'afterRead'),
  ].map((e, n) => ({ ...e, seq: n + 1 }))
}

function settle(k: Knobs = {}) {
  const xs = round(k)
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
  if (out.kind !== 'settled') throw new Error(out.reason)
  return { result: out.result, counters }
}

describe('resource_scoped_rbac on nested resource routes', () => {
  test('TP twin: one asymmetric nested scope binds R2 and confirms through the kernel', () => {
    for (const k of [{}, { r2Parent: 'prj_root1' }]) {
      const { result, counters } = settle(k)
      assert.equal(result.confirmed, true, `${result.reasonCode}: ${result.hint}`)
      assert.equal(result.receipt?.resource, R2)
      for (const c of [RESOURCE_RBAC_SCOPED_DOMINANCE_BOUND, RESOURCE_RBAC_KERNEL_EVALUATED])
        assert.equal(counters.filter(n => n === c).length, 1, c)
    }
  })

  test('clean twin: an editor seat on R2 carries no restriction premise', () => {
    const { result } = settle({ editorSeat: true })
    assert.equal(result.confirmed, false)
    assert.equal(result.failedStage, 'resource_scoped_rbac.premise_unbound')
  })

  test('clean twin: R2 under R1, or in a shown container outside the identity scope, is vetoed by the kernel', () => {
    for (const k of [{ r2Parent: R1 }, { omitMeOrg: true, orgInView: true }]) {
      const { result, counters } = settle(k)
      assert.equal(result.confirmed, false, JSON.stringify(k))
      assert.equal(result.reasonCode, 'premise_resource_ancestry_linked', JSON.stringify(k))
      assert.ok(counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED))
    }
  })

  test('clean twin: a shared container only paths name never carries the entitlement ablation', () => {
    // The R1 mint inside the container may seat alice on it; no response issues its id for the kernel to weigh.
    const { result, counters } = settle({ omitMeOrg: true })
    assert.equal(result.confirmed, false)
    assert.equal(result.failedStage, 'resource_scoped_rbac.premise_unbound')
    assert.ok(!counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED))
  })

  test('an order at both the org and R2 stays ambiguous and never reaches the kernel', () => {
    const { result, counters } = settle({ orgAsymmetry: true })
    assert.equal(result.confirmed, false)
    assert.equal(result.failedStage, 'resource_scoped_rbac.resource_scope_ambiguous')
    assert.ok(!counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED))
  })
})
