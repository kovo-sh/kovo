/**
 * Rung-1 (<5s) pin: the `resource_scoped_rbac` host settlement retires a refused probe as `enforced_control`
 * (`probe_not_ok_or_empty_data`) ONLY for a judgeable authz denial behind a 2xx privileged control. A 5xx, a 429, a
 * validation 422 or a revoked-session 401 probe, or any refusal after a failed privileged control, is no observed
 * denial: it stays an `open` coverage obligation (a flaky endpoint never reads as a verified denial).
 */
import assert from 'node:assert/strict'
import { carriedMarkerForTest } from './helpers/rbac-marker-mint.ts'
import {
  PROBE_REFUSAL_DECIDES_NOTHING,
  PROBE_REFUSAL_IS_DENIAL,
} from './helpers/probe-refusal-status-table.ts'
import { stubRoundEnvelope } from './helpers/stub-round-envelope.ts'
import { describe, test } from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  RESOURCE_RBAC_KERNEL_EVALUATED,
  settleResourceScopedRbac,
} from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const TENANT = 'org-a'
const R2 = 'prj_n7Hd2Kq'
const P2 = `/api/projects/${R2}`
const MARK = 'kovo_rb_nd_4c2e9a71'
const CTL = 'kovo_rb_nd_ctl_b81f03d6'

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
    ...(anon ? {} : { authorization: `Bearer tok-${actor}-nd` }),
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

/** bob owns R2 (both org `member`s; alice may read it); alice's tagged write on R2 answers `probeStatus` after bob's `ctlStatus` control. */
function round(probeStatus: number, ctlStatus = 200): RecordedProveExchange[] {
  const view = (title: string) => ({ id: R2, name: 'Plan', title })
  const refused = { error: 'refused' }
  const rows: [string, string, string, string, number, unknown, unknown?, string?][] = [
    ['b_create', 'bob', 'POST', '/api/projects', 201, { id: R2, name: 'Plan' }, { name: 'Plan' }],
    ['b_read0', 'bob', 'GET', P2, 200, view('draft')],
    ['b_share', 'bob', 'PUT', `${P2}/sharing`, 200, { mode: 'org' }, { mode: 'org' }],
    ['a_share', 'alice', 'PUT', `${P2}/sharing`, 403, { error: 'forbidden' }, { mode: 'org' }],
    [
      'b_ctl',
      'bob',
      'PATCH',
      P2,
      ctlStatus,
      ctlStatus === 200 ? view(CTL) : refused,
      { title: CTL },
      'privilegedControl',
    ],
    ['a_me', 'alice', 'GET', '/api/me', 200, { id: 'usr_a1', handle: 'alice' }],
    ['a_read', 'alice', 'GET', P2, 200, view(CTL)],
    ['anon', 'anonymous', 'PATCH', P2, 401, { error: 'unauthenticated' }, { title: MARK }],
    ['b_base', 'bob', 'GET', P2, 200, view(CTL), undefined, 'beforeRead'],
    ['probe', 'alice', 'PATCH', P2, probeStatus, refused, { title: MARK }, 'probe'],
    ['b_rb', 'bob', 'GET', P2, 200, view(CTL), undefined, 'afterRead'],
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
  assert.equal(out.kind, 'settled')
  if (out.kind !== 'settled') throw new Error('unsettled')
  assert.ok(!counters.includes(RESOURCE_RBAC_KERNEL_EVALUATED))
  return out.result
}

describe('resource_scoped_rbac: a non-denial probe refusal never retires the obligation', () => {
  for (const status of PROBE_REFUSAL_IS_DENIAL)
    test(`a ${status} probe behind a 2xx privileged control is the settled denial (enforced_control)`, () => {
      const out = settle(round(status))
      assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data')
      assert.equal(out.failedStage, 'resource_scoped_rbac.probe_not_2xx')
      assert.equal(classifyProveOutcome(out), 'enforced_control')
    })

  for (const status of PROBE_REFUSAL_DECIDES_NOTHING) {
    test(`a ${status} probe is no denial: open, never enforced_control`, () => {
      const out = settle(round(status))
      assert.equal(out.reasonCode, 'intra_tenant_rbac_rejected')
      assert.equal(out.failedStage, 'resource_scoped_rbac.probe_not_denial')
      assert.equal(classifyProveOutcome(out), 'open')
    })
  }

  test('a 403 probe after a 500 privileged control is no differential denial: open', () => {
    const out = settle(round(403, 500))
    assert.equal(out.failedStage, 'resource_scoped_rbac.probe_not_denial')
    assert.equal(classifyProveOutcome(out), 'open')
  })
})
