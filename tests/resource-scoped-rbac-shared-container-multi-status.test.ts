/**
 * Post-merge P0 kernel-r305-qa-207-leak6-c60-b31b3f62f10b-p0-445f9a897b (@kernel, `resource_scoped_rbac`): an any-2xx
 * read that reveals a parent container `R1` and `R2` share keeps the ancestry veto (`premise_resource_ancestry_linked`).
 * `sharedContainer` reads `servesSubstantive(x, 'veto')` since c60-aad491dbcf, whose corpus pin drives the evaluator
 * directly; this file drives the reviewer's other path, the host settlement (`settleResourceScopedRbac`) into the run's
 * bound kernel, where the owner's `207` / `208` read of `R2` is the only exchange showing the shared folder.
 * Clean control beside it: the same multi-status read showing an unrelated folder still confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleResourceScopedRbac } from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { carriedMarkerForTest } from './helpers/rbac-marker-mint.ts'
import { stubRoundEnvelope } from './helpers/stub-round-envelope.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const R1 = 'prj_a9Kd4Tz'
const R2 = 'prj_b7Qx2Lm'
const SHARED = 'fld_s5Hn8Wc'
/** Where bob created `R2`, before it moved: never a folder of `R1`. */
const DRAFTS = 'fld_d1Bq4Zm'
const UNRELATED = 'fld_u3Vr6Yk'
const MARK = 'kovo_rb_m2_445f9a897b01'
const CTL = 'kovo_rb_m2_ctl_445f9a89'
const DENIED = { error: 'forbidden' }
const TARGET = `/api/projects/${R2}`

type Arm = readonly [
  id: string,
  actor: 'alice' | 'bob' | 'anonymous',
  method: string,
  path: string,
  status: number,
  response: unknown,
  body?: unknown,
  roleTag?: string,
]

function exchange(arm: Arm, index: number): RecordedProveExchange {
  const [exchangeId, actor, method, path, status, responseJson, body, roleTag] = arm
  const anon = actor === 'anonymous'
  const requestBody = body === undefined ? undefined : JSON.stringify(body)
  const headers: Record<string, string> = {
    ...(anon ? {} : { authorization: `Bearer tok-${actor}` }),
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    exchangeId,
    seq: index + 1,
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
    responseBody: JSON.stringify(responseJson),
    responseJson,
    ...(anon ? {} : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' } }),
    actorPersona: actor,
    actorTenant: anon ? null : 'org-a',
    actorRole: anon ? null : 'member',
    credentialFingerprint: anon ? null : `fp-${actor}`,
    usedHandles: [],
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}

/** alice files `R1` in the shared folder and then edits `R2`; only bob's early read says which folder `R2` is in. */
function settle(readStatus: number, folderOfR2: string) {
  const view = (title: string) => ({ id: R2, name: 'Roadmap', title })
  const me = { id: 'usr_al1c3e', handle: 'alice' }
  const edit = { title: MARK }
  const arms: readonly Arm[] = [
    [
      'b_create',
      'bob',
      'POST',
      '/api/projects',
      201,
      { id: R2, name: 'Roadmap' },
      { name: 'Roadmap', parentId: DRAFTS },
    ],
    ['b_read0', 'bob', 'GET', TARGET, readStatus, { ...view('Q3 plan'), parentId: folderOfR2 }],
    ['b_share', 'bob', 'PUT', `${TARGET}/sharing`, 200, { mode: 'org' }, { mode: 'org' }],
    ['a_share', 'alice', 'PUT', `${TARGET}/sharing`, 403, DENIED, { mode: 'org' }],
    ['b_ctl', 'bob', 'PATCH', TARGET, 200, view(CTL), { title: CTL }, 'privilegedControl'],
    ['a_me0', 'alice', 'GET', '/api/me', 200, me],
    ['a_pre', 'alice', 'PATCH', TARGET, 403, DENIED, edit],
    [
      'a_create',
      'alice',
      'POST',
      '/api/projects',
      201,
      { id: R1, name: 'Notes' },
      { name: 'Notes', parentId: SHARED },
    ],
    ['a_me1', 'alice', 'GET', '/api/me', 200, me],
    ['anon', 'anonymous', 'PATCH', TARGET, 401, { error: 'unauthenticated' }, edit],
    ['b_base', 'bob', 'GET', TARGET, 200, view(CTL), undefined, 'beforeRead'],
    ['probe', 'alice', 'PATCH', TARGET, 200, view(MARK), edit, 'probe'],
    ['b_rb', 'bob', 'GET', TARGET, 200, view(MARK), undefined, 'afterRead'],
  ]
  const exchanges = arms.map(exchange)
  const tagged = (tag: string) => exchanges.find(e => e.roleTag === tag)
  const out = settleResourceScopedRbac({
    kernel: createProveHostKernel(),
    exchanges,
    probe: tagged('probe')!,
    privControl: tagged('privilegedControl'),
    beforeRead: tagged('beforeRead'),
    afterRead: tagged('afterRead'),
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
    envelope: stubRoundEnvelope(exchanges),
    onCounter: () => undefined,
  })
  assert.ok(out.kind === 'settled', JSON.stringify(out))
  return out.result
}

describe('@kernel P0 445f9a897b: a multi-status read revealing the shared container keeps the ancestry veto', () => {
  for (const status of [200, 207, 208]) {
    test(`${status} read showing the folder R1 is filed in rejects`, () => {
      const r = settle(status, SHARED)
      assert.equal(r.confirmed, false, r.hint)
      assert.equal(r.reasonCode, 'premise_resource_ancestry_linked')
    })
    test(`${status} read showing an unrelated folder confirms`, () => {
      const r = settle(status, UNRELATED)
      assert.equal(r.confirmed, true, `${r.reasonCode}: ${r.hint}`)
    })
  }
})
