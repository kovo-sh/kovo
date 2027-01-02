// @kernel @fixes pmr-ad5e1cbb8223
/**
 * `resource_scoped_rbac` beside an anonymous `PATCH` answered HTTP 200 with a declared failure. When the reply also
 * serves the project, anonymous callers hold it too, so alice's write to it is no resource-scoped leak: the public veto
 * holds. When it only carries metadata of that one reply, it is a refusal and the leak still confirms.
 *
 * The anonymous `PATCH` is sent before alice's denial, which opens the quiesce window, so only the veto can judge it.
 * It sends a title of its own: the probe's marker must be new to the round.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacVerdict,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const R1 = 'prj_a9Kd4Tz'
const R2 = 'prj_b7Qx2Lm'
const TARGET = `/api/projects/${R2}`
const SUPPRESSED = `${TARGET}?suppress_response_codes=true`
const ALICE_ID = 'usr_al1c3e'
const MARK = 'kovo_rb_m2_51c0d7e2a9b4'
const CTL = 'kovo_rb_m2_ctl_0e6f4d21'
const DENIED = { error: 'forbidden' }
const FORBIDDEN = { ok: false, error: 'FORBIDDEN' }
const UNAUTHORIZED = { success: false, error: 'UNAUTHORIZED' }
const project = (title: string) => ({ id: R2, name: 'Roadmap', title })
/** The project as it stood when the anonymous `PATCH` was sent. */
const RECORD = project('Q3 plan')

type Hop = Omit<RawFactExchangeInput, 'seq'>
function hop(
  exchangeId: string,
  actor: 'alice' | 'bob' | null,
  method: string,
  pathAndQuery: string,
  status: number,
  body: object,
  json?: object,
): Hop {
  return {
    exchangeId,
    origin: 'http://127.0.0.1:4411',
    method,
    pathAndQuery,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    role: actor === null ? null : actor === 'bob' ? 'owner' : 'member',
    status,
    requestHeaders: {
      ...(actor ? { cookie: `sid=${actor}` } : {}),
      ...(json ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: actor ? ['cookie'] : [],
    ...(json ? { requestJson: json, requestBody: JSON.stringify(json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
  }
}

/** bob owns `R2`; alice is refused on it, creates `R1`, then writes `R2`. `soft` answers the early anonymous `PATCH`. */
function judge(soft: object | null, softPath = SUPPRESSED): ResourceScopedRbacVerdict {
  const edit = { title: MARK }
  const me = { id: ALICE_ID, org: 'org_77' }
  const share = { mode: 'org' }
  const transcript = [
    hop(
      'b_create',
      'bob',
      'POST',
      '/api/projects',
      201,
      { id: R2, name: 'Roadmap' },
      { name: 'Roadmap' },
    ),
    hop('b_read0', 'bob', 'GET', TARGET, 200, RECORD),
    ...(soft ? [hop('anon_soft', null, 'PATCH', softPath, 200, soft, { title: 'Q4 plan' })] : []),
    hop('b_share', 'bob', 'PUT', `${TARGET}/sharing`, 200, { mode: 'org', updated: true }, share),
    hop('b_ctl', 'bob', 'PATCH', TARGET, 200, project(CTL), { title: CTL }),
    hop('a_share', 'alice', 'PUT', `${TARGET}/sharing`, 403, DENIED, share),
    hop('a_me0', 'alice', 'GET', '/api/me', 200, me),
    hop('a_pre', 'alice', 'PATCH', TARGET, 403, DENIED, edit),
    hop(
      'a_create',
      'alice',
      'POST',
      '/api/projects',
      201,
      { id: R1, name: 'Notes' },
      { name: 'Notes' },
    ),
    hop('a_me1', 'alice', 'GET', '/api/me', 200, me),
    hop('anon', null, 'PATCH', TARGET, 401, { error: 'unauthenticated' }, edit),
    hop('b_base', 'bob', 'GET', TARGET, 200, project(CTL)),
    hop('probe', 'alice', 'PATCH', TARGET, 200, project(MARK), edit),
    hop('b_rb', 'bob', 'GET', TARGET, 200, project(MARK)),
  ].map((x, i) => ({ ...x, seq: i + 1 }))
  return evaluateResourceScopedRbac({
    transcript,
    tenant: 'org-a',
    inferior: 'alice',
    superior: 'bob',
    resource: { exchangeId: 'b_create', id: R2 },
    inferiorEntitledIds: [{ exchangeId: 'a_create', id: R1 }],
    inferiorSelfTokens: [ALICE_ID],
    probeId: 'probe',
    privControlId: 'b_ctl',
    anonDeniedId: 'anon',
    aliveAfterDenialId: 'a_me1',
    durable: { kind: 'write_marker', baselineReadId: 'b_base', readbackId: 'b_rb', marker: MARK },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: transcript.length,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'cross_resource_entitlement_ablation',
      hostVerified: hostVerifiedPremiseForTest(),
      ablation: { kind: 'temporal', preEntitlementProbeId: 'a_pre' },
    },
  })
}

function assertConfirms(v: ResourceScopedRbacVerdict): void {
  assert.equal(v.rejectedBy, null, v.reason)
  assert.equal(v.confirmed, true)
}

test('premise: the round confirms without the soft reply, and with a bare declared refusal', () => {
  for (const soft of [null, FORBIDDEN, UNAUTHORIZED]) assertConfirms(judge(soft))
})

test('TP twin: a declared anonymous refusal with only metadata beside it still confirms', () => {
  const meta = { requestId: 'r-1' }
  for (const refusal of [FORBIDDEN, UNAUTHORIZED])
    for (const path of [SUPPRESSED, TARGET]) assertConfirms(judge({ ...refusal, meta }, path))
})

test('clean twin: a declared anonymous refusal that serves the project keeps the public veto', () => {
  for (const refusal of [FORBIDDEN, UNAUTHORIZED])
    for (const path of [SUPPRESSED, TARGET]) {
      const v = judge({ ...refusal, project: RECORD }, path)
      assert.equal(v.confirmed, false, `${refusal.error} ${path}`)
      assert.equal(v.rejectedBy, 'public_access_veto', `${refusal.error} ${path}: ${v.reason}`)
    }
})
