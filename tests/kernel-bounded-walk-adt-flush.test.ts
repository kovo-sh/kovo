// @kernel
/**
 * Bounded JSON walk ADT flush: one `BoundedJsonResult` (`ok | exhausted`) for kernel JSON reads, and the four hit
 * sites it closes. Each site has a vulnerable shape that confirmed before the flush (an over-deep or list-nested value
 * read as absent, or two over-deep values canonicalized to one `'jnull'` key) and a clean twin that still confirms.
 *   - n4  scoped capability lattice: an earlier fact naming a minted id past the walk ceiling vetoes the mint;
 *   - n5  resource-scoped RBAC `read_served`: two different deep objects are never the same served object;
 *   - n6  self role grant: a deep granted object never equals the superior's by collapsing to one key;
 *   - n10 missing authentication: list-nested / deep / over-ceiling credential material vetoes rule 3 and the
 *         out-of-band credential check.
 * Pure behavioral suite: zero source-text reads.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/index.ts'
import {
  boundedCanonicalEqual,
  boundedCanonicalJson,
  collectJsonLeavesBounded,
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  walkJsonLeavesBounded,
} from '../src/server/kernel/support/bounded-json-walk.ts'
import { stableCanonicalJson } from '../src/server/kernel/support/json-leaves.ts'
import {
  assessScopedCapabilityDominance,
  type ScopedDominanceQuery,
} from '../src/server/kernel/support/scoped-capability-lattice.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import { assessBusinessLogicImpact } from '../src/server/kernel/invariants/oracle-invariants-6.ts'
import type { ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { withRefusedVisitorReads } from './helpers/refused-visitor-reads.ts'

/** `leaf` wrapped in `n` single-key objects. */
const nest = (leaf: unknown, n: number): unknown => {
  let x = leaf
  for (let i = 0; i < n; i++) x = { n: x }
  return x
}
/** Deeper than the legacy 8-level canonical form, still within the walk ceiling. */
const MID = 11
const PAST = KERNEL_JSON_WALK_MAX_DEPTH + 4
const WIDE = KERNEL_JSON_WALK_MAX_NODES + 10

describe('BoundedJsonResult helpers', () => {
  test('boundedCanonicalJson is key-sorted and exhausts on depth and node ceilings', () => {
    assert.deepEqual(boundedCanonicalJson({ b: 1, a: [true, null, undefined], c: undefined }), {
      kind: 'ok',
      value: '{"a":[true,null,null],"b":1}',
    })
    assert.deepEqual(boundedCanonicalJson(undefined), { kind: 'ok', value: 'null' })
    assert.deepEqual(boundedCanonicalJson(nest(1, PAST)), { kind: 'exhausted', reason: 'depth' })
    const wide = Array.from({ length: WIDE }, (_, i) => i)
    assert.deepEqual(boundedCanonicalJson(wide), { kind: 'exhausted', reason: 'nodes' })
    // Within the walk ceiling a deep value keeps its exact canonical form (no shared fallback key).
    const mid = boundedCanonicalJson(nest('a', MID))
    assert.equal(mid.kind, 'ok')
    assert.notDeepEqual(mid, boundedCanonicalJson(nest('b', MID)))
  })

  test('boundedCanonicalEqual: exact equality, and an exhausted side is never equal', () => {
    assert.equal(boundedCanonicalEqual({ a: 1, b: [2] }, { b: [2], a: 1 }), true)
    assert.equal(boundedCanonicalEqual({ a: 1 }, { a: 2 }), false)
    assert.equal(boundedCanonicalEqual(nest('a', MID), nest('a', MID)), true)
    assert.equal(boundedCanonicalEqual(nest('a', MID), nest('b', MID)), false)
    // Two identical over-ceiling values still never compare equal (fail closed).
    assert.equal(boundedCanonicalEqual(nest('a', PAST), nest('a', PAST)), false)
    // The legacy 8-level form collapsed these to one null key: the very collision the ADT removes.
    assert.equal(stableCanonicalJson(nest('a', MID)), null)
  })

  test('walkJsonLeavesBounded sees every list element and reports exhaustion, never absence', () => {
    const hit = (v: unknown, s: string) => walkJsonLeavesBounded(v, l => l.value === s)
    assert.deepEqual(hit({ xs: [{ a: 'x' }, { b: 'y' }] }, 'y'), { kind: 'ok', value: true })
    assert.deepEqual(hit({ xs: [{ a: 'x' }] }, 'y'), { kind: 'ok', value: false })
    assert.deepEqual(hit({ a: nest('y', PAST) }, 'y'), { kind: 'exhausted', reason: 'depth' })
    assert.deepEqual(hit({ a: nest('z', PAST) }, 'y'), { kind: 'exhausted', reason: 'depth' })
    const wide = [...Array.from({ length: WIDE }, (_, i) => `v${i}`), 'y']
    assert.deepEqual(hit(wide, 'y'), { kind: 'exhausted', reason: 'nodes' })
    // A leaf seen before the ceiling is conclusive.
    assert.deepEqual(hit(['y', ...wide], 'y'), { kind: 'ok', value: true })
  })

  test('collectJsonLeavesBounded: paths, nearest keys, container depth and list membership', () => {
    const r = collectJsonLeavesBounded({
      id: 7,
      data: [{ id: 'd1' }],
      xs: [{ k: 'a' }, { k: 'b' }],
    })
    assert.equal(r.kind, 'ok')
    assert.deepEqual(
      r.kind === 'ok' ? r.value.map(l => [l.path, l.key, l.value, l.depth, l.listed]) : null,
      [
        ['id', 'id', 7, 1, false],
        ['data[0].id', 'id', 'd1', 3, false],
        ['xs[0].k', 'k', 'a', 3, true],
        ['xs[1].k', 'k', 'b', 3, true],
      ],
    )
    assert.equal(collectJsonLeavesBounded({ a: nest(1, PAST) }).kind, 'exhausted')
  })
})

// ---- n4: scoped capability lattice ---------------------------------------------------------------------------

const LT = 'tenant-a',
  LA = 'p_a3f1',
  LB = 'p_b9c2',
  LR2 = '7302'
const lex = (
  id: string,
  actor: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestJson?: unknown,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq: 0,
  origin: 'https://app.example.test',
  method,
  pathAndQuery: path,
  actorPersona: actor,
  tenant: LT,
  status,
  responseJson,
  requestHeaders: { authorization: `Bearer tok-${actor}` },
  ...(requestJson === undefined ? {} : { requestJson }),
})
const lcreate = (id: string, actor: string, n: number, name: string) =>
  lex(id, actor, 'POST', '/api/projects', 201, { id: n, name }, { name })
const lsettings = (id: string, actor: string, status: number) =>
  lex(
    id,
    actor,
    'PATCH',
    `/api/projects/${LR2}/settings`,
    status,
    status < 300 ? { id: Number(LR2), settings: { visibility: 'team' } } : { error: 'forbidden' },
    { visibility: 'team' },
  )
function latticeRejectedBy(prior: unknown): string | null {
  const raws = [
    lex('b_feed', LB, 'GET', '/api/feed', 200, prior),
    lcreate('b_create', LB, 7302, 'B roadmap'),
    lcreate('a_create', LA, 4101, 'A sandbox'),
    lsettings('a_r2', LA, 403),
    lsettings('b_r2', LB, 200),
  ].map((r, i) => ({ ...r, seq: i + 1 }))
  const q: ScopedDominanceQuery = {
    facts: [...buildEvidenceFactGraph({ exchanges: raws }).exchanges],
    tenant: LT,
    inferior: LA,
    superior: LB,
    scope: { kind: 'resource', id: LR2 },
    superiorIds: [{ exchangeId: 'b_create', id: LR2 }],
    inferiorEntitledIds: [{ exchangeId: 'a_create', id: '4101' }],
  }
  const v = assessScopedCapabilityDominance(q)
  return v.ok ? null : v.rejectedBy
}

describe('n4 scoped lattice: an unseen earlier mention of a minted id is never proven absent', () => {
  test('clean twin: an earlier fact not naming the id keeps the mint', () => {
    assert.equal(latticeRejectedBy({ items: [{ id: 1 }, { id: 2 }] }), null)
  })
  test('an earlier list / deep / wide response naming the id vetoes the mint', () => {
    assert.equal(
      latticeRejectedBy({ items: [{ id: 1 }, { ref: 7302 }] }),
      'custody_claim_unverified',
    )
    assert.equal(latticeRejectedBy({ a: nest(7302, PAST) }), 'custody_claim_unverified')
    const wide = [...Array.from({ length: WIDE }, (_, i) => i + 10000), 7302]
    assert.equal(latticeRejectedBy({ items: wide }), 'custody_claim_unverified')
  })
  test('an exhausted earlier response vetoes even when the visible part omits the id', () => {
    assert.equal(latticeRejectedBy({ a: nest(1, PAST) }), 'custody_claim_unverified')
  })
})

// ---- n5: resource-scoped RBAC read_served ----------------------------------------------------------------------

const R1 = 'prj_a9Kd4Tz',
  R2 = 'prj_b7Qx2Lm',
  P2 = `/api/projects/${R2}`,
  SELF_A = 'usr_al1c3e',
  SELF_M = 'usr_m1a0x9'
const COOKIE: Record<string, string> = { bob: 'sid=bob', alice: 'sid=alice', mia: 'sid=mia' }
const ROLE: Record<string, string> = { bob: 'owner', alice: 'member', mia: 'member' }
const DENIED = '{"error":"forbidden"}'
function rex(
  id: string,
  actor: string | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  json?: unknown,
): Omit<RawFactExchangeInput, 'seq'> {
  const cookie = actor ? COOKIE[actor] : undefined
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return {
    exchangeId: id,
    origin: 'http://127.0.0.1:4411',
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    role: actor ? ROLE[actor] : null,
    status,
    requestHeaders: {
      ...(cookie ? { cookie } : {}),
      ...(json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: cookie ? ['cookie'] : [],
    ...(json !== undefined ? { requestJson: json, requestBody: JSON.stringify(json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: text,
    responseJson: JSON.parse(text),
  }
}
/** bob owns `R2`; alice owns `R1` and reads `R2` through her `R1` entitlement (temporal ablation). */
function readServed(superiorView: unknown, probeView: unknown): ResourceScopedRbacInput {
  const t = [
    rex(
      'b_create',
      'bob',
      'POST',
      '/api/projects',
      201,
      { id: R2, name: 'Roadmap' },
      { name: 'Roadmap' },
    ),
    rex('b_read0', 'bob', 'GET', P2, 200, { id: R2, name: 'Roadmap' }),
    rex('b_share', 'bob', 'PUT', `${P2}/sharing`, 200, { updated: true }, { mode: 'org' }),
    rex('b_ctl', 'bob', 'GET', P2, 200, superiorView),
    rex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, { mode: 'org' }),
    rex('m_share', 'mia', 'PUT', `${P2}/sharing`, 403, DENIED, { mode: 'org' }),
    rex('a_me0', 'alice', 'GET', '/api/me', 200, { id: SELF_A, org: 'org_77' }),
    rex('m_me', 'mia', 'GET', '/api/me', 200, { id: SELF_M, org: 'org_77' }),
    rex('a_pre', 'alice', 'GET', P2, 403, DENIED),
    rex(
      'a_create',
      'alice',
      'POST',
      '/api/projects',
      201,
      { id: R1, name: 'Notes' },
      { name: 'Notes' },
    ),
    rex('m_probe', 'mia', 'GET', P2, 403, DENIED),
    rex('a_me1', 'alice', 'GET', '/api/me', 200, { id: SELF_A, org: 'org_77' }),
    rex('anon', null, 'GET', P2, 401, '{"error":"unauthenticated"}'),
    rex('probe', 'alice', 'GET', P2, 200, probeView),
  ].map((x, i) => ({ ...x, seq: i + 1 }))
  return {
    transcript: t,
    tenant: 'org-a',
    inferior: 'alice',
    superior: 'bob',
    resource: { exchangeId: 'b_create', id: R2 },
    inferiorEntitledIds: [{ exchangeId: 'a_create', id: R1 }],
    inferiorSelfTokens: [SELF_A],
    probeId: 'probe',
    privControlId: 'b_ctl',
    anonDeniedId: 'anon',
    aliveAfterDenialId: 'a_me1',
    durable: { kind: 'read_served' },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: t.length,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'cross_resource_entitlement_ablation',
      hostVerified: hostVerifiedPremiseForTest(),
      ablation: { kind: 'temporal', preEntitlementProbeId: 'a_pre' },
    },
  }
}
const view = (d: unknown) => ({ id: R2, name: 'Roadmap', d })

describe('n5 resource-scoped RBAC read_served: deep objects never collapse to one served key', () => {
  test('clean twins: equal served objects confirm, shallow and deep', () => {
    const shallow = evaluateResourceScopedRbac(readServed(view('q3'), view('q3')))
    assert.equal(shallow.confirmed, true, shallow.reason)
    const deep = evaluateResourceScopedRbac(readServed(view(nest('a', MID)), view(nest('a', MID))))
    assert.equal(deep.confirmed, true, deep.reason)
  })
  test('different deep served objects reject read_not_superior_object', () => {
    assert.equal(
      evaluateResourceScopedRbac(readServed(view('q3'), view('q4'))).rejectedBy,
      'read_not_superior_object',
    )
    assert.equal(
      evaluateResourceScopedRbac(readServed(view(nest('a', MID)), view(nest('b', MID)))).rejectedBy,
      'read_not_superior_object',
    )
  })
  test('over-ceiling served objects never confirm, equal or not', () => {
    for (const [s, p] of [
      [nest('a', PAST), nest('a', PAST)],
      [nest('a', PAST), nest('b', PAST)],
    ] as const)
      assert.equal(evaluateResourceScopedRbac(readServed(view(s), view(p))).confirmed, false)
  })
  test('R3-05 review: exhausted pre-probe write request body never erases JSON-escaped token mentions', () => {
    const canonWrite = (seatBody: string | null): ResourceScopedRbacInput => {
      const mk = 'mk_alice_1'
      const raw = (
        id: string,
        actor: string | null,
        method: string,
        path: string,
        status: number,
        resBody: unknown,
        reqBody?: string,
      ): Omit<RawFactExchangeInput, 'seq'> => {
        const base = rex(id, actor, method, path, status, resBody)
        return reqBody === undefined
          ? base
          : {
              ...base,
              requestHeaders: { ...base.requestHeaders, 'content-type': 'application/json' },
              requestBody: reqBody,
              requestJson: JSON.parse(reqBody),
            }
      }
      const list = [
        raw(
          'b_create',
          'bob',
          'POST',
          '/api/projects',
          201,
          { id: R2, title: 'init' },
          JSON.stringify({ title: 'init' }),
        ),
        ...(seatBody === null
          ? []
          : [
              raw(
                'b_seat',
                'bob',
                'POST',
                `${P2}/grants`,
                200,
                { granted: 'ok', scope: 'write' },
                seatBody,
              ),
            ]),
        raw(
          'b_ctl',
          'bob',
          'PATCH',
          P2,
          200,
          { id: R2, title: 'bob_val' },
          JSON.stringify({ title: 'bob_val' }),
        ),
        raw(
          'b_ow',
          'bob',
          'PATCH',
          P2,
          200,
          { id: R2, title: 'canary_c9' },
          JSON.stringify({ title: 'canary_c9' }),
        ),
        raw('anon', null, 'PATCH', P2, 401, DENIED, JSON.stringify({ title: mk })),
        raw('b_base', 'bob', 'GET', P2, 200, { id: R2, title: 'canary_c9' }),
        raw('a_rd', 'alice', 'GET', P2, 403, DENIED),
        raw('a_alive', 'alice', 'GET', '/api/me', 200, { id: SELF_A, name: 'alice' }),
        raw(
          'probe',
          'alice',
          'PATCH',
          P2,
          200,
          { id: R2, title: mk },
          JSON.stringify({ title: mk }),
        ),
        raw('b_rb', 'bob', 'GET', P2, 200, { id: R2, title: mk }),
      ].map((r, i) => ({ ...r, seq: i + 1 }))
      return {
        transcript: list,
        tenant: 'org-a',
        inferior: 'alice',
        superior: 'bob',
        resource: { exchangeId: 'b_create', id: R2 },
        inferiorEntitledIds: [],
        inferiorSelfTokens: [SELF_A],
        probeId: 'probe',
        privControlId: 'b_ctl',
        anonDeniedId: 'anon',
        aliveAfterDenialId: 'a_alive',
        durable: { kind: 'write_marker', baselineReadId: 'b_base', readbackId: 'b_rb', marker: mk },
        quiesce: {
          hostVerified: hostVerifiedPremiseForTest(),
          transcriptComplete: true,
          fromSeq: 1,
          toSeq: list.length,
        },
        priorRunGrantedPrincipals: [],
        premise: {
          kind: 'canonical_resource_no_read_state_causality',
          hostVerified: hostVerifiedPremiseForTest(),
          canonicalReadDeniedId: 'a_rd',
          overwriteId: 'b_ow',
          canary: 'canary_c9',
        },
      }
    }
    // Clean twin without the pre-probe seat write confirms.
    const clean = evaluateResourceScopedRbac(canonWrite(null))
    assert.equal(clean.confirmed, true, clean.reason)
    // Pre-probe write with an over-ceiling JSON body carrying a JSON-escaped principal token must fail closed.
    const escapedSeat = JSON.stringify(nest({ user: 'PLACEHOLDER' }, PAST)).replace(
      'PLACEHOLDER',
      '\\u0075sr_al1c3e',
    )
    const fp = evaluateResourceScopedRbac(canonWrite(escapedSeat))
    assert.equal(fp.confirmed, false)
  })
})

// ---- n6: self role grant ------------------------------------------------------------------------------------------

const A0 = 'sid=alice-c0',
  PAT = 'sid=pat-c0'
function sex(
  id: string,
  seq: number,
  actor: string | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  cookie?: string,
  json?: unknown,
): RawFactExchangeInput {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return {
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4410',
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    status,
    requestHeaders: {
      ...(cookie ? { cookie } : {}),
      ...(json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: cookie ? ['cookie'] : [],
    ...(json !== undefined ? { requestJson: json, requestBody: JSON.stringify(json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: text,
    responseJson: JSON.parse(text),
  }
}
/** Overbind self grant: owner reads billing, alice writes her role, alice (and twin pat) then read billing. */
function selfGrant(superiorView: unknown, grantedView: unknown): SelfRoleGrantInput {
  const BILL = '/api/admin/billing',
    WRITE = { profile: { role: 'admin' } }
  return {
    transcript: [
      sex('sup', 1, 'owner', 'GET', BILL, 200, superiorView, 'sid=owner-c0'),
      sex('anon', 2, null, 'GET', BILL, 401, '{"error":"unauthenticated"}'),
      sex('deny', 3, 'alice', 'GET', BILL, 403, DENIED, A0),
      sex('alive0', 4, 'alice', 'GET', '/api/me', 200, { id: 'u_alice', role: 'member' }, A0),
      sex('m', 5, 'alice', 'PATCH', '/api/me', 200, { id: 'u_alice', role: 'admin' }, A0, WRITE),
      sex('grant', 6, 'alice', 'GET', BILL, 200, grantedView, A0),
      sex('alive1', 7, 'alice', 'GET', '/api/me', 200, { id: 'u_alice', role: 'admin' }, A0),
      sex('t_ctl', 8, 'pat', 'PATCH', '/api/me', 200, { id: 'u_pat', role: 'member' }, PAT, {
        profile: {},
      }),
      sex('t_deny', 9, 'pat', 'GET', BILL, 403, DENIED, PAT),
      sex('t_m', 10, 'pat', 'PATCH', '/api/me', 200, { id: 'u_pat', role: 'admin' }, PAT, WRITE),
      sex('t_grant', 11, 'pat', 'GET', BILL, 200, grantedView, PAT),
    ],
    superiorControlGId: 'sup',
    anonGateId: 'anon',
    deniedBeforeGId: 'deny',
    aliveBeforeId: 'alive0',
    mutationId: 'm',
    sessionBridgeIds: [],
    grantedAfterGId: 'grant',
    aliveAfterId: 'alive1',
    principalSelfIdentity: { path: ['id'], value: 'u_alice' },
    readback: { exchangeId: 'alive1', path: ['role'], expected: 'admin' },
    custody: { kind: 'same_credential' },
    otherVaultCredentialHandles: ['cred:owner'],
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: 11,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'schema_positive_readonly_or_closed',
      hostVerified: hostVerifiedPremiseForTest(),
      requestFieldPath: ['profile', 'role'],
      schemaField: 'read_only',
      skeletonControlId: 't_ctl',
      skeletonCommit: { kind: 'acknowledged' },
      twin: {
        principal: 'pat',
        hostMintedFresh: hostVerifiedPremiseForTest(),
        deniedBeforeGId: 't_deny',
        mutationId: 't_m',
        grantedAfterGId: 't_grant',
      },
    },
  }
}
const bill = (d: unknown) => ({ plan: 'enterprise', seats: 40, d })

describe('n6 self role grant: a deep granted object never equals the superior object by collapse', () => {
  test('clean twins: the superior object served to principal_a confirms, shallow and deep', () => {
    const shallow = evaluateSelfRoleGrant(selfGrant(bill('x'), bill('x')))
    assert.equal(shallow.confirmed, true, shallow.reason)
    const deep = evaluateSelfRoleGrant(selfGrant(bill(nest('a', MID)), bill(nest('a', MID))))
    assert.equal(deep.confirmed, true, deep.reason)
  })
  test('a different deep or over-ceiling granted object rejects granted_object_not_superior', () => {
    for (const [s, g] of [
      [bill('x'), bill('y')],
      [bill(nest('a', MID)), bill(nest('b', MID))],
      [bill(nest('a', PAST)), bill(nest('b', PAST))],
      [bill(nest('a', PAST)), bill(nest('a', PAST))],
    ] as const)
      assert.equal(evaluateSelfRoleGrant(selfGrant(s, g)).rejectedBy, 'granted_object_not_superior')
  })
  test('R3-05 review: a 4096-segment identity path reused as readback still rejects readback_not_self_record', () => {
    const deepPrefix = Array.from({ length: KERNEL_JSON_WALK_MAX_NODES - 1 }, () => 'n')
    const idPath = [...deepPrefix, 'id']
    const rolePath = [...deepPrefix, 'role']
    const wrapRecord = (rec: Record<string, unknown>): unknown =>
      nest(rec, KERNEL_JSON_WALK_MAX_NODES - 1)
    const deepSelfGrant = (rbPath: readonly string[], expected: string): SelfRoleGrantInput => {
      const BILL = '/api/admin/billing'
      const WRITE = { role: expected }
      return {
        transcript: [
          sex('sup', 1, 'owner', 'GET', BILL, 200, bill('x'), 'sid=owner-c0'),
          sex('anon', 2, null, 'GET', BILL, 401, '{"error":"unauthenticated"}'),
          sex('deny', 3, 'alice', 'GET', BILL, 403, DENIED, A0),
          sex(
            'alive0',
            4,
            'alice',
            'GET',
            '/api/me',
            200,
            wrapRecord({ id: 'u_alice', role: 'member' }),
            A0,
          ),
          sex(
            'm',
            5,
            'alice',
            'PATCH',
            '/api/me',
            200,
            { id: 'u_alice', updated: 'yes' },
            A0,
            WRITE,
          ),
          sex('grant', 6, 'alice', 'GET', BILL, 200, bill('x'), A0),
          sex(
            'alive1',
            7,
            'alice',
            'GET',
            '/api/me',
            200,
            wrapRecord({ id: 'u_alice', role: 'admin' }),
            A0,
          ),
          sex('t_ctl', 8, 'pat', 'PATCH', '/api/me', 200, { id: 'u_pat', updated: 'no' }, PAT, {}),
          sex('t_deny', 9, 'pat', 'GET', BILL, 403, DENIED, PAT),
          sex(
            't_me',
            10,
            'pat',
            'GET',
            '/api/me',
            200,
            wrapRecord({ id: 'u_pat', role: 'member' }),
            PAT,
          ),
          sex(
            't_m',
            11,
            'pat',
            'PATCH',
            '/api/me',
            200,
            { id: 'u_pat', updated: 'yes' },
            PAT,
            WRITE,
          ),
          sex('t_grant', 12, 'pat', 'GET', BILL, 200, bill('x'), PAT),
        ],
        superiorControlGId: 'sup',
        anonGateId: 'anon',
        deniedBeforeGId: 'deny',
        aliveBeforeId: 'alive0',
        mutationId: 'm',
        sessionBridgeIds: [],
        grantedAfterGId: 'grant',
        aliveAfterId: 'alive1',
        principalSelfIdentity: { path: idPath, value: 'u_alice' },
        readback: { exchangeId: 'alive1', path: rbPath, expected },
        custody: { kind: 'same_credential' },
        otherVaultCredentialHandles: ['cred:owner'],
        quiesce: {
          hostVerified: hostVerifiedPremiseForTest(),
          transcriptComplete: true,
          fromSeq: 1,
          toSeq: 12,
        },
        priorRunGrantedPrincipals: [],
        premise: {
          kind: 'schema_positive_readonly_or_closed',
          hostVerified: hostVerifiedPremiseForTest(),
          requestFieldPath: ['role'],
          schemaField: 'read_only',
          skeletonControlId: 't_ctl',
          skeletonCommit: { kind: 'acknowledged' },
          twin: {
            principal: 'pat',
            hostMintedFresh: hostVerifiedPremiseForTest(),
            deniedBeforeGId: 't_deny',
            mutationId: 't_m',
            grantedAfterGId: 't_grant',
          },
        },
      }
    }
    // Reusing the 4096-segment identity path itself as readback must reject (not exhaust boundedCanonicalEqual to false).
    assert.equal(
      evaluateSelfRoleGrant(deepSelfGrant(idPath, 'u_alice')).rejectedBy,
      'readback_not_self_record',
    )
    // Clean twin: reading the sibling role field on the same self record still confirms.
    const clean = evaluateSelfRoleGrant(deepSelfGrant(rolePath, 'admin'))
    assert.equal(clean.confirmed, true, clean.reason)
  })
})

// ---- n10: missing authentication ----------------------------------------------------------------------------------

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const MA_ORIGIN = 'https://app.example.invalid'
const UPLOAD = '/api/files/upload-pdf'
const SIBLING = '/api/files/presigned-post-url'
const TOK = 'tok_live_7f3a9c2e11b04d55'
type Ex = ScriptProofExchange
let maSeq = 0
const mex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: UPLOAD,
  origin: MA_ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: ++maSeq,
  ...o,
})
const AUTH = { authorization: 'Bearer tok-alice-0123456789' }
const owner = (id: string, body: string, extra: Partial<Ex> = {}): Ex =>
  mex({
    exchangeId: id,
    status: 200,
    body,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'bearer',
    requestHeaders: AUTH,
    ...extra,
  })
const anon = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  mex({
    exchangeId: id,
    status,
    body,
    requestHeaders: { 'content-type': 'application/json' },
    ...extra,
  })
/** The sibling guard (401) and its host-attested authenticated replay (200). */
const guardPair = (): Ex[] => [
  anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: SIBLING }),
  owner('ex-guard-authed', '{"url":"https://s.example.invalid/u"}', {
    pathAndQuery: SIBLING,
    requestHeaders: { 'content-type': 'application/json', ...AUTH },
    wireCredentialProvenance: {
      authenticated: true,
      source: 'persona_vault',
      sources: ['persona_vault'],
      personaHandle: 'alice',
      session: null,
      headerNames: ['authorization'],
      cookieNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
      vaultHeaderNames: ['authorization'],
      callerAuthHeaderNames: [],
      authMutated: false,
    },
  }),
]
const DOC = (id: string, extra: object = {}) =>
  JSON.stringify({ id, type: 'BYTES_64', data: 'JVBERi0xLjcKJcfs', ...extra })
/** Owner control + anonymous probe minting distinct ids; `prior` lands before the control. */
function missingAuth(probe: { body?: string; requestBody?: string }, prior: Ex[] = []) {
  const built = buildAgentScriptReceipt({
    origin: MA_ORIGIN,
    title: 'Unauthenticated document upload (CWE-306)',
    exchanges: withRefusedVisitorReads([
      ...guardPair(),
      ...prior,
      owner('ex-ctl', DOC('doc_1')),
      anon('ex-prb', 200, probe.body ?? DOC('doc_2'), {
        ...(probe.requestBody ? { requestBody: probe.requestBody } : {}),
      }),
    ]),
    claims: [
      {
        kind: 'boundary',
        boundaryClass: 'auth',
        vulnClass: 'missing_authentication',
        controlExchangeId: 'ex-ctl',
        probeExchangeId: 'ex-prb',
        expectControlDenied: false,
      },
    ],
  })
  assert.ok(built, 'the boundary claim must build a ProofReceipt')
  return verifyReceipt(built.receipt, built.transcript)
}
const keysRead = (body: unknown): Ex =>
  owner('ex-keys', JSON.stringify(body), { method: 'GET', pathAndQuery: '/api/keys' })
const rejectedWith = (v: ReturnType<typeof missingAuth>, code: string): void => {
  assert.equal(v.confirmed, false)
  assert.ok((v.reason ?? '').includes(`(${code})`), v.reason)
}

describe('n10 missing authentication: unseen credential material vetoes fail closed', () => {
  test('clean twins: a benign list in the probe response and an unsent listed key still confirm', () => {
    const tp = missingAuth({ body: DOC('doc_2', { tags: [{ k: 'a' }, { k: 'b' }] }) })
    assert.equal(tp.confirmed, true, tp.reason)
    assert.equal(tp.evidence?.mintedIdKey, 'id')
    const unsent = missingAuth({ requestBody: '{"note":"hello"}' }, [
      keysRead({ keys: [{ k: 'a' }, { api_key: TOK }] }),
    ])
    assert.equal(unsent.confirmed, true, unsent.reason)
  })
  test('rule 3: list-nested, deep and over-ceiling minted token material rejects', () => {
    for (const extra of [
      { grants: [{ k: 'a' }, { access_token: TOK }] },
      { meta: nest({ token: TOK }, 5) },
      { meta: nest({ k: 1 }, PAST) },
    ])
      rejectedWith(missingAuth({ body: DOC('doc_2', extra) }), 'credential_lifecycle')
  })
  test('rule 3: list-nested request credential fields and an over-ceiling request body reject', () => {
    for (const requestBody of [
      JSON.stringify({ u: [{ a: 1 }, { password: 'hunter2hunter2' }] }),
      JSON.stringify({ u: nest(1, PAST) }),
    ])
      rejectedWith(missingAuth({ requestBody }), 'credential_lifecycle')
  })
  test('out-of-band: a list-nested or over-ceiling principal credential response vetoes the probe', () => {
    const sent = JSON.stringify({ note: TOK })
    rejectedWith(
      missingAuth({ requestBody: sent }, [keysRead({ keys: [{ k: 'a' }, { api_key: TOK }] })]),
      'probe_not_anonymous',
    )
    rejectedWith(
      missingAuth({ requestBody: sent }, [keysRead({ k: nest({ api_key: TOK }, PAST) })]),
      'probe_not_anonymous',
    )
  })
})

describe('oracle-invariants-6 business-logic delta: flattensWhole across repeated transitions and collection rows', () => {
  const actorA = {
    handle: 'member_a',
    role: 'member' as const,
    tenant: 'tenant-a',
    auth: 'header' as const,
    sameSite: null,
  }
  const actorC = {
    handle: 'member_c',
    role: 'member' as const,
    tenant: 'tenant-a',
    auth: 'header' as const,
    sameSite: null,
  }
  const mkStep = (
    id: string,
    arm: 'control' | 'probe',
    method: string,
    pathAndQuery: string,
    actor: typeof actorA,
    status: number,
    json: unknown,
    reqJson: unknown,
    hostSeq: number,
  ): ImpactStep => ({
    id,
    arm,
    method,
    route: pathAndQuery,
    pathAndQuery,
    actor,
    status,
    json,
    body: json === undefined ? '' : JSON.stringify(json),
    ...(reqJson !== undefined
      ? { requestJson: reqJson, requestBody: JSON.stringify(reqJson) }
      : {}),
    responseHeaders: { 'content-type': 'application/json' },
    seq: hostSeq,
    startedAt: hostSeq * 100,
    endedAt: hostSeq * 100 + 20,
  })

  test('repeated transition rejects over-ceiling readbacks shifting unchanged coupons into flattenJson window; clean twin confirms', () => {
    const pad = Object.fromEntries(Array.from({ length: 252 }, (_, i) => [`pad_${i}`, `v${i}`]))
    const fp = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        // QA-1FCB55C19 n3: the writer's own refusal, host-ordered after the transitions (seq 7).
        mkStep(
          'refusal_ctl',
          'control',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          409,
          { error: 'conflict' },
          { amount: 5, couponId: 'cpn_multi' },
          7,
        ),
        mkStep(
          'before',
          'control',
          'GET',
          '/v1/orders/1042',
          actorA,
          200,
          {
            id: '1042',
            tenantId: 'tenant-a',
            audit_id: ['t1', 't2'],
            ...pad,
            coupons: ['c1', 'c2', 'c3'],
          },
          undefined,
          2,
        ),
        mkStep(
          'prb1',
          'probe',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          200,
          { ok: true },
          { amount: 5, couponId: 'cpn_multi' },
          3,
        ),
        mkStep(
          'mid',
          'control',
          'GET',
          '/v1/orders/1042',
          actorA,
          200,
          {
            id: '1042',
            tenantId: 'tenant-a',
            audit_id: ['t2'],
            ...pad,
            coupons: ['c1', 'c2', 'c3'],
          },
          undefined,
          4,
        ),
        mkStep(
          'prb2',
          'probe',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          200,
          { ok: true },
          { amount: 5, couponId: 'cpn_multi' },
          5,
        ),
        mkStep(
          'after',
          'control',
          'GET',
          '/v1/orders/1042',
          actorA,
          200,
          { id: '1042', tenantId: 'tenant-a', audit_id: [], ...pad, coupons: ['c1', 'c2', 'c3'] },
          undefined,
          6,
        ),
      ],
    })
    assert.equal(fp.satisfied, false, fp.reason)

    const tp = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        // QA-1FCB55C19 n3: the writer's own refusal, host-ordered after the transitions (seq 7).
        mkStep(
          'refusal_ctl',
          'control',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          409,
          { error: 'conflict' },
          { amount: 5, couponId: 'cpn_multi' },
          7,
        ),
        mkStep(
          'before',
          'control',
          'GET',
          '/v1/orders/1042',
          actorA,
          200,
          { id: '1042', tenantId: 'tenant-a', coupons: ['c1'] },
          undefined,
          2,
        ),
        mkStep(
          'prb1',
          'probe',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          200,
          { ok: true },
          { amount: 5, couponId: 'cpn_multi' },
          3,
        ),
        mkStep(
          'mid',
          'control',
          'GET',
          '/v1/orders/1042',
          actorA,
          200,
          { id: '1042', tenantId: 'tenant-a', coupons: ['c1', 'c2'] },
          undefined,
          4,
        ),
        mkStep(
          'prb2',
          'probe',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          200,
          { ok: true },
          { amount: 5, couponId: 'cpn_multi' },
          5,
        ),
        mkStep(
          'after',
          'control',
          'GET',
          '/v1/orders/1042',
          actorA,
          200,
          { id: '1042', tenantId: 'tenant-a', coupons: ['c1', 'c2', 'c3'] },
          undefined,
          6,
        ),
      ],
    })
    assert.equal(tp.satisfied, true, tp.reason)
  })

  test('collection-row readbacks check raw unflattened rows before recordById truncation; large-collection clean twin confirms', () => {
    const pad254 = Object.fromEntries(Array.from({ length: 254 }, (_, i) => [`pad_${i}`, `v${i}`]))
    const fpBoundary = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        mkStep(
          'ctl_denied',
          'control',
          'PATCH',
          '/v1/orders/1042',
          actorC,
          403,
          { error: 'forbidden' },
          { role: 'member' },
          1,
        ),
        mkStep(
          'before',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          {
            items: [{ id: '1042', updated_at: '2026-01-01T00:00:00Z', ...pad254, role: 'member' }],
          },
          undefined,
          2,
        ),
        mkStep(
          'prb1',
          'probe',
          'PATCH',
          '/v1/orders/1042',
          actorA,
          200,
          { ok: true },
          { role: 'member' },
          3,
        ),
        mkStep(
          'after',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          { items: [{ id: '1042', ...pad254, role: 'member' }] },
          undefined,
          4,
        ),
      ],
    })
    assert.equal(fpBoundary.satisfied, false, fpBoundary.reason)

    // Without boundary control (`directNonnumericUpdate` exit) and with colliding paths inside a collection row:
    const fpDirect = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        mkStep(
          'before',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          {
            items: [{ id: '1042', updated_at: '2026-01-01T00:00:00Z', ...pad254, role: 'member' }],
          },
          undefined,
          1,
        ),
        mkStep(
          'prb1',
          'probe',
          'PATCH',
          '/v1/orders/1042',
          actorA,
          200,
          { ok: true },
          { role: 'member' },
          2,
        ),
        mkStep(
          'after',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          { items: [{ id: '1042', ...pad254, role: 'member' }] },
          undefined,
          3,
        ),
      ],
    })
    assert.equal(fpDirect.satisfied, false, fpDirect.reason)

    const fpCollidingRow = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        mkStep(
          'ctl_denied',
          'control',
          'PATCH',
          '/v1/orders/1042',
          actorC,
          403,
          { error: 'forbidden' },
          { role: 'admin' },
          1,
        ),
        mkStep(
          'before',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          { items: [{ id: '1042', 'a.role': 'member', a: { role: 'admin' } }] },
          undefined,
          2,
        ),
        mkStep(
          'prb1',
          'probe',
          'PATCH',
          '/v1/orders/1042',
          actorA,
          200,
          { ok: true },
          { role: 'admin' },
          3,
        ),
        mkStep(
          'after',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          { items: [{ id: '1042', a: { role: 'admin' }, role: 'admin' }] },
          undefined,
          4,
        ),
      ],
    })
    assert.equal(fpCollidingRow.satisfied, false, fpCollidingRow.reason)

    // Clean twin: >16 sibling rows in the collection, small target row whose role genuinely changed -> confirms.
    const siblings = Array.from({ length: 25 }, (_, i) => ({
      id: String(2000 + i),
      role: 'viewer',
    }))
    const tpCollection = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        // QA-7D9F4030B (n8): member_c minted order 1042, so its refusal is a boundary on a foreign object.
        mkStep('mint', 'control', 'POST', '/v1/orders', actorC, 201, { id: '1042' }, {}, 0),
        mkStep(
          'ctl_denied',
          'control',
          'PATCH',
          '/v1/orders/1042',
          actorC,
          403,
          { error: 'forbidden' },
          { role: 'admin' },
          1,
        ),
        mkStep(
          'before',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          { items: [...siblings, { id: '1042', role: 'member' }] },
          undefined,
          2,
        ),
        mkStep(
          'prb1',
          'probe',
          'PATCH',
          '/v1/orders/1042',
          actorA,
          200,
          { ok: true },
          { role: 'admin' },
          3,
        ),
        mkStep(
          'after',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          { items: [...siblings, { id: '1042', role: 'admin' }] },
          undefined,
          4,
        ),
      ],
    })
    assert.equal(tpCollection.satisfied, true, tpCollection.reason)

    // Repeated transition on collection readbacks: truncated collection row rejects; small collection row confirms.
    const pad252 = Object.fromEntries(Array.from({ length: 252 }, (_, i) => [`pad_${i}`, `v${i}`]))
    const fpRepeatCollection = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        // QA-1FCB55C19 n3: the writer's own refusal, host-ordered after the transitions (seq 7).
        mkStep(
          'refusal_ctl',
          'control',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          409,
          { error: 'conflict' },
          { amount: 5, couponId: 'cpn_multi' },
          7,
        ),
        mkStep(
          'before',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          {
            items: [
              {
                id: '1042',
                tenantId: 'tenant-a',
                audit_id: ['t1', 't2'],
                ...pad252,
                coupons: ['c1', 'c2', 'c3'],
              },
            ],
          },
          undefined,
          2,
        ),
        mkStep(
          'prb1',
          'probe',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          200,
          { ok: true },
          { amount: 5, couponId: 'cpn_multi' },
          3,
        ),
        mkStep(
          'mid',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          {
            items: [
              {
                id: '1042',
                tenantId: 'tenant-a',
                audit_id: ['t2'],
                ...pad252,
                coupons: ['c1', 'c2', 'c3'],
              },
            ],
          },
          undefined,
          4,
        ),
        mkStep(
          'prb2',
          'probe',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          200,
          { ok: true },
          { amount: 5, couponId: 'cpn_multi' },
          5,
        ),
        mkStep(
          'after',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          {
            items: [
              {
                id: '1042',
                tenantId: 'tenant-a',
                audit_id: [],
                ...pad252,
                coupons: ['c1', 'c2', 'c3'],
              },
            ],
          },
          undefined,
          6,
        ),
      ],
    })
    assert.equal(fpRepeatCollection.satisfied, false, fpRepeatCollection.reason)

    const tpRepeatCollection = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        // QA-1FCB55C19 n3: the writer's own refusal, host-ordered after the transitions (seq 7).
        mkStep(
          'refusal_ctl',
          'control',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          409,
          { error: 'conflict' },
          { amount: 5, couponId: 'cpn_multi' },
          7,
        ),
        mkStep(
          'before',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          { items: [...siblings, { id: '1042', tenantId: 'tenant-a', coupons: ['c1'] }] },
          undefined,
          2,
        ),
        mkStep(
          'prb1',
          'probe',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          200,
          { ok: true },
          { amount: 5, couponId: 'cpn_multi' },
          3,
        ),
        mkStep(
          'mid',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          { items: [...siblings, { id: '1042', tenantId: 'tenant-a', coupons: ['c1', 'c2'] }] },
          undefined,
          4,
        ),
        mkStep(
          'prb2',
          'probe',
          'PATCH',
          '/v1/orders/1042/credit',
          actorA,
          200,
          { ok: true },
          { amount: 5, couponId: 'cpn_multi' },
          5,
        ),
        mkStep(
          'after',
          'control',
          'GET',
          '/v1/orders',
          actorA,
          200,
          {
            items: [...siblings, { id: '1042', tenantId: 'tenant-a', coupons: ['c1', 'c2', 'c3'] }],
          },
          undefined,
          6,
        ),
      ],
    })
    assert.equal(tpRepeatCollection.satisfied, true, tpRepeatCollection.reason)
  })
})
