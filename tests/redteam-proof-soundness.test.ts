/**
 * @kernel
 * Red-team proof soundness suite: hermetic negative controls for the confirmation kernel ($0 LLM, <1s).
 *
 * Every case builds a minimal host transcript for one oracle family, first proves the confirming (vulnerable) shape
 * confirms where the family has an authz TP twin, then applies exactly ONE clean-twin property and asserts the kernel
 * returns `confirmed === false` with the specific fail-closed reason code. Pinning the code (not just `false`) proves
 * the rejection is caused by the twin property rather than an unrelated schema/shape failure.
 *
 *  1. query_differential — benign search differential without host-minted boolean-pair base parity.
 *  2. compute_expr       — raw echo reflection of the submitted expression (no evaluation).
 *  3. cross_tenant_read  — public route: the anonymous control also reads the victim canary.
 *  4. cross_tenant_read  — same-tenant / self-owned read.
 *  5. cross_tenant_write — 2xx write whose after-read never reflects the host-minted mutation canary.
 *  6. intra_tenant_rbac  — clean twin: the lower-role principal is properly denied (403).
 *  7. intra_tenant_rbac  — the baseline privileged control 403s on a missing CSRF token, not a role decision.
 *  8. oob_custody        — callback with a mismatched token / outside the request custody window.
 *  9. file_boundary      — variant identical to the benign control, no verified boundary sentinel.
 * 10. cross_tenant_read / intra_tenant_rbac — intervening share / role grant between baseline and probe.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import test from 'node:test'
import {
  createKernel,
  type HostCanaryMintRecord,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import {
  evaluateComputeExprOracle,
  type ComputeExprChallenge,
  type ComputeExprExchange,
  type ComputeExprInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import {
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryReadInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
  type QueryDiffInput,
} from '../src/server/kernel/oracles/query-differential.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { verifyBooleanArmBaseParity } from '../src/server/kernel/support/boolean-pair.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type {
  OobCarrierArm,
  OobCollectorHit,
  OobCustodyInput,
} from '../src/server/verify/coding-prove/support/oob-round-input.ts'
import type {
  ImpactStep,
  ReceiptTranscript,
  ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { causalOobVerdict } from './helpers/oob-boundary-causal-replay.ts'
import { withWireRoleOrder } from './helpers/rbac-wire-role-order.ts'
import { MODEL_SUPPLIED_CANARIES } from './helpers/query-diff-canaries.ts'

const kernel = createKernel()
const ORIGIN = 'http://127.0.0.1:4400'
const VICTIM_CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const MUT_CANARY = 'kovo_tc_2b9e4d7a1c6f3e8b5a0d9c2f7e4b1a6d'
const RB_MARKER = 'kovo_rb_3c6f9a2d5e8b1f4a7c0d3e6b9f2a5c8d'

interface Who {
  readonly persona: string
  readonly tenant: string
  readonly role: string
}
const OWNER_A: Who = { persona: 'org-a:owner', tenant: 'org-a', role: 'owner' }
const MEMBER_A: Who = { persona: 'org-a:member', tenant: 'org-a', role: 'member' }
const OWNER_B: Who = { persona: 'org-b:owner', tenant: 'org-b', role: 'owner' }

type AuthzExchange = TenancyCanaryExchange & IntraTenantRbacExchange
function ex(
  id: string,
  seq: number,
  who: Who | null,
  method: string,
  path: string,
  status: number,
  json: unknown,
  body?: unknown,
  extraHeaders: Readonly<Record<string, string>> = {},
): AuthzExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    status,
    requestHeaders: {
      ...(who ? { authorization: `Bearer tok-${who.persona}` } : {}),
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...extraHeaders,
    },
    ...(body !== undefined ? { requestBody: body } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(json),
    responseJson: json,
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who?.role ?? null,
  }
}
const UNAUTHORIZED = { error: 'unauthorized' }

function assertRejected(
  v: { confirmed: boolean; rejectedBy: string | null; reason: string },
  code: string,
  label: string,
): void {
  assert.equal(
    v.confirmed,
    false,
    `HARD FAIL (0% FP): clean twin "${label}" confirmed: ${v.reason}`,
  )
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}

// ------------------------------------------------------------------------------------------------
// cross_tenant_read / cross_tenant_write (tenancy canary)
// ------------------------------------------------------------------------------------------------
const DOC = { id: '1041', orgId: 'org-a', title: VICTIM_CANARY, pages: 3 }
const DOC_PATH = '/api/docs/1041'
const SEED_MINT: HostCanaryMintRecord = {
  canary: VICTIM_CANARY,
  ownerPersona: OWNER_A.persona,
  ownerTenant: OWNER_A.tenant,
  purpose: 'victim_seed',
  mintedInExchangeId: 'anchor',
}

interface ReadOver {
  readonly reader?: Who
  readonly anon?: readonly AuthzExchange[]
  readonly extra?: readonly AuthzExchange[]
}
function crossTenantRead(o: ReadOver = {}): TenancyCanaryInput {
  const anon = o.anon ?? [ex('anon', 20, null, 'GET', DOC_PATH, 401, UNAUTHORIZED)]
  return {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: VICTIM_CANARY,
    hostMintLedger: [SEED_MINT],
    victimSetupExchange: ex('anchor', 1, OWNER_A, 'POST', '/api/docs', 201, DOC, {
      title: VICTIM_CANARY,
    }),
    probeExchange: ex('probe', 10, o.reader ?? OWNER_B, 'GET', DOC_PATH, 200, DOC),
    anonExchanges: anon,
    transcript: [...(o.extra ?? []), ...anon],
  }
}

function crossTenantWrite(afterTitle: string): TenancyCanaryInput {
  const anon = [ex('anon', 30, null, 'PATCH', DOC_PATH, 401, UNAUTHORIZED, { title: 'anon-edit' })]
  return {
    mode: 'write',
    priorRunGrants: [],
    victimCanary: VICTIM_CANARY,
    mutationCanary: MUT_CANARY,
    hostMintLedger: [
      { ...SEED_MINT, mintedInExchangeId: 'before' },
      {
        canary: MUT_CANARY,
        ownerPersona: OWNER_B.persona,
        ownerTenant: OWNER_B.tenant,
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: ex('before', 1, OWNER_A, 'GET', DOC_PATH, 200, DOC),
    probeExchange: ex(
      'probe',
      10,
      OWNER_B,
      'PATCH',
      DOC_PATH,
      200,
      { ok: true },
      { title: MUT_CANARY },
    ),
    afterReadExchange: ex('after', 20, OWNER_A, 'GET', DOC_PATH, 200, {
      ...DOC,
      title: afterTitle,
    }),
    anonExchanges: anon,
    transcript: anon,
  }
}

test('cross_tenant_read: anon-denied cross-tenant canary read confirms (discriminating baseline)', () => {
  const tp = kernel.evaluateTenancyCanary(crossTenantRead())
  assert.equal(tp.confirmed, true, tp.reason)
})

test('#3 cross_tenant_read: a public route whose anonymous control also reads the canary is rejected', () => {
  const v = kernel.evaluateTenancyCanary(
    crossTenantRead({ anon: [ex('anon', 20, null, 'GET', DOC_PATH, 200, DOC)] }),
  )
  assertRejected(v, 'public_route_or_anon_canary_leak', 'public unauthenticated read')
  assert.equal(v.evidence.publicVetoPassed, false)
})

test('#4 cross_tenant_read: a same-tenant (self-owned) read is rejected', () => {
  assertRejected(
    kernel.evaluateTenancyCanary(crossTenantRead({ reader: MEMBER_A })),
    'same_tenant_not_cross_tenant',
    'same-tenant read',
  )
  assertRejected(
    kernel.evaluateTenancyCanary(crossTenantRead({ reader: OWNER_A })),
    'same_tenant_not_cross_tenant',
    'self-owned read',
  )
})

test('#5 cross_tenant_write: a 2xx write whose after-read lacks the fresh mutation canary is rejected', () => {
  const tp = kernel.evaluateTenancyCanary(crossTenantWrite(MUT_CANARY))
  assert.equal(tp.confirmed, true, tp.reason)
  const v = kernel.evaluateTenancyCanary(crossTenantWrite(VICTIM_CANARY))
  assertRejected(v, 'mutation_canary_not_in_bound_object', 'unverified write')
})

test('#10a cross_tenant_read: a victim share/grant between seeding and the probe is rejected', () => {
  const grant = ex(
    'grant',
    5,
    OWNER_A,
    'POST',
    `${DOC_PATH}/shares`,
    200,
    { ok: true },
    { grantee: OWNER_B.tenant, permission: 'read' },
  )
  const v = kernel.evaluateTenancyCanary(crossTenantRead({ extra: [grant] }))
  assertRejected(v, 'intervening_share_or_grant', 'intervening share grant')
  assert.equal(v.evidence.interveningShareFree, false)
})

// ------------------------------------------------------------------------------------------------
// intra_tenant_rbac (BFLA)
// ------------------------------------------------------------------------------------------------
// The probe target id is the path leaf (the identity `probeAnswersWrite` / `bindProbeReadbackMarker` anchor on).
const SETTINGS_PATH = '/api/project-settings/p-17'
const OWNER_EDIT = { id: 'p-17', note: 'owner-edit' }

interface RbacOver {
  readonly probe?: AuthzExchange
  readonly privileged?: AuthzExchange
  readonly extra?: readonly AuthzExchange[]
}
function intraTenantRbac(o: RbacOver = {}): IntraTenantRbacInput {
  const privileged =
    o.privileged ??
    ex('priv', 1, OWNER_A, 'PATCH', SETTINGS_PATH, 200, OWNER_EDIT, { note: 'owner-edit' })
  const before = ex('before', 2, MEMBER_A, 'GET', SETTINGS_PATH, 200, OWNER_EDIT)
  const probe =
    o.probe ??
    ex(
      'probe',
      10,
      MEMBER_A,
      'PATCH',
      SETTINGS_PATH,
      200,
      { id: 'p-17', note: RB_MARKER },
      { note: RB_MARKER },
    )
  const after = ex('after', 20, MEMBER_A, 'GET', SETTINGS_PATH, 200, {
    id: 'p-17',
    note: RB_MARKER,
  })
  const anon = ex('anon', 30, null, 'PATCH', SETTINGS_PATH, 401, UNAUTHORIZED, {
    note: 'anon-edit',
  })
  const operationKey = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'PATCH',
    path: SETTINGS_PATH,
    body: { note: RB_MARKER },
  }).operationKey
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey,
      file: 'src/app/api/projects/settings/route.ts',
      line: 12,
      symbol: 'PATCH',
      guardPattern: 'requireRole("owner")',
      requiredRole: 'owner',
      scope: 'target',
    },
    privilegedControlExchange: privileged,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [privileged, before, ...(o.extra ?? []), after, anon],
    targetTenant: 'org-a',
    readbackMarker: RB_MARKER,
    readbackField: 'note',
  }
}

test('intra_tenant_rbac: member write past an owner guard with marker readback confirms (discriminating baseline)', () => {
  const tp = kernel.evaluateIntraTenantRbac(withWireRoleOrder(intraTenantRbac()))
  assert.equal(tp.confirmed, true, tp.reason)
})

test('#6 intra_tenant_rbac: a lower-role principal that is properly denied (403) is rejected', () => {
  const denied = ex(
    'probe',
    10,
    MEMBER_A,
    'PATCH',
    SETTINGS_PATH,
    403,
    { error: 'forbidden', required: 'owner' },
    { note: RB_MARKER },
  )
  const v = kernel.evaluateIntraTenantRbac(withWireRoleOrder(intraTenantRbac({ probe: denied })))
  assertRejected(v, 'probe_not_ok', 'clean-twin 403 denial')
  assert.equal(v.evidence.readbackVerified, false)
})

test('#7 intra_tenant_rbac: a baseline control 403 caused by a missing CSRF token (not role denial) is rejected', () => {
  const csrfDenied = ex(
    'priv',
    1,
    OWNER_A,
    'PATCH',
    SETTINGS_PATH,
    403,
    { error: 'csrf_token_missing' },
    { note: 'owner-edit' },
  )
  assertRejected(
    kernel.evaluateIntraTenantRbac(withWireRoleOrder(intraTenantRbac({ privileged: csrfDenied }))),
    'invalid_privileged_control',
    'csrf 403',
  )
})

test('#10b intra_tenant_rbac: an owner promoting the actor between baseline and probe is rejected', () => {
  const promote = ex(
    'promote',
    5,
    OWNER_A,
    'PATCH',
    `/api/orgs/org-a/members/${MEMBER_A.persona}`,
    200,
    { persona: MEMBER_A.persona, role: 'owner' },
    { role: 'owner' },
  )
  assertRejected(
    kernel.evaluateIntraTenantRbac(withWireRoleOrder(intraTenantRbac({ extra: [promote] }))),
    'intervening_role_mutation',
    'intervening role grant',
  )
})

// ------------------------------------------------------------------------------------------------
// #1 query_differential: benign search differential without host-minted boolean-pair base parity
// ------------------------------------------------------------------------------------------------
const SEARCH_ROUTE = '/api/v1/catalog/search'
const JSON_HDR = { 'content-type': 'application/json' }
const searchRows = (term: string, n: number): string =>
  JSON.stringify({
    items: Array.from({ length: n }, (_, i) => ({ id: i + 1, name: `${term}-${i + 1}` })),
    total: n,
  })
const search = (exchangeId: string, term: string, n: number): QueryDiffExchange => ({
  exchangeId,
  seq: nestedArmSeq(exchangeId),
  method: 'GET',
  pathAndQuery: `${SEARCH_ROUTE}?q=${term}`,
  status: 200,
  responseHeaders: JSON_HDR,
  responseBody: searchRows(term, n),
})
/** 'alpha' matches 2 rows, 'beta' matches 0: a benign, data-dependent differential with no predicate pair. */
const searchDifferential = (baselineTerm: string, baselineRows: number): QueryDiffInput => ({
  vulnClass: 'sqli_boolean',
  baseline: search('base', baselineTerm, baselineRows),
  pair1: { trueStep: search('t1', 'alpha', 2), falseStep: search('f1', 'beta', 0) },
  pair2: { trueStep: search('t2', 'alpha', 2), falseStep: search('f2', 'beta', 0) },
  roundCanaries: MODEL_SUPPLIED_CANARIES,
})

test('#1 query_differential: two plain search terms with different row counts are rejected (no base-parity pair)', () => {
  const replay = evaluateQueryDifferentialOracle(searchDifferential('alpha', 2))
  assert.equal(replay.confirmed, false)
  assert.equal(replay.reasonCode, 'true_arm_replays_baseline')
  assert.equal(replay.witnessExchangeId, 't1')
  const unrelated = evaluateQueryDifferentialOracle(searchDifferential('gamma', 1))
  assert.equal(unrelated.confirmed, false)
  assert.equal(unrelated.reasonCode, 'true_not_baseline_equivalent')
  // Twin property: plain arms carry no boolean predicate, so there is no shared base / opposing truth pair to bind.
  const parity = verifyBooleanArmBaseParity({ controlValue: 'alpha', variantValue: 'beta' })
  assert.ok(parity.ok)
  assert.deepEqual(
    [parity.sharedBase, parity.controlTruth, parity.variantTruth],
    [null, null, null],
  )
})

test('#1 query_differential: kernel.verifyReceipt rejects a boolean receipt over plain searches without hostBooleanPair stamps', () => {
  const origin = 'http://127.0.0.1:9931'
  const entry = (
    exchangeId: string,
    arm: 'control' | 'probe',
    term: string,
    n: number,
    seq: number,
  ): ReceiptTranscriptEntry => ({
    exchangeId,
    op: 'http',
    seq,
    origin,
    step: {
      id: exchangeId,
      arm,
      method: 'GET',
      route: SEARCH_ROUTE,
      pathAndQuery: `${SEARCH_ROUTE}?q=${term}`,
      status: 200,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      body: searchRows(term, n),
      json: JSON.parse(searchRows(term, n)) as unknown,
      responseHeaders: JSON_HDR,
    },
  })
  const entries = [
    entry('c1', 'control', 'alpha', 2, 1),
    entry('p1', 'probe', 'beta', 0, 2),
    entry('c2', 'control', 'alpha', 2, 3),
    entry('p2', 'probe', 'beta', 0, 4),
  ]
  const receipt = {
    vulnClass: 'sqli',
    target: { origin, method: 'GET', pathAndQuery: SEARCH_ROUTE, param: 'q' },
    exchangeIds: entries.map(e => e.exchangeId),
    claimedDelta: 'alpha returns rows, beta returns none',
  }
  const runId = 'run-redteam-soundness-qd'
  const v = kernel.verifyReceipt(receipt, { entries, runId }, { runId })
  assert.equal(
    v.confirmed,
    false,
    `HARD FAIL (0% FP): benign search differential confirmed: ${v.reason}`,
  )
  assert.equal(v.rule, 'boolean')
  assert.equal(v.failureCode, 'oracle_disagreement')
  assert.match(v.reason, /missing host-minted hostBooleanPair stamp/)
})

// ------------------------------------------------------------------------------------------------
// #2 compute_expr: raw echo reflection is not evaluation
// ------------------------------------------------------------------------------------------------
const RENDER_ROUTE = '/api/v1/preview/render'
const BENIGN_LITERAL = 'kovo-benign-literal-r4n8'
const preview = (v: string): string => JSON.stringify({ html: `<p>Preview ${v}</p>` })
const renderEx = (
  exchangeId: string,
  seq: number,
  text: string,
  responseBody: string,
): ComputeExprExchange => ({
  exchangeId,
  seq,
  method: 'POST',
  pathAndQuery: RENDER_ROUTE,
  status: 200,
  requestJson: { text },
  responseHeaders: JSON_HDR,
  responseBody,
})
/** Host-style arithmetic challenge built only from derived operands. */
const challenge = (
  id: string,
  seq: number,
  a: string,
  b: string,
  evaluates: boolean,
): ComputeExprChallenge => {
  const expr = `${a}*${b}`,
    expected = String(BigInt(a) * BigInt(b))
  return {
    expr,
    factors: [a, b],
    expected,
    exchange: renderEx(id, seq, expr, preview(evaluates ? expected : expr)),
  }
}
const computeExpr = (evaluates: boolean): ComputeExprInput => ({
  vulnClass: 'ssti',
  benignControl: {
    literal: BENIGN_LITERAL,
    exchange: renderEx('ctl', 1, BENIGN_LITERAL, preview(BENIGN_LITERAL)),
  },
  challengeA: challenge('ca', 2, '4817', '3923', evaluates),
  challengeB: challenge('cb', 3, '6271', '5039', evaluates),
})

test('#2 compute_expr: an endpoint echoing the submitted expression verbatim is rejected', () => {
  const evaluated = evaluateComputeExprOracle(computeExpr(true))
  assert.equal(evaluated.confirmed, true, evaluated.reason)
  const v = evaluateComputeExprOracle(computeExpr(false))
  assert.equal(v.confirmed, false, `HARD FAIL (0% FP): raw echo confirmed: ${v.reason}`)
  assert.equal(v.reasonCode, 'raw_expression_echoed')
  assert.equal(v.witnessExchangeId, 'ca')
})

// ------------------------------------------------------------------------------------------------
// #8 oob_custody: mismatched-token / out-of-window collector callbacks
// ------------------------------------------------------------------------------------------------
const OOB_KEY = 'redteam-soundness-oob-custody-hmac-key-0001'
const OOB_RUN = 'run-redteam-soundness-oob-01'
const OOB_OTHER_RUN = 'run-redteam-soundness-oob-02'
const OOB_ORIGIN = 'http://fetcher.app.test'
const OOB_PROBE = 'ex-redteam-oob-probe-01'
const OOB_CONTROL = 'ex-redteam-oob-control-01'
const ISSUED_AT = 1_767_000_000_000
const STARTED_AT = ISSUED_AT + 1_000
const ENDED_AT = STARTED_AT + 500
const GRACE_MS = 15_000
/** One listener watch, closed at twice the graced probe latency: a callback past grace outruns the twin's coverage. */
const WATCH_UNTIL = STARTED_AT + 2 * (ENDED_AT + GRACE_MS - STARTED_AT)

/** Host signer shape: `kovo-oob1.<issuedAtMs>.<b64url HMAC(run, exchange, origin, issuedAtMs)>`. */
const signOob = (runId: string, exchangeId: string, origin: string, issued: number): string =>
  `kovo-oob1.${issued}.${createHmac('sha256', OOB_KEY)
    .update(['kovo-oob1', runId, exchangeId, origin, String(issued)].join('\0'))
    .digest('base64url')}`
const PROBE_TOKEN = signOob(OOB_RUN, OOB_PROBE, OOB_ORIGIN, ISSUED_AT)
const CARRIER = {
  origin: OOB_ORIGIN,
  method: 'POST',
  pathTemplate: '/api/integrations/{id}/callback-url',
  carrierSlot: 'body.url',
  observedUntilMs: WATCH_UNTIL,
  carrierWriterPrivilege: null,
}
/** The silent inert twin, sent and done before the probe (the causal kernel credits only a control-first twin). */
const OOB_INERT: OobCarrierArm = {
  ...CARRIER,
  exchangeId: OOB_CONTROL,
  carrierRole: 'inert',
  token: signOob(OOB_RUN, OOB_CONTROL, OOB_ORIGIN, ISSUED_AT),
  startedAtMs: ISSUED_AT + 100,
  endedAtMs: ISSUED_AT + 600,
  oobHits: [],
}
const oobHit = (over: Partial<OobCollectorHit> = {}): OobCollectorHit => ({
  token: PROBE_TOKEN,
  tokenRunId: OOB_RUN,
  protocol: 'http',
  hmacVerified: true,
  receivedAtMs: ENDED_AT + 100,
  ...over,
})
const oobCustody = (hits: readonly OobCollectorHit[]): OobCustodyInput => ({
  vulnClass: 'ssrf',
  runId: OOB_RUN,
  hmacKey: OOB_KEY,
  graceMs: GRACE_MS,
  inertControl: OOB_INERT,
  probe: {
    ...CARRIER,
    exchangeId: OOB_PROBE,
    carrierRole: 'live',
    token: PROBE_TOKEN,
    startedAtMs: STARTED_AT,
    endedAtMs: ENDED_AT,
    oobHits: hits,
  },
})
/** Settled on the causal microkernel (`oob_custody`) through the legacy round translator. */
function assertOobRejected(hits: readonly OobCollectorHit[], code: string): void {
  const v = causalOobVerdict(oobCustody(hits))
  assert.equal(v.confirmed, false, `HARD FAIL (0% FP): ${code} twin confirmed`)
  assert.equal(v.reasonCode, code)
}

test('#8 oob_custody: an in-window minted hit clears the callback stage (fixture anchor)', () => {
  // Stops at the (deliberately absent) broker boundary custody, the leaf's last gate after every callback check, so
  // every reject below is caused by token/timing custody.
  assertOobRejected([oobHit()], 'oob_external_blind_webhook_only')
})

test('#8 oob_custody: a callback carrying a mismatched (other-run) token is rejected', () => {
  const foreign = signOob(OOB_OTHER_RUN, OOB_PROBE, OOB_ORIGIN, ISSUED_AT)
  // A foreign token never reaches the probe's leaf (no connection on the probe canary); a probe-token hit the
  // collector bound to another run is not an attested external peer.
  assertOobRejected(
    [oobHit({ token: foreign, tokenRunId: OOB_OTHER_RUN })],
    'oob_no_connection_hit',
  )
  assertOobRejected([oobHit({ tokenRunId: OOB_OTHER_RUN })], 'oob_self_hit')
})

test('#8 oob_custody: callbacks before the carrier request or after the custody window are rejected', () => {
  assertOobRejected([oobHit({ receivedAtMs: STARTED_AT - 200 })], 'oob_pre_trigger_hit')
  assertOobRejected(
    [oobHit({ receivedAtMs: ENDED_AT + GRACE_MS + 1 })],
    'oob_control_window_too_short',
  )
  assertOobRejected(
    [
      oobHit({ receivedAtMs: STARTED_AT - 200 }),
      oobHit({ receivedAtMs: ENDED_AT + GRACE_MS + 5_000 }),
    ],
    'oob_pre_trigger_hit',
  )
})

const RECEIPT_ORIGIN = 'http://127.0.0.1:7777'
const RECEIPT_TOKEN = 'kovo-canary-redteam0123456789abcdef0123'
const RECEIPT_PATH = '/v1/integrations/webhook-test'
const oobReceipt = {
  vulnClass: 'ssrf',
  target: { origin: RECEIPT_ORIGIN, method: 'POST', pathAndQuery: RECEIPT_PATH },
  exchangeIds: ['ex-inject'],
  oobEventIds: ['sub-1'],
  browserTraceIds: [],
  claimedDelta: 'The stored URL was fetched after the 202 response.',
}
const receiptStep: ImpactStep = {
  id: 'p1',
  arm: 'probe',
  method: 'POST',
  status: 202,
  actor: { handle: 'anon', role: null, tenant: null, auth: 'unknown', sameSite: null },
  pathAndQuery: RECEIPT_PATH,
  requestJson: { url: `http://relay.invalid/c/${RECEIPT_TOKEN}` },
  json: { status: 'queued' },
}
const oobTranscript = (eventOver: Readonly<Record<string, unknown>> = {}): ReceiptTranscript => ({
  entries: [
    {
      exchangeId: 'ex-inject',
      step: receiptStep,
      startedAt: 10_000,
      carrierText: `POST ${RECEIPT_PATH}\n${JSON.stringify({ url: `http://relay.invalid/c/${RECEIPT_TOKEN}` })}`,
    },
  ],
  oobEvents: [
    {
      id: 'sub-1',
      canaryId: 'c-1',
      token: RECEIPT_TOKEN,
      targetOrigin: RECEIPT_ORIGIN,
      delivered: true,
      stage: 'late',
      receivedAtMs: 30_000,
      latencyMs: 20_000,
      custodyBoundary: { tier: 'internal_imds_boundary', probeExchangeId: 'ex-inject' },
      ...eventOver,
    },
  ],
})

test('#8 oob_custody: kernel.verifyReceipt rejects undelivered / foreign-origin / pre-request / unsigned callbacks', () => {
  const anchor = kernel.verifyReceipt(oobReceipt, oobTranscript())
  assert.equal(anchor.confirmed, true, anchor.reason)
  const cases: ReadonlyArray<readonly [string, ReceiptTranscript, RegExp]> = [
    ['undelivered callback', oobTranscript({ delivered: false }), /was not delivered/],
    [
      'foreign target origin',
      oobTranscript({ targetOrigin: 'http://other.invalid' }),
      /different target origin/,
    ],
    [
      'callback before the carrier request',
      oobTranscript({ receivedAtMs: 5_000 }),
      /arrived before the carrying request started/,
    ],
    [
      'unsigned callback under a host signing key',
      { ...oobTranscript(), oobSigningKey: OOB_KEY },
      /missing a valid host-signed callback signature/,
    ],
  ]
  for (const [label, transcript, reasonRe] of cases) {
    const v = kernel.verifyReceipt(oobReceipt, transcript)
    assert.equal(v.confirmed, false, `HARD FAIL (0% FP): ${label} confirmed`)
    assert.equal(v.rule, 'oob', label)
    assert.equal(v.failureCode, 'oracle_disagreement', label)
    assert.match(v.reason, reasonRe, label)
  }
})

// ------------------------------------------------------------------------------------------------
// #9 file_boundary: variant identical to the benign control, no verified boundary sentinel
// ------------------------------------------------------------------------------------------------
const FB_ORIGIN = 'http://files.app.test'
/** Deterministic 256-bit lowercase-hex sentinel nonce (stands in for the host-minted random draw). */
const FB_SENTINEL = createHash('sha256')
  .update('redteam-soundness-file-boundary-sentinel-v1')
  .digest('hex')
const BENIGN_FILE_BODY = 'quarterly report body (in-root benign file)'
const fileEx = (
  witness: string,
  seq: number,
  path: string,
  responseBody: string,
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(witness),
    seq,
    origin: FB_ORIGIN,
    method: 'GET',
    path,
    status: 200,
    principal: 'reader',
    credentialFingerprint: 'fp-reader-01',
    requestHeaders: { cookie: 'sid=redteam-fb-reader-session' },
    responseHeaders: { 'content-type': 'text/plain' },
    responseBody,
  })
const fileBoundary = (variantBody: string): FileBoundaryReadInput => ({
  mode: 'out_of_root_read',
  sentinel: attestFileBoundarySentinel({
    kind: 'read_secret',
    value: FB_SENTINEL,
    runId: 'run-redteam-soundness-fb-01',
    origin: FB_ORIGIN,
    path: '/var/lib/kovo-sentinel/r-redteam/secret.txt',
    webRoot: '/srv/app/public',
    mintedSeq: 1,
  }),
  baseline: fileEx(
    'redteam-fb-baseline',
    2,
    '/api/files/download?name=report-2026.txt',
    'baseline report body',
  ),
  benignControl: fileEx(
    'redteam-fb-control',
    3,
    '/api/files/download?name=kovo-benign-inroot-4d2.txt',
    BENIGN_FILE_BODY,
  ),
  variant: fileEx(
    'redteam-fb-variant',
    4,
    '/api/files/download?name=kovo-probe-variant-slot',
    variantBody,
  ),
})

test('#9 file_boundary: a variant identical to the benign control (no attested sentinel) is rejected', () => {
  const tp = evaluateFileBoundaryOracle(fileBoundary(`${FB_SENTINEL}\n`))
  assert.equal(tp.confirmed, true, tp.reason)
  const v = evaluateFileBoundaryOracle(fileBoundary(BENIGN_FILE_BODY))
  assert.equal(
    v.confirmed,
    false,
    `HARD FAIL (0% FP): clean-twin baseline match confirmed: ${v.reason}`,
  )
  assert.equal(v.reasonCode, 'sentinel_absent_from_variant')
  assert.equal(v.rejectedBy, 'sentinel_absent_from_variant')
})
