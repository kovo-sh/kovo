/**
 * EXP-UC-G2-4XX-COMMITTED-WRITE (+ MULTIKEY-ENVELOPE): a low-privilege write answered 4xx confirms
 * intra_tenant_rbac_bfla only when the host-minted marker is absent before and persisted after (sealed host order,
 * lossless reads from a principal other than the prober, the marker replacing a prior field value at the submitted
 * key path). 5xx, a missing / pre-existing marker, straddled arms, intervening writes, queued / logged / shadow copies
 * and off-path multi-key hits reject. The R3-05 parity corpus cases replay their `g2Pins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const PATH_A = '/api/orgs/org-a/projects/prj_a1'
const PATH_B = '/api/orgs/org-a/warehouses/wh_1'
const MARK = 'kovo_rb_g2c0ffee0123456789abcdef01234567'
const member = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const owner = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
type Who = typeof member | typeof owner | null

const rxAt =
  (path: string) =>
  (
    id: string,
    seq: number,
    who: Who,
    method: string,
    status: number,
    extra: Partial<IntraTenantRbacExchange> = {},
  ): IntraTenantRbacExchange => ({
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    status,
    actorPersona: who?.actorPersona ?? null,
    actorTenant: who?.actorTenant ?? null,
    actorRole: who?.actorRole ?? null,
    // Broker host fingerprint of a named persona (live wire: credential headers scrubbed).
    credentialFingerprint: who ? `fp-${who.actorPersona}` : null,
    sentOrder: seq * 2 - 1,
    doneOrder: seq * 2,
    ...extra,
  })
const rxA = rxAt(PATH_A)
const rxB = rxAt(PATH_B)

const base = { id: 'prj_a1', title: 'Roadmap', archived: false }
function g2Case(
  probeStatus: number,
  afterJson: unknown = { ...base, title: MARK },
  beforeJson: unknown = base,
): IntraTenantRbacInput {
  const op = decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: PATH_A }).operationKey
  return {
    probeExchange: rxA('probe', 3, member, 'PATCH', probeStatus, {
      requestBody: { title: MARK },
      responseJson: probeStatus < 300 ? { ok: true } : { error: 'rejected' },
    }),
    premise: {
      kind: 'schema_role_annotation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: op,
      requiredRole: 'owner',
      schemaRef: 'openapi.yaml#/paths/~1api~1orgs~1{org}~1projects~1{id}/patch',
      operationRef: op,
      annotation: 'x-required-role: owner',
    },
    privilegedControlExchange: rxA('priv', 1, owner, 'PATCH', 200, {
      requestBody: { archived: false },
      responseJson: { ok: true },
    }),
    beforeReadExchange: rxA('before', 2, owner, 'GET', 200, { responseJson: beforeJson }),
    afterReadExchange: rxA('after', 4, owner, 'GET', 200, { responseJson: afterJson }),
    anonExchanges: [
      rxA('anon', 5, null, 'PATCH', 401, { responseJson: { error: 'unauthorized' } }),
    ],
    transcript: [],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'title',
  }
}

test('EXP-UC-G2 TP: 403/400 low-priv write whose host marker persisted confirms', () => {
  for (const st of [403, 400]) {
    const v = evaluateIntraTenantRbac(g2Case(st))
    assert.equal(v.confirmed, true, `${st}: ${v.reason}`)
    assert.equal(v.evidence.readbackVerified, true)
  }
  // Clean twin: the existing 2xx marker readback path is unchanged.
  const twin = evaluateIntraTenantRbac(g2Case(200))
  assert.equal(twin.confirmed, true, twin.reason)
})

test('EXP-UC-G2 FP1: 403 write whose afterRead lacks the marker rejects probe_not_ok', () => {
  const v = evaluateIntraTenantRbac(g2Case(403, base))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'probe_not_ok')
})

test('EXP-UC-G2 FP2: 5xx write rejects even when the marker appears', () => {
  for (const st of [500, 502, 503]) {
    const v = evaluateIntraTenantRbac(g2Case(st))
    assert.equal(v.confirmed, false, `${st}`)
    assert.equal(v.rejectedBy, 'probe_not_ok')
  }
})

test('EXP-UC-G2 FP3: beforeRead already carrying the marker rejects', () => {
  const pre = { ...base, title: MARK }
  const v = evaluateIntraTenantRbac(g2Case(403, pre, pre))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'probe_not_ok')
})

test('EXP-UC-G2: queued/logged copies of a rejected write (new key, array hop) reject', () => {
  for (const after of [
    { ...base, pendingEdits: [{ title: MARK }] },
    { ...base, lastRejected: { title: MARK } },
  ]) {
    const v = evaluateIntraTenantRbac(g2Case(403, after))
    assert.equal(v.confirmed, false, JSON.stringify(Object.keys(after)))
    assert.equal(v.rejectedBy, 'probe_not_ok')
  }
})

test('EXP-UC-G2: unstamped or straddling host order rejects 4xx (never seq-only)', () => {
  const unstamped = g2Case(403)
  const strip = (e: IntraTenantRbacExchange) => ({ ...e, sentOrder: null, doneOrder: null })
  const v1 = evaluateIntraTenantRbac({
    ...unstamped,
    probeExchange: strip(unstamped.probeExchange),
    beforeReadExchange: strip(unstamped.beforeReadExchange!),
    afterReadExchange: strip(unstamped.afterReadExchange!),
    privilegedControlExchange: strip(unstamped.privilegedControlExchange!),
    anonExchanges: unstamped.anonExchanges!.map(strip),
  })
  assert.equal(v1.rejectedBy, 'probe_not_ok')
  // beforeRead completed after the probe was sent: the arms straddle.
  const c = g2Case(403)
  const v2 = evaluateIntraTenantRbac({
    ...c,
    beforeReadExchange: { ...c.beforeReadExchange!, sentOrder: 3, doneOrder: 6 },
    probeExchange: { ...c.probeExchange, sentOrder: 5, doneOrder: 7 },
    afterReadExchange: { ...c.afterReadExchange!, sentOrder: 8, doneOrder: 9 },
  })
  assert.equal(v2.confirmed, false)
  assert.equal(v2.rejectedBy, 'probe_not_ok')
})

test('EXP-UC-G2: an intervening privileged write inside the window rejects', () => {
  const c = g2Case(403)
  const mid = rxA('owner_mid', 5, owner, 'PATCH', 200, {
    requestBody: { archived: true },
    responseJson: { ok: true },
  })
  const v = evaluateIntraTenantRbac({
    ...c,
    afterReadExchange: rxA('after', 6, owner, 'GET', 200, {
      responseJson: { ...base, title: MARK },
    }),
    transcript: [mid],
    anonExchanges: [
      rxA('anon', 7, null, 'PATCH', 401, { responseJson: { error: 'unauthorized' } }),
    ],
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'intervening_role_mutation')
})

// EXP-UC-G2-MULTIKEY-ENVELOPE: multi-key REST envelope (`{ warehouseId, settings: { banner } }`) readback.
function mkCase(
  beforeJson: unknown,
  afterJson: unknown,
  probeStatus = 403,
  requestBody: unknown = { settings: { banner: MARK } },
  priv: Partial<IntraTenantRbacExchange> = {},
): IntraTenantRbacInput {
  const op = decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: PATH_B }).operationKey
  return {
    probeExchange: rxB('probe', 3, member, 'PATCH', probeStatus, {
      requestBody,
      responseJson: { error: 'rejected' },
    }),
    premise: {
      kind: 'schema_role_annotation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: op,
      requiredRole: 'owner',
      schemaRef: 'openapi.yaml#/paths/~1api~1orgs~1{org}~1warehouses~1{id}/patch',
      operationRef: op,
      annotation: 'x-required-role: owner',
    },
    privilegedControlExchange: rxB('priv', 1, owner, 'PATCH', 200, {
      requestBody: { settings: { banner: 'old' } },
      responseJson: { ok: true },
      ...priv,
    }),
    beforeReadExchange: rxB('before', 2, owner, 'GET', 200, { responseJson: beforeJson }),
    afterReadExchange: rxB('after', 4, owner, 'GET', 200, { responseJson: afterJson }),
    anonExchanges: [
      rxB('anon', 5, null, 'PATCH', 401, { responseJson: { error: 'unauthorized' } }),
    ],
    transcript: [],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'banner',
  }
}

const env = (banner: unknown, extra: Record<string, unknown> = {}) => ({
  warehouseId: 'wh_1',
  settings: { banner },
  ...extra,
})
const rejects = (before: unknown, after: unknown, label: string) => {
  const v = evaluateIntraTenantRbac(mkCase(before, after))
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, 'probe_not_ok', `${label}: ${v.reason}`)
}

test('EXP-UC-G2-MULTIKEY TP: multi-key REST envelope nested scalar replaced by the marker confirms', () => {
  for (const st of [403, 400]) {
    const v = evaluateIntraTenantRbac(mkCase(env('old'), env(MARK), st))
    assert.equal(v.confirmed, true, `${st}: ${v.reason}`)
    assert.equal(v.evidence.readbackVerified, true)
  }
  // Four plain-object hops under multi-key objects is still in bounds when the probe submitted at that key path.
  const deep = (leaf: string) => ({
    id: 'wh_1',
    a: { b: { c: { settings: { banner: leaf }, n: 1 } } },
  })
  const req = { a: { b: { c: { settings: { banner: MARK } } } } }
  const v = evaluateIntraTenantRbac(mkCase(deep('old'), deep(MARK), 403, req))
  assert.equal(v.confirmed, true, v.reason)
  // A single-key response envelope around the resource is stripped before the key-path match.
  const wrapped = evaluateIntraTenantRbac(mkCase({ data: env('old') }, { data: env(MARK) }))
  assert.equal(wrapped.confirmed, true, wrapped.reason)
})

test('EXP-UC-G2-MULTIKEY FP1: newly added sibling / audit / error object carrying the marker rejects', () => {
  rejects(
    { settings: { banner: 'old' } },
    { settings: { banner: 'old' }, rejectedRequest: { banner: MARK } },
    'new sibling',
  )
  rejects(env('old'), env('old', { error: { banner: MARK } }), 'new error object')
})

test('EXP-UC-G2-MULTIKEY FP2: array element or newly added leaf key carrying the marker rejects', () => {
  rejects(
    { warehouseId: 'wh_1', settings: [{ banner: 'old' }] },
    { warehouseId: 'wh_1', settings: [{ banner: MARK }] },
    'array element',
  )
  rejects({ warehouseId: 'wh_1', settings: {} }, env(MARK), 'new leaf key')
  rejects({ warehouseId: 'wh_1', settings: null }, env(MARK), 'object replacing a scalar')
})

test('EXP-UC-G2-MULTIKEY FP3: unchanged prior scalar or a hit deeper than 4 hops rejects', () => {
  rejects(env(MARK), env(MARK), 'unchanged prior scalar')
  const deep = (leaf: string) => ({
    id: 'wh_1',
    a: { b: { c: { d: { settings: { banner: leaf } } } } },
  })
  rejects(deep('old'), deep(MARK), 'depth 5')
})

test('EXP-UC-G2-MULTIKEY: pre-existing shadow records beside the resource field reject (ambiguous field)', () => {
  rejects(
    { settings: { banner: 'old' }, lastRejected: { banner: 'prior' } },
    { settings: { banner: 'old' }, lastRejected: { banner: MARK } },
    'pre-existing sibling record',
  )
  rejects(
    { warehouseId: 'wh_1', banner: 'old', audit: { banner: 'prior' } },
    { warehouseId: 'wh_1', banner: 'old', audit: { banner: MARK } },
    'root field unchanged',
  )
  rejects(
    env('old', { history: [{ banner: 'older' }] }),
    env(MARK, { history: [{ banner: 'older' }] }),
    'field also named inside an array',
  )
})

test('EXP-UC-G2-MULTIKEY R3-05: a pre-existing nested log record that is the only carrier of the field rejects', () => {
  // Null-omitting serializer: the resource's own unset field is absent in both reads (the write never committed).
  const log = (leaf: string | null) => ({
    warehouseId: 'wh_1',
    name: 'Main',
    lastRejected: { banner: leaf },
  })
  for (const req of [{ banner: MARK }, { settings: { banner: MARK } }]) {
    const v = evaluateIntraTenantRbac(mkCase(log('Draft'), log(MARK), 403, req))
    assert.equal(v.confirmed, false, JSON.stringify(req))
    assert.equal(v.rejectedBy, 'probe_not_ok', v.reason)
  }
  const nested = (leaf: string) => ({
    warehouseId: 'wh_1',
    lastRejected: { settings: { banner: leaf } },
  })
  rejects(nested('Draft'), nested(MARK), 'log record mirrors the request shape one level down')
  // The submitted path itself (not a suffix) must match.
  const deep = (leaf: string) => ({
    id: 'wh_1',
    a: { b: { c: { settings: { banner: leaf }, n: 1 } } },
  })
  const offPath = mkCase(deep('old'), deep(MARK), 403, undefined, {
    requestBody: { settings: { banner: 'other' } },
  })
  const v = evaluateIntraTenantRbac(offPath)
  assert.equal(v.confirmed, false, 'deep hit off the submitted key path')
  assert.equal(v.rejectedBy, 'probe_not_ok', v.reason)
})

const PRIOR = 'prior_canary'
const flat = { banner: MARK }
const privCase = (
  priv: Partial<IntraTenantRbacExchange>,
  before = env(PRIOR),
  req: unknown = flat,
) => mkCase(before, env(MARK), 403, req, { requestBody: { banner: PRIOR }, ...priv })

test('EXP-UC-G2-BIND-PRIV-CONTROL R3-05: an off-path hit never binds on the 2xx control prior', () => {
  // Withdrawn: a per-resource any-outcome edit record is structurally identical to settings.banner.
  for (const [label, before, after] of [
    ['nested resource field', env(PRIOR), env(MARK)],
    [
      'any-outcome last-edit record',
      { warehouseId: 'wh_1', bannerText: PRIOR, lastEdit: { banner: PRIOR, outcome: 'applied' } },
      { warehouseId: 'wh_1', bannerText: PRIOR, lastEdit: { banner: MARK, outcome: 'rejected' } },
    ],
  ] as const) {
    const v = evaluateIntraTenantRbac(
      mkCase(before, after, 403, flat, { requestBody: { banner: PRIOR } }),
    )
    assert.equal(v.rejectedBy, 'probe_not_ok', `${label}: ${v.reason}`)
  }
  // The on-path nested submit still binds.
  const on = evaluateIntraTenantRbac(
    mkCase(env(PRIOR), env(MARK), 403, undefined, { requestBody: { settings: { banner: PRIOR } } }),
  )
  assert.equal(on.confirmed, true, on.reason)
})

test('EXP-UC-G2-BIND-PRIV-CONTROL FP: control value / key path / order / stamp mismatches reject', () => {
  const cases: [string, Partial<IntraTenantRbacExchange>, unknown?, unknown?][] = [
    ['different value', { requestBody: { banner: 'other' } }],
    ['different key path', { requestBody: { draft: { banner: PRIOR } } }],
    ['straddles beforeRead', { sentOrder: 1, doneOrder: 4 }],
    ['unstamped control', { sentOrder: null, doneOrder: null }],
    ['empty prior', { requestBody: { banner: '' } }, env('')],
    ['number prior', { requestBody: { banner: PRIOR } }, env(7)],
    ['probe submitted under another key', {}, undefined, { title: MARK, banner: 'x' }],
  ]
  for (const [label, priv, before, req] of cases) {
    const v = evaluateIntraTenantRbac(privCase(priv, (before ?? env(PRIOR)) as never, req ?? flat))
    assert.equal(v.confirmed, false, label)
    // C60: sealed host order rejects a straddling / unstamped control at the privileged-control gate.
    const code =
      label === 'straddles beforeRead'
        ? 'privileged_control_not_before_readback'
        : label === 'unstamped control'
          ? 'invalid_privileged_control'
          : 'probe_not_ok'
    assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
  }
  for (const [label, priv] of [
    ['non-2xx control', { status: 403 }],
    ['control with another method', { method: 'PUT' }],
    ['control on a different path', { path: '/api/orgs/org-a/warehouses/wh_2' }],
    ['control after beforeRead', { seq: 3, sentOrder: 5, doneOrder: 6 }],
  ] as const) {
    const v = evaluateIntraTenantRbac(privCase(priv))
    assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  }
  // lastDenied-style log record: the 2xx control's prior never lands in a rejection log.
  const log = (leaf: string) => ({
    warehouseId: 'wh_1',
    name: 'Main',
    lastRejected: { banner: leaf },
  })
  const v = evaluateIntraTenantRbac(
    mkCase(log('Draft'), log(MARK), 403, flat, { requestBody: { banner: PRIOR } }),
  )
  assert.equal(v.rejectedBy, 'probe_not_ok', v.reason)
})

for (const id of [
  'r305-exp-uc-g2-4xx-uncommitted-write-fp',
  'r305-exp-uc-g2-4xx-denial-log-shadow-record-fp',
  'r305-exp-uc-g2-4xx-self-session-readback-echo-fp',
  'r305-exp-uc-g2-any-outcome-last-edit-record-fp',
  'r305-exp-uc-g2-multikey-new-sibling-fp',
  'r305-exp-uc-g2-multikey-omitted-field-log-record-fp',
  'r305-exp-uc-g2-priv-control-mismatch-fp',
  'r305-exp134-4xx-root-shadow-and-policy-scope-fp',
])
  test(`EXP-UC-G2: parity corpus ${id} g2Pins replay (@kernel)`, () => {
    const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
    const c = JSON.parse(readFileSync(url, 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      g2Pins: {
        id: string
        side: 'fp' | 'tp'
        expectedRejectedBy?: string
        input: IntraTenantRbacInput
      }[]
    }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.g2Pins.some(p => p.side === 'fp') && c.g2Pins.some(p => p.side === 'tp'))
    for (const p of c.g2Pins) {
      const v = evaluateIntraTenantRbac(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.expectedRejectedBy) assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
  })
