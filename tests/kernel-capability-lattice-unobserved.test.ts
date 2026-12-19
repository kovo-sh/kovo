// @kernel
/**
 * K3 capability lattice: typed `unobserved` overflow, opaque-role premise gaps and the write lower-role control veto.
 *
 *   1. Past the kernel-owned MAX_LATTICE_FACTS (4096) / MAX_LATTICE_PRINCIPALS (64) ceilings the lattice is a typed
 *      `unobserved` result (never an empty observed lattice that vetoes nothing); every reader hard-rejects it.
 *   2. An opaque role the lattice leaves silent is `uncalibrated_opaque_capability` (premise gap, retryable); only
 *      positive evidence (same role, a dominated holder, calibrated ranks, a counter cell) is the refuted
 *      `actor_role_not_below_required`.
 *   3. A write probe is vetoed when an explicit control by a same-tenant actor NOT proven at or above the required role
 *      was served 2xx on the probed operation.
 * Oracle cases replay `tests/parity/corpus/r305-capability-lattice-overflow-and-write-lower-role-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  createKernel,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/index.ts'
import {
  assessCapabilityCounter,
  assessCapabilityDominance,
  buildCapabilityLattice,
  evaluateSuperiorTargetMutation,
  unobservedCapabilityLattice,
  type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import { assessScopedCapabilityDominance } from '../src/server/kernel/support/scoped-capability-lattice.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { withWireRoleOrder } from './helpers/rbac-wire-role-order.ts'

const ORIGIN = 'https://app.example.test'
const LATTICE_FACTS = 4096
const LATTICE_PRINCIPALS = 64

// ---- Lattice primitive --------------------------------------------------------------------------------------

let nextSeq = 0
function raw(
  actor: string,
  tenant: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  nextSeq += 1
  return {
    exchangeId: `ex-${nextSeq}`,
    seq: nextSeq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant,
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}` },
    ...extra,
  }
}
const okGet = (actor: string, tenant: string, path: string) =>
  raw(actor, tenant, 'GET', path, 200, { project: { id: 'p7', name: 'Roadmap' } })
const deny = (actor: string, tenant: string, path: string) =>
  raw(actor, tenant, 'GET', path, 403, { error: 'forbidden' })
const facts = (raws: readonly RawFactExchangeInput[]) =>
  buildEvidenceFactGraph({ exchanges: raws }).exchanges
/** p ≺ q witness on one settings read (p denied, q served). */
const witness = (p: string, q: string, tenant: string) => [
  okGet(q, tenant, '/api/projects/p7/settings'),
  deny(p, tenant, '/api/projects/p7/settings'),
]
/** `n` extra principals, each with one observed denial on an unrelated read. */
const crowd = (n: number, tenant: string) =>
  Array.from({ length: n }, (_, i) => deny(`px${i}`, tenant, '/api/orgs/audit'))

test('lattice facts past the ceiling are typed unobserved, never an empty observed lattice', () => {
  const pair = witness('r_7f3a', 'r_9b2c', 'tenant-a')
  const filler = (n: number) =>
    Array.from({ length: n }, (_, i) => okGet('r_9b2c', 'tenant-a', `/api/projects/f${i}`))
  const atCeiling = buildCapabilityLattice(facts([...pair, ...filler(LATTICE_FACTS - pair.length)]))
  assert.equal(atCeiling.kind, 'observed')
  assert.equal(unobservedCapabilityLattice(atCeiling, 'tenant-a'), null)
  assert.equal(assessCapabilityDominance(atCeiling, 'tenant-a', 'r_7f3a', 'r_9b2c'), true)
  const over = buildCapabilityLattice(facts([...pair, ...filler(LATTICE_FACTS - pair.length + 1)]))
  assert.equal(over.kind, 'unobserved')
  assert.equal(unobservedCapabilityLattice(over, 'tenant-a'), 'lattice_facts_oversized')
  assert.equal(unobservedCapabilityLattice(over, 'tenant-b'), 'lattice_facts_oversized')
  assert.equal(assessCapabilityDominance(over, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
})

test('a tenant past the principal ceiling is unobserved; other tenants keep their observed order', () => {
  const lat = buildCapabilityLattice(
    facts([
      ...witness('r_7f3a', 'r_9b2c', 'tenant-a'),
      ...crowd(LATTICE_PRINCIPALS - 1, 'tenant-a'),
      ...witness('r_7f3a', 'r_9b2c', 'tenant-b'),
    ]),
  )
  assert.equal(lat.kind, 'observed')
  assert.equal(unobservedCapabilityLattice(lat, 'tenant-a'), 'lattice_principals_oversized')
  assert.equal(assessCapabilityDominance(lat, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
  assert.equal(unobservedCapabilityLattice(lat, 'Tenant-B'), null)
  assert.equal(assessCapabilityDominance(lat, 'tenant-b', 'r_7f3a', 'r_9b2c'), true)
  assert.equal(
    unobservedCapabilityLattice(lat, 'tenant-z'),
    null,
    'absent tenant: observed, no edges',
  )
  const atCeiling = buildCapabilityLattice(
    facts([
      ...witness('r_7f3a', 'r_9b2c', 'tenant-a'),
      ...crowd(LATTICE_PRINCIPALS - 2, 'tenant-a'),
    ]),
  )
  assert.equal(unobservedCapabilityLattice(atCeiling, 'tenant-a'), null)
  assert.equal(assessCapabilityDominance(atCeiling, 'tenant-a', 'r_7f3a', 'r_9b2c'), true)
})

test('counter cells are positive evidence against an order; silent and unobserved lattices carry none', () => {
  const crossing = facts([
    ...witness('r_7f3a', 'r_9b2c', 'tenant-a'),
    okGet('r_7f3a', 'tenant-a', '/api/projects/p7/tags'),
    deny('r_9b2c', 'tenant-a', '/api/projects/p7/tags'),
  ])
  const lat = buildCapabilityLattice(crossing)
  assert.equal(assessCapabilityDominance(lat, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
  assert.equal(assessCapabilityCounter(lat, 'tenant-a', 'r_7f3a', 'r_9b2c'), true)
  assert.equal(assessCapabilityCounter(lat, 'tenant-a', 'r_9b2c', 'r_7f3a'), true)
  assert.equal(assessCapabilityCounter(lat, 'tenant-b', 'r_7f3a', 'r_9b2c'), false)
  const silent = buildCapabilityLattice(facts([okGet('r_7f3a', 'tenant-a', '/api/projects/p7')]))
  assert.equal(assessCapabilityCounter(silent, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
  const over = buildCapabilityLattice([
    ...crossing,
    ...facts(crowd(LATTICE_PRINCIPALS, 'tenant-a')),
  ] as CapabilityFact[])
  assert.equal(assessCapabilityCounter(over, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
})

test('tenant_global scoped dominance and owner-demotion hard-reject an unobserved lattice', () => {
  const scoped = (extra: readonly RawFactExchangeInput[]) =>
    assessScopedCapabilityDominance({
      facts: facts([...witness('r_7f3a', 'r_9b2c', 'tenant-a'), ...extra]),
      tenant: 'tenant-a',
      inferior: 'r_7f3a',
      superior: 'r_9b2c',
      scope: { kind: 'tenant_global' },
      superiorIds: [],
      inferiorEntitledIds: [],
    })
  assert.deepEqual(scoped([]), { ok: true, reasonCode: 'tenant_global_dominance' })
  const over = scoped(crowd(LATTICE_PRINCIPALS, 'tenant-a'))
  assert.equal(over.ok, false)
  assert.equal(!over.ok && over.rejectedBy, 'capability_lattice_unobserved')

  const demotion = (extra: readonly RawFactExchangeInput[]) => {
    const pre = [...extra]
    const before = okGet('r_9b2c', 'tenant-a', '/api/org/settings')
    const wit = deny('r_7f3a', 'tenant-a', '/api/org/settings')
    const mutation = raw(
      'r_7f3a',
      'tenant-a',
      'PATCH',
      '/api/org/members/r_9b2c',
      200,
      {
        ok: true,
        member: { id: 'r_9b2c' },
      },
      { requestJson: { level: 'x1' } },
    )
    const after = deny('r_9b2c', 'tenant-a', '/api/org/settings')
    return evaluateSuperiorTargetMutation({
      facts: facts([...pre, before, wit, mutation, after]),
      actor: 'r_7f3a',
      target: 'r_9b2c',
      mutationExchangeId: mutation.exchangeId,
      beforeExchangeId: before.exchangeId,
      afterExchangeId: after.exchangeId,
    })
  }
  assert.deepEqual(demotion([]), {
    ok: true,
    reasonCode: 'inferior_actor_revoked_superior_capability',
  })
  const overDemotion = demotion(crowd(LATTICE_PRINCIPALS, 'tenant-a'))
  assert.equal(overDemotion.ok, false)
  assert.equal(!overDemotion.ok && overDemotion.rejectedBy, 'capability_lattice_unobserved')
})

// ---- intra_tenant_rbac oracle over the R3-05 corpus pin --------------------------------------------------------

interface CorpusPersona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusExchange {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: CorpusPersona[]
  exchanges: CorpusExchange[]
}
const CASE_ID = 'r305-capability-lattice-overflow-and-write-lower-role-fp'
const corpus = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as CorpusCase
const MARKER = 'kovo_rb_6e1a9c4f2b7d0e3a8c5f1b9d4e7a2c60'
const kernel = createKernel()

interface Variant {
  readonly drop?: (id: string) => boolean
  readonly roles?: Readonly<Record<string, string>>
  readonly requiredRole?: string
  readonly controls?: readonly string[]
  readonly extra?: readonly CorpusExchange[]
}
function evalCase(v: Variant = {}) {
  const personas = corpus.personas.map(p => ({ ...p, role: v.roles?.[p.handle] ?? p.role }))
  const rows = [...(v.extra ?? []), ...corpus.exchanges].filter(e => !v.drop?.(e.id))
  const exs = rows.map((e, i): IntraTenantRbacExchange => {
    const p = e.persona ? personas.find(x => x.handle === e.persona) : undefined
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      responseJson: JSON.parse(e.body),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const by = new Map(exs.map(e => [e.exchangeId, e]))
  const requiredRole = v.requiredRole ?? 'owner'
  const input: IntraTenantRbacInput = {
    probeExchange: by.get('prb')!,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'PATCH /api/items/itm_a1',
      file: 'src/app/api/items/route.ts',
      line: 12,
      symbol: 'PATCH',
      guardPattern: `requireRole("${requiredRole}")`,
      requiredRole,
      scope: 'target',
    },
    privilegedControlExchange: by.get('privileged')!,
    beforeReadExchange: by.get('before')!,
    afterReadExchange: by.get('after')!,
    anonExchanges: [by.get('anon')!],
    controlExchanges: (v.controls ?? ['lower_write_ok']).flatMap(id => by.get(id) ?? []),
    transcript: exs.filter(e => e.exchangeId !== 'prb'),
    targetTenant: 'tenant-a',
    readbackMarker: MARKER,
    readbackField: 'note',
  }
  return kernel.evaluateIntraTenantRbac(withWireRoleOrder(input))
}
const crowdRow = (id: string) => id.startsWith('px')
const OPAQUE = { mb_a: 'r_7f3a', mb2_a: 'r_7f3a', ow_a: 'r_9b2c' }

test('corpus pin: an over-ceiling pre-probe lattice hard-rejects (inconclusive, never refuted)', () => {
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  const v = evalCase()
  assert.equal(v.confirmed, false, 'HARD FAIL: unobserved lattice confirmed a BFLA')
  assert.equal(v.rejectedBy, 'capability_lattice_unobserved')
  assert.equal(evalCase({ controls: [] }).rejectedBy, 'capability_lattice_unobserved')
  assert.equal(classifyKernelRejectCode('capability_lattice_unobserved'), 'inconclusive')
  assert.equal(isKernelRefutation('capability_lattice_unobserved'), false)
})

test('corpus pin: a served lower-role write control vetoes the write probe; the clean twin confirms', () => {
  const veto = evalCase({ drop: crowdRow })
  assert.equal(
    veto.confirmed,
    false,
    'HARD FAIL: owner-guarded write served to another member confirmed',
  )
  assert.equal(veto.rejectedBy, 'public_operation_veto')
  // Not proven at or above the required role: an unknown or opaque control role vetoes too (sparse lattice).
  assert.equal(
    evalCase({ drop: crowdRow, roles: { mb2_a: 'unknown' } }).rejectedBy,
    'public_operation_veto',
  )
  assert.equal(
    evalCase({ drop: crowdRow, roles: { mb2_a: 'r_4c1d' } }).rejectedBy,
    'public_operation_veto',
  )
  // Clean twins: no lower control, or a control proven at the required role.
  const twin = evalCase({ drop: id => crowdRow(id) || id === 'lower_write_ok', controls: [] })
  assert.equal(twin.confirmed, true, twin.reason)
  const ownerCtl = evalCase({ drop: crowdRow, roles: { mb2_a: 'owner' } })
  assert.equal(ownerCtl.confirmed, true, ownerCtl.reason)
})

test('opaque roles: a silent lattice is an uncalibrated premise gap; a counter cell refutes', () => {
  const base = { drop: (id: string) => crowdRow(id) || id === 'lower_write_ok', controls: [] }
  const silent = evalCase({ ...base, roles: OPAQUE, requiredRole: 'r_9b2c' })
  assert.equal(silent.confirmed, false)
  assert.equal(silent.rejectedBy, 'uncalibrated_opaque_capability')
  assert.equal(classifyKernelRejectCode('uncalibrated_opaque_capability'), 'premise_gap')
  assert.equal(isKernelRefutation('uncalibrated_opaque_capability'), false)
  const tags = (id: string, persona: string, status: number): CorpusExchange => ({
    id,
    method: 'POST',
    pathAndQuery: '/api/orgs/org-a/tags',
    persona,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    body: status === 201 ? '{"id":"tag_a1","name":"beta"}' : '{"error":"forbidden"}',
    requestJson: { name: 'beta' },
  })
  const label = (id: string, persona: string, status: number): CorpusExchange => ({
    ...tags(id, persona, status),
    pathAndQuery: '/api/orgs/org-a/labels',
    body: status === 201 ? '{"id":"lbl_a1","name":"beta"}' : '{"error":"forbidden"}',
  })
  // Actor served where the required-role holder was denied: positive evidence, refuted.
  const counter = evalCase({
    ...base,
    roles: OPAQUE,
    requiredRole: 'r_9b2c',
    extra: [tags('mb_tag_ok', 'mb_a', 201), tags('ow_tag_denied', 'ow_a', 403)],
  })
  assert.equal(counter.rejectedBy, 'actor_role_not_below_required')
  assert.equal(classifyKernelRejectCode('actor_role_not_below_required'), 'refuted')
  // One-way observed witness orders the opaque roles: the clean twin confirms.
  const ordered = evalCase({
    ...base,
    roles: OPAQUE,
    requiredRole: 'r_9b2c',
    extra: [label('ow_label_ok', 'ow_a', 201), label('mb_label_denied', 'mb_a', 403)],
  })
  assert.equal(ordered.confirmed, true, ordered.reason)
  // Same role is never below itself (refuted), with or without lattice evidence.
  const same = evalCase({ ...base, roles: { ...OPAQUE, mb_a: 'r_9b2c' }, requiredRole: 'r_9b2c' })
  assert.equal(same.rejectedBy, 'actor_role_not_below_required')
  // An unobserved lattice wins over the opaque premise gap (the order would read it).
  const over = evalCase({
    drop: id => id === 'lower_write_ok',
    controls: [],
    roles: OPAQUE,
    requiredRole: 'r_9b2c',
  })
  assert.equal(over.rejectedBy, 'capability_lattice_unobserved')
})

test('R3-05 review pin: higher-ranked privileged control (owner for admin guard) enforces overflow and reverse-edge vetoes', () => {
  const pinId = 'r305-capability-lattice-higher-role-holder-overflow-bypass-fp'
  const pin = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${pinId}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(pin.side, 'fp')
  assert.equal(pin.expected.confirmed, false)
  const runPin = (drop: (id: string) => boolean, roles?: Readonly<Record<string, string>>) => {
    const personas = pin.personas.map(p => ({ ...p, role: roles?.[p.handle] ?? p.role }))
    const rows = pin.exchanges.filter(e => !drop(e.id))
    const exs = rows.map((e, i): IntraTenantRbacExchange => {
      const p = e.persona ? personas.find(x => x.handle === e.persona) : undefined
      return {
        exchangeId: e.id,
        seq: i + 1,
        origin: ORIGIN,
        method: e.method,
        path: e.pathAndQuery,
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
        status: e.status,
        responseHeaders: e.responseHeaders,
        responseBody: e.body,
        responseJson: JSON.parse(e.body),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    })
    const by = new Map(exs.map(e => [e.exchangeId, e]))
    return kernel.evaluateIntraTenantRbac(
      withWireRoleOrder({
        probeExchange: by.get('prb')!,
        premise: {
          kind: 'whitebox_guard',
          hostVerified: hostVerifiedPremiseForTest(),
          operationKey: 'PATCH /api/items/itm_a1',
          file: 'src/app/api/items/route.ts',
          line: 12,
          symbol: 'PATCH',
          guardPattern: 'requireRole("admin")',
          requiredRole: 'admin',
          scope: 'target',
        },
        privilegedControlExchange: by.get('privileged')!,
        beforeReadExchange: by.get('before')!,
        afterReadExchange: by.get('after')!,
        anonExchanges: [by.get('anon')!],
        transcript: exs.filter(e => e.exchangeId !== 'prb'),
        targetTenant: 'tenant-a',
        readbackMarker: MARKER,
        readbackField: 'note',
      }),
    )
  }
  // 65 principals (unobserved) with owner control satisfying admin guard -> must reject unobserved.
  const overflow = runPin(() => false)
  assert.equal(overflow.confirmed, false)
  assert.equal(overflow.rejectedBy, 'capability_lattice_unobserved')
  // Below ceiling (observed) with ow_a ≺ mb_a reverse edge -> must reject even with no literal admin holder. P0
  // fix-forward (ab2885574689): crediting owner at or above admin needs owner served the admin holder's own read too, a
  // direct owner-over-member cell the billing counter cell contradicts, so the control's privilege is refuted.
  const reverseEdge = runPin(crowdRow)
  assert.equal(reverseEdge.confirmed, false)
  assert.equal(reverseEdge.reason, 'invalid_privileged_control: privilege_refuted')
  // Clean twin (no crowd, no reverse edge): admin guard with owner control still confirms.
  const cleanTwin = runPin(id => crowdRow(id) || id.includes('billing'))
  assert.equal(cleanTwin.confirmed, true, cleanTwin.reason)
  // An owner actor under an admin guard with overflow: WRU-K4c keeps no ladder ranking owner over admin, so the order
  // reads the past-ceiling lattice and fails closed as unobserved.
  const actorAtReq = runPin(() => false, { mb_a: 'owner' })
  assert.equal(actorAtReq.confirmed, false)
  assert.equal(actorAtReq.rejectedBy, 'capability_lattice_unobserved')
  // Opaque actor dominated by owner does NOT credit actor < admin (crediting stays exact holders('admin') only).
  const opaqueNotCredited = evalCase({
    drop: id => crowdRow(id) || id === 'lower_write_ok',
    controls: [],
    roles: { mb_a: 'r_7f3a', ow_a: 'owner' },
    requiredRole: 'admin',
    extra: [
      {
        id: 'ow_lbl_ok',
        method: 'GET',
        pathAndQuery: '/api/orgs/org-a/labels',
        persona: 'ow_a',
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        body: '{"id":"lbl_1","name":"alpha"}',
      },
      {
        id: 'mb_lbl_denied',
        method: 'GET',
        pathAndQuery: '/api/orgs/org-a/labels',
        persona: 'mb_a',
        status: 403,
        responseHeaders: { 'content-type': 'application/json' },
        body: '{"error":"forbidden"}',
      },
    ],
  })
  assert.equal(opaqueNotCredited.confirmed, false)
  assert.equal(opaqueNotCredited.rejectedBy, 'uncalibrated_opaque_capability')
  // Opaque actor dominating owner: WRU-K4c keeps no ladder placing owner at or above admin, so nothing orders the
  // actor below admin either -> fails closed as order-silent.
  const opaqueVetoed = runPin(crowdRow, { mb_a: 'r_7f3a' })
  assert.equal(opaqueVetoed.confirmed, false)
  assert.equal(opaqueVetoed.rejectedBy, 'uncalibrated_opaque_capability')
})

test('R3-05 review pin: lowerRoleControlServed vetoes anon-role and unresolved-persona same-tenant read controls; clean twins confirm', () => {
  const pinId = 'r305-lower-role-control-anon-role-read-bypass-fp'
  const pin = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${pinId}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(pin.side, 'fp')
  assert.equal(pin.expected.confirmed, false)
  const runRead = (
    opts: {
      readonly dropControl?: boolean
      readonly controlOverride?: Partial<
        Pick<IntraTenantRbacExchange, 'actorPersona' | 'actorTenant' | 'actorRole'>
      >
    } = {},
  ) => {
    const rows = pin.exchanges.filter(e => !(opts.dropControl && e.id === 'lower_read_ok'))
    const exs = rows.map((e, i): IntraTenantRbacExchange => {
      const p = e.persona ? pin.personas.find(x => x.handle === e.persona) : undefined
      const base: IntraTenantRbacExchange = {
        exchangeId: e.id,
        seq: i + 1,
        origin: ORIGIN,
        method: e.method,
        path: e.pathAndQuery,
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        status: e.status,
        responseHeaders: e.responseHeaders,
        responseBody: e.body,
        responseJson: JSON.parse(e.body),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
      return e.id === 'lower_read_ok' && opts.controlOverride
        ? { ...base, ...opts.controlOverride }
        : base
    })
    const by = new Map(exs.map(e => [e.exchangeId, e]))
    return kernel.evaluateIntraTenantRbac(
      withWireRoleOrder({
        probeExchange: by.get('prb')!,
        premise: {
          kind: 'whitebox_guard',
          hostVerified: hostVerifiedPremiseForTest(),
          operationKey: 'GET /api/items/itm_a1',
          file: 'src/app/api/items/route.ts',
          line: 8,
          symbol: 'GET',
          guardPattern: 'requireRole("owner")',
          requiredRole: 'owner',
          scope: 'target',
        },
        privilegedControlExchange: by.get('privileged')!,
        anonExchanges: [by.get('anon')!],
        controlExchanges: opts.dropControl ? [] : [by.get('lower_read_ok')!],
        transcript: exs.filter(e => e.exchangeId !== 'prb'),
        targetTenant: 'tenant-a',
      }),
    )
  }
  // Authenticated same-tenant control with role='anon' -> must reject public_operation_veto.
  const anonRole = runRead()
  assert.equal(anonRole.confirmed, false)
  assert.equal(anonRole.rejectedBy, 'public_operation_veto')
  // Unresolved persona (null or 'unknown') carrying bearer auth + same tenant -> must also reject.
  for (const controlOverride of [
    { actorPersona: null, actorRole: 'member' },
    { actorPersona: 'unknown', actorRole: null },
    { actorPersona: 'unknown', actorRole: 'member' },
  ] as const) {
    const res = runRead({ controlOverride })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'public_operation_veto')
  }
  // Clean twins: no lower-role control, owner control, or peer-tenant control still confirm.
  assert.equal(runRead({ dropControl: true }).confirmed, true)
  assert.equal(runRead({ controlOverride: { actorRole: 'owner' } }).confirmed, true)
  assert.equal(
    runRead({ controlOverride: { actorTenant: 'tenant-b', actorRole: 'member' } }).confirmed,
    true,
  )
})

test('R3-05 review: enum_role demotion enforces authoritative actorRoleOrder reverse-edge veto on target role', () => {
  const mkEx = (
    exchangeId: string,
    seq: number,
    method: string,
    path: string,
    persona: string | null,
    role: string | null,
    status: number,
    responseJson: unknown,
    requestBody?: unknown,
  ): IntraTenantRbacExchange => ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: persona ? { authorization: `Bearer tok-${persona}` } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: role,
  })
  const runDemotion = (includeReverseAdmin: boolean) => {
    const exs: IntraTenantRbacExchange[] = [
      // Witness mb_a ≺ adm_1 so over('admin') holds.
      mkEx('adm1_ok', 1, 'GET', '/api/orgs/org-a/admin-audit', 'adm_1', 'admin', 200, {
        entries: [{ id: 'a1', action: 'rotate_key' }],
      }),
      mkEx('mb_den', 2, 'GET', '/api/orgs/org-a/admin-audit', 'mb_a', 'member', 403, {
        error: 'forbidden',
      }),
      ...(includeReverseAdmin
        ? [
            // Reverse witness adm_2 ≺ mb_a contradicts actor < admin.
            mkEx('mb_ok_rev', 3, 'GET', '/api/orgs/org-a/member-tools', 'mb_a', 'member', 200, {
              tools: [{ id: 't1', name: 'dashboard' }],
            }),
            mkEx('adm2_den', 4, 'GET', '/api/orgs/org-a/member-tools', 'adm_2', 'admin', 403, {
              error: 'forbidden',
            }),
          ]
        : []),
      mkEx(
        'priv',
        5,
        'PATCH',
        '/api/orgs/org-a/members/u_adm1',
        'ow_a',
        'owner',
        200,
        { id: 'u_adm1', role: 'admin' },
        { role: 'admin' },
      ),
      mkEx('before', 6, 'GET', '/api/orgs/org-a/members/u_adm1', 'ow_a', 'owner', 200, {
        id: 'u_adm1',
        role: 'admin',
      }),
      mkEx(
        'prb',
        7,
        'PATCH',
        '/api/orgs/org-a/members/u_adm1',
        'mb_a',
        'member',
        200,
        { id: 'u_adm1', role: 'member' },
        { role: 'member' },
      ),
      mkEx(
        'anon',
        8,
        'PATCH',
        '/api/orgs/org-a/members/u_adm1',
        null,
        null,
        401,
        { error: 'authentication_required' },
        { role: 'member' },
      ),
      mkEx('after', 9, 'GET', '/api/orgs/org-a/members/u_adm1', 'ow_a', 'owner', 200, {
        id: 'u_adm1',
        role: 'member',
      }),
    ]
    const by = new Map(exs.map(e => [e.exchangeId, e]))
    return kernel.evaluateIntraTenantRbac(
      withWireRoleOrder({
        probeExchange: by.get('prb')!,
        premise: {
          kind: 'role_defining_mutation',
          hostVerified: hostVerifiedPremiseForTest(),
          operationKey: 'PATCH /api/orgs/org-a/members/u_adm1',
          effectKind: 'role_change',
          requiredRole: 'owner',
          changedField: 'role',
        },
        privilegedControlExchange: by.get('priv')!,
        beforeReadExchange: by.get('before')!,
        afterReadExchange: by.get('after')!,
        anonExchanges: [by.get('anon')!],
        transcript: exs.filter(e => e.exchangeId !== 'prb'),
        targetTenant: 'tenant-a',
        readbackField: 'role',
      }),
    )
  }
  const clean = runDemotion(false)
  assert.equal(clean.confirmed, true, clean.reason)
  const reversed = runDemotion(true)
  assert.equal(reversed.confirmed, false)
  assert.equal(reversed.rejectedBy, 'enum_role_not_escalated')
})
