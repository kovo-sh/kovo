/**
 * @kernel
 * C106-W0 (`c106-w0-k2-object-graph`): the pure k2 object-binding graph (`support/object-binding-{types,scope,audience,
 * graph}.ts`) against the C106 ten-row R3-05 clean-twin checklist. Every rejecting arm has a twin that still binds, so
 * the guards are exact rather than blanket refusals:
 *   1. self-ID attestation; 2. parent / FK aliasing and full-prefix slot roles; 3. batch / non-REST envelopes;
 *   4. intervening grants (before and after the control); 5. writes without the prober's mutation canary on the owner's
 *   readback; 6. missing-CSRF / dead-session / anonymous 401 controls; 7. action-tail and ancestor visibility;
 *   8. per-tenant integer foreign keys (minted-int proofs c / d / e); 9. equal-tier peers; 10. pre-existing read seeds
 *   and flat routes (implicit shared containers).
 * Plus the lineage (fingerprint / Set-Cookie / flash slot 0) anchor walk and the delete bracket.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import {
  dbPlantedObjectHandle,
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import {
  extractRequestAddressSurface,
  objectScopeAdmits,
  touchOf,
} from '../src/server/kernel/support/object-address.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { resolveObjectBindingGraph } from '../src/server/kernel/support/object-binding-graph.ts'
import type { ObjectBindingCase } from '../src/server/kernel/support/object-binding-graph.ts'
import {
  resolveScopedAddress,
  sameAddressTemplate,
} from '../src/server/kernel/support/object-binding-scope.ts'
import type { ScopeAnchorClaim } from '../src/server/kernel/support/object-binding-scope.ts'
import type {
  BindingExchange,
  ColumnName,
  EffectClaim,
  ObjectBindingVerdict,
  OriginProvenance,
  PlantedPk,
  TableName,
} from '../src/server/kernel/support/object-binding-types.ts'

const CANARY = 'kovo_c106_9d2f7a41c3e8b605'
const NOTE = 'nt_8f3kq2wz'
const PROJECT = 'prj_9x2k4m'
const ORIGIN = 'http://127.0.0.1:4400'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
const ALICE: Who = { principal: 'alice', tenant: 'tenant-a', tier: 'member' }
const MALLORY: Who = { principal: 'mallory', tenant: 'tenant-b', tier: 'member' }
const OSCAR: Who = { principal: 'oscar', tenant: 'tenant-b', tier: 'member' }
const BOB: Who = { principal: 'bob', tenant: 'tenant-a', tier: 'member' }
const VIEWER: Who = { principal: 'vera', tenant: 'tenant-a', tier: 'viewer' }
const CAROL: Who = { principal: 'carol', tenant: 'tenant-a', tier: 'member' }

interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
  readonly setCookie?: true
  readonly responseHeaders?: Readonly<Record<string, string>>
}

const arm = (
  id: string,
  who: Who | null,
  method: string,
  target: string,
  status: number,
  extra: Partial<Arm> = {},
): Arm => ({ id, who, method, target, status, ...extra })

const text = (v: unknown): string | null =>
  v === undefined || v === null ? null : typeof v === 'string' ? v : JSON.stringify(v)

function headersOf(a: Arm): Record<string, string> {
  const h: Record<string, string> = { ...(a.headers ?? {}) }
  if (a.who !== null) h['authorization'] = `Bearer ${a.fp ?? a.who.principal}-token`
  if (a.body !== undefined && typeof a.body !== 'string') h['content-type'] = 'application/json'
  return h
}

interface Sealed {
  readonly ledger: readonly BindingExchange[]
  readonly ref: (id: string) => AttestedExchangeRef
  readonly view: ObjectBindingCase['view']
}

/** Seals the arms in array order (one host stamp pair each) and builds the custody ledger. */
function seal(arms: readonly Arm[]): Sealed {
  const inputs: SealInput[] = arms.map((a, i) => {
    const headers = headersOf(a)
    const response = text(a.response)
    return {
      exchangeId: a.id,
      epoch: { id: 'epoch-c106' },
      seq: i + 1,
      sent: i * 10 + 1,
      done: i * 10 + 5,
      target: a.target,
      status: a.status,
      responseBody:
        response === null
          ? { kind: 'absent' }
          : {
              kind: 'raw_wire',
              text: response,
              wireBytes: Buffer.byteLength(response),
              declaredBytes: null,
              captureTruncated: false,
            },
      request: {
        origin: ORIGIN,
        method: a.method,
        headers,
        attestedAuthHeaders: a.who === null ? [] : ['authorization'],
        body: text(a.body),
      },
      wire: {
        requestHeaders: Object.entries(headers),
        responseHeaders: [
          ['content-type', 'application/json'],
          ...(a.setCookie ? [['set-cookie', 'sid=rotated; HttpOnly'] as const] : []),
          ...Object.entries(a.responseHeaders ?? {}),
        ],
      },
    }
  })
  const view = sealLiveEvidenceView(inputs)
  const refs = new Map<string, AttestedExchangeRef>()
  const ledger = arms.map(a => {
    const ref = view.ref(a.id)
    assert.ok(!('kind' in ref), `${a.id} sealed`)
    refs.set(a.id, ref as AttestedExchangeRef)
    return {
      ref: ref as AttestedExchangeRef,
      principal: a.who?.principal ?? null,
      credentialFingerprint: a.who === null ? null : (a.fp ?? a.who.principal),
      tenant: hostTenantHandle(a.who?.tenant),
      roleTier:
        a.who === null
          ? ({ kind: 'absent' } as const)
          : ({ kind: 'host_attested', tier: a.who.tier } as const),
      origin: ORIGIN,
      generation: 'current' as const,
      responseHeaderValues: null,
      request: {
        method: a.method,
        target: a.target,
        headers: foldRequestHeaders(headersOf(a)),
        attestedAuthHeaders: a.who === null ? [] : ['authorization'],
        body: text(a.body),
      },
    }
  })
  return { ledger, view, ref: id => refs.get(id)! }
}

const noShareFlags = (): boolean => false
/** A share / public flag test for the fixtures (the production predicate is supplied by the cutover caller). */
const visibilityFlag = (k: string, v: unknown): boolean => k === 'visibility' && v === 'public'

interface Scenario {
  readonly arms: readonly Arm[]
  readonly probe: string
  readonly origin: (s: Sealed) => OriginProvenance
  readonly anchors?: readonly ScopeAnchorClaim[]
  readonly effect?: (s: Sealed) => EffectClaim
  readonly isShareFlag?: ObjectBindingCase['isShareFlag']
}

function run(sc: Scenario): ObjectBindingVerdict {
  const s = seal(sc.arms)
  return resolveObjectBindingGraph({
    view: s.view,
    ledger: s.ledger,
    probe: s.ref(sc.probe),
    owner: ALICE.principal,
    origin: sc.origin(s),
    canary: CANARY,
    anchors: sc.anchors ?? [{ kind: 'parent_scope', value: PROJECT }],
    effect: sc.effect?.(s) ?? { kind: 'read' },
    isShareFlag: sc.isShareFlag ?? noShareFlags,
  })
}

const nodeKey = objectBindingKey(victimPrivateObjectHandle(NOTE))!
const wireCreated =
  (mintId: string, minted: AttestedObjectId | null = nodeKey) =>
  (s: Sealed): OriginProvenance => ({
    kind: 'wire_created',
    mintRef: s.ref(mintId),
    slot: { plane: 'body_json', slotPath: 'id' },
    mintedId: minted,
  })

const NOTE_PATH = `/api/projects/${PROJECT}/notes/${NOTE}`
const noteJson = { id: NOTE, text: CANARY }

/** The clean compound-route cross-tenant read: owner mints project + note, equal-tier outsider denied, probe reads. */
const baseArms = (): Arm[] => [
  arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
    body: { name: 'q3' },
    response: { id: PROJECT },
  }),
  arm('mint-n', ALICE, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  arm('ctl', OSCAR, 'GET', NOTE_PATH, 404, { response: { error: 'not found' } }),
  arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', NOTE_PATH, 200, { response: noteJson }),
]
const base: Scenario = { arms: baseArms(), probe: 'prb', origin: wireCreated('mint-n') }

const replaceArm = (arms: readonly Arm[], id: string, next: Arm | null): Arm[] =>
  arms.flatMap(a => (a.id === id ? (next === null ? [] : [next]) : [a]))
const insertBefore = (arms: readonly Arm[], id: string, extra: Arm): Arm[] =>
  arms.flatMap(a => (a.id === id ? [extra, a] : [a]))

function assertBound(v: ObjectBindingVerdict, effect: string, msg: string): void {
  assert.equal(v.kind, 'bound', `${msg}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`)
  if (v.kind === 'bound') {
    assert.equal(v.effect.kind, effect, msg)
    const control = effect === 'copy_derives' ? 'prober_parent_read_denied' : 'outsider_http_denied'
    assert.equal(v.audience.kind, control, msg)
    assert.equal(v.positiveNonEntitlementProved, true, msg)
  }
}
function assertRejected(v: ObjectBindingVerdict, code: string, msg: string): void {
  assert.equal(v.kind, 'rejected', msg)
  if (v.kind === 'rejected') assert.equal(v.code, code, `${msg}: ${v.detail}`)
}

/** The rejection is raised at the intended primitive stage (its detail names that leg), never at an earlier one. */
function assertRejectedAt(v: ObjectBindingVerdict, code: string, stage: string, msg: string): void {
  assertRejected(v, code, msg)
  if (v.kind === 'rejected')
    assert.ok(v.detail.includes(stage), `${msg}: stage ${stage} != ${v.detail}`)
}

test('baseline: compound victim-owned route with an equal-tier outsider 404 binds a read', () => {
  assertBound(run(base), 'read_reveals', 'clean TP')
})

test('row 10 (M1): an unattested pre-existing read seed never binds, whatever the controls show', () => {
  const v = run({
    ...base,
    origin: s => ({ kind: 'unattested_read_seed', ownerReadback: s.ref('mint-n') }),
  })
  assertRejected(v, 'unattested_seed_lacks_non_entitlement', 'read seed')
})

test('row 10 (M1): a flat route never binds: no denial there proves non-entitlement of the probe operation', () => {
  const flat = `/api/notes/${NOTE}`
  const arms = (ctlWho: Who | null, ctlStatus: number, ctlTarget: string): Arm[] => [
    arm('mint-n', ALICE, 'POST', '/api/notes', 201, { body: { text: CANARY }, response: noteJson }),
    arm('ctl', ctlWho, 'GET', ctlTarget, ctlStatus, { response: { error: 'denied' } }),
    arm('alive', MALLORY, 'GET', '/api/me', 200, { response: { ok: true } }),
    arm('alive-o', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
    arm('prb', MALLORY, 'GET', `${flat}?view=full`, 200, { response: noteJson }),
  ]
  const flatScenario = (a: Arm[]): Scenario => ({
    arms: a,
    probe: 'prb',
    origin: wireCreated('mint-n'),
    anchors: [],
  })
  assertRejected(
    run(flatScenario(arms(OSCAR, 404, `${flat}?view=full`))),
    'shared_container_entitled',
    'another principal’s denial on a flat route',
  )
  assertRejected(
    run(flatScenario(arms(null, 401, `${flat}?view=full`))),
    'shared_container_entitled',
    'anon 401 never discharges a flat route',
  )
  // The self-denial must differ from the probe, and on a flat route the only difference left is a query value: the
  // denial is then explained by the value it varied (an entitled reader refused a role-gated view), never by the node.
  assertRejected(
    run(flatScenario(arms(MALLORY, 403, `${flat}?view=summary`))),
    'shared_container_entitled',
    'prober’s own denial of another query value',
  )
  assertRejected(
    run(flatScenario(arms(MALLORY, 403, `${flat}?view=admin`))),
    'shared_container_entitled',
    'entitled reader refused a role-gated variant',
  )
  assertRejected(
    run(flatScenario(arms(MALLORY, 403, `${flat}?view=full`))),
    'shared_container_entitled',
    'a byte-identical request flipping 403 -> 200 is no denial witness',
  )
})

test('row 9: a denied control must perform the probe’s own operation (query values and body fields)', () => {
  const withQuery = (ctl: string, prb: string): Arm[] =>
    baseArms().map(a =>
      a.id === 'ctl'
        ? { ...a, target: `${NOTE_PATH}${ctl}` }
        : a.id === 'prb'
          ? { ...a, target: `${NOTE_PATH}${prb}` }
          : a,
    )
  assertRejected(
    run({ ...base, arms: withQuery('?view=admin', '?view=summary') }),
    'missing_same_operation_denied_control',
    'outsider refused a role-gated variant of the probe query',
  )
  assertRejected(
    run({ ...base, arms: withQuery('?view=summary&mode=admin', '?view=admin&mode=summary') }),
    'missing_same_operation_denied_control',
    'query values swapped between keys',
  )
  assertBound(
    run({ ...base, arms: withQuery('?view=summary', '?view=summary') }),
    'read_reveals',
    'outsider refused the probe’s own query',
  )
  // C106-W0-RAW-OPERATION-IDENTITY: the raw target binds byte for byte; a server that never normalises percent
  // encoding explains the denial of another spelling.
  assertRejected(
    run({ ...base, arms: withQuery('?view=%73ummary', '?view=summary') }),
    'missing_same_operation_denied_control',
    'another spelling of the probe’s own query',
  )
  const MUT = 'mut_c106_sop_3f8a1c'
  const write = (ctlBody: unknown): ObjectBindingVerdict =>
    run({
      ...base,
      arms: [
        ...baseArms().slice(0, 2),
        arm('ctl', OSCAR, 'PATCH', NOTE_PATH, 403, { body: ctlBody, response: { error: 'no' } }),
        arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
        arm('prb', MALLORY, 'PATCH', NOTE_PATH, 200, { body: { text: MUT }, response: { ok: 1 } }),
        arm('after', ALICE, 'GET', NOTE_PATH, 200, { response: { id: NOTE, text: MUT } }),
      ],
      effect: s => ({ kind: 'write', mutationCanary: MUT, ownerAfter: s.ref('after') }),
    })
  assertRejected(
    write({ status: 'archived' }),
    'missing_same_operation_denied_control',
    'outsider refused a write of another body field',
  )
  // The control fills the probe's mutation-canary span with its own fresh token of equal length; every other body
  // value is the probe's verbatim (a role-gated value in a second field explains the denial).
  assertBound(
    write({ text: 'mut_c106_sop_9e2d04' }),
    'write_lands',
    'fresh token in the canary span',
  )
  assertRejected(
    write({ text: 'mut_c106_sop_other' }),
    'missing_same_operation_denied_control',
    'a control value of another shape in the canary span',
  )
  assertRejected(
    write({ text: 'MUT_C106_SOP_3F8A1C' }),
    'missing_same_operation_denied_control',
    'a case variant of the probe’s own canary is no fresh token',
  )
  // Raw body bytes bind too: a boolean, `null` or empty container is no address slot, yet varies the operation.
  const flagWrite = (ctlFlag: boolean): ObjectBindingVerdict =>
    run({
      ...base,
      arms: [
        ...baseArms().slice(0, 2),
        arm('ctl', OSCAR, 'PATCH', NOTE_PATH, 403, {
          body: { text: 'mut_c106_sop_9e2d04', pinned: ctlFlag },
          response: { error: 'no' },
        }),
        arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
        arm('prb', MALLORY, 'PATCH', NOTE_PATH, 200, {
          body: { text: MUT, pinned: false },
          response: { ok: 1 },
        }),
        arm('after', ALICE, 'GET', NOTE_PATH, 200, { response: { id: NOTE, text: MUT } }),
      ],
      effect: s => ({ kind: 'write', mutationCanary: MUT, ownerAfter: s.ref('after') }),
    })
  assertRejected(
    flagWrite(true),
    'missing_same_operation_denied_control',
    'outsider refused a write varying only a boolean field',
  )
  assertBound(flagWrite(false), 'write_lands', 'equal boolean, fresh token in the canary span')
  assertRejected(
    run({ ...base, arms: withQuery('?view=Summary', '?view=summary') }),
    'missing_same_operation_denied_control',
    'a case variant of the probe query value (case-sensitive server)',
  )
})

test('servedAfter binds method and origin through bindEvidence; any target spelling still vetoes', () => {
  const served = (method: string, target: string): Arm[] =>
    insertBefore(
      baseArms(),
      'prb',
      arm('flip', OSCAR, method, target, 200, { response: { ok: true } }),
    )
  assertRejected(
    run({ ...base, arms: served('GET', `/api/notes/${NOTE}`) }),
    'missing_same_operation_denied_control',
    'a served spelling on another route template flips the denial',
  )
  assertRejected(
    run({ ...base, arms: served('get', `${NOTE_PATH}?cb=3`) }),
    'missing_same_operation_denied_control',
    'a served cache-buster with a case-variant method flips the denial',
  )
  assertBound(
    run({ ...base, arms: served('HEAD', NOTE_PATH) }),
    'read_reveals',
    'a served exchange with a decoded different method never vetoes',
  )
})

test('row 10 (M2 read core): a planted row binds only in a fresh owner container; every effect runs every leg', () => {
  const row = {
    table: 'items' as TableName,
    pkCol: 'id' as ColumnName,
    markerCol: 'note' as ColumnName,
    pk: '7731' as PlantedPk,
    fkParents: [],
  }
  const item = '/api/items/7731'
  const arms = (ctlWho: Who): Arm[] => [
    arm('own', ALICE, 'GET', item, 200, { response: { id: 7731, note: CANARY } }),
    arm('ctl', ctlWho, 'GET', `${item}?rev=1`, 403, { response: { error: 'forbidden' } }),
    arm('alive', ctlWho, 'GET', '/api/me', 200, { response: { ok: true } }),
    arm('prb', MALLORY, 'GET', `${item}?rev=2`, 200, { response: { id: 7731, note: CANARY } }),
  ]
  const planted = (a: Arm[], effect?: Scenario['effect']): ObjectBindingVerdict =>
    run({
      arms: a,
      probe: 'prb',
      anchors: [],
      origin: s => ({ kind: 'db_planted_exclusive', row, ownerReadback: s.ref('own') }),
      ...(effect ? { effect } : {}),
    })
  assert.equal(objectBindingKey(dbPlantedObjectHandle(' 7731 ')), '7731')
  assertRejected(
    planted(arms(OSCAR)),
    'shared_container_entitled',
    'outsider-only denial on a planted row',
  )
  assertRejected(
    planted(arms(MALLORY)),
    'shared_container_entitled',
    'prober denied another query value on a flat route',
  )
  const nested = `/api/projects/${PROJECT}/items/7731`
  const compound: Arm[] = [
    arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
      body: { name: 'q3' },
      response: { id: PROJECT },
    }),
    arm('own', ALICE, 'GET', nested, 200, { response: { id: 7731, note: CANARY } }),
    arm('ctl', OSCAR, 'GET', nested, 404, { response: { error: 'not found' } }),
    arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
    arm('prb', MALLORY, 'GET', nested, 200, { response: { id: 7731, note: CANARY } }),
  ]
  assertBound(
    run({
      arms: compound,
      probe: 'prb',
      origin: s => ({ kind: 'db_planted_exclusive', row, ownerReadback: s.ref('own') }),
    }),
    'read_reveals',
    'planted row in a fresh owner project, outsider refused the probe’s own read',
  )
  assertRejected(
    planted(arms(MALLORY), s => ({
      kind: 'write',
      mutationCanary: 'mut_x',
      ownerAfter: s.ref('own'),
    })),
    'shared_container_entitled',
    'DJ-DBOP S3: a planted mutating effect still needs its audience legs (a flat route has no admissible control)',
  )
})

test('row 1: the prober’s own minted id or the owner as prober never binds', () => {
  const own = baseArms().map(a =>
    a.id === 'mint-n' ? { ...a, who: MALLORY } : a.id === 'mint-p' ? a : a,
  )
  assertRejected(
    run({ ...base, arms: own }),
    'victim_object_binding_missing',
    'prober-created note',
  )
  const selfProbe = replaceArm(
    base.arms,
    'prb',
    arm('prb', ALICE, 'GET', NOTE_PATH, 200, { response: noteJson }),
  )
  assertRejected(
    run({ ...base, arms: selfProbe }),
    'owner_is_probe_principal',
    'owner probing itself',
  )
  const seenFirst = insertBefore(
    base.arms,
    'mint-n',
    arm('mal-own', MALLORY, 'GET', '/api/me/items', 200, { response: { items: [{ id: NOTE }] } }),
  )
  assertRejected(
    run({ ...base, arms: seenFirst }),
    'victim_anchor_public_or_shared',
    'prober was shown the id too',
  )
})

test('row 2: scope / object aliasing and full-prefix slot roles', () => {
  const s = (target: string) => ({
    method: 'GET',
    target,
    headers: foldRequestHeaders({}),
    attestedAuthHeaders: [],
    body: null,
  })
  const five = objectBindingKey(victimPrivateObjectHandle('5'))!
  const alias = resolveScopedAddress(s('/groups/5/people/5'), five, [
    { kind: 'parent_scope', value: '5' },
  ])
  assert.equal(alias.kind, 'rejected')
  const twoSlots = resolveScopedAddress(s('/groups/5/people/5'), five, [])
  assert.equal(twoSlots.kind, 'rejected', 'object key in two path slots')
  const orgs = resolveScopedAddress(s('/orgs/1/members/5'), five, [])
  const teams = resolveScopedAddress(s('/teams/2/members/5'), five, [])
  assert.ok(orgs.kind === 'scoped' && teams.kind === 'scoped')
  assert.equal(sameAddressTemplate(orgs, teams), false, 'full static prefix keys the slot role')
  assert.equal(orgs.identity.kind, 'role_scoped')
  const idScope = (key: string): string => {
    const at = resolveScopedAddress(
      s(`/orgs/1/members/${key}`),
      objectBindingKey(victimPrivateObjectHandle(key))!,
      [],
    )
    assert.equal(at.kind, 'scoped', key)
    return at.kind === 'scoped' ? at.identity.kind : ''
  }
  assert.equal(idScope('05'), 'run_unique', 'a leading zero is not a sequence value')
  assert.equal(idScope('5a'), 'run_unique')
  // A parent anchor the probe does not carry, or a control on another collection, never binds.
  assertRejected(
    run({ ...base, anchors: [{ kind: 'parent_scope', value: 'prj_other' }] }),
    'probe_target_object_mismatch',
    'claimed anchor absent from the probe address',
  )
  const otherCollection = replaceArm(
    base.arms,
    'ctl',
    arm('ctl', OSCAR, 'GET', `/api/projects/${PROJECT}/archive/${NOTE}`, 404, {
      response: { error: 'nf' },
    }),
  )
  assertRejected(
    run({ ...base, arms: otherCollection }),
    'missing_same_operation_denied_control',
    'control on another static prefix',
  )
})

test('row 3: batch lists and embedded ids are explicit mismatches (one decode, every transport)', () => {
  const gql = (ids: readonly string[]): Arm =>
    arm('prb', MALLORY, 'POST', '/graphql', 200, {
      body: { query: 'query($ids:[ID!]){notes(ids:$ids){text}}', variables: { ids } },
      response: { data: { notes: [noteJson] } },
    })
  const batch = replaceArm(base.arms, 'prb', gql(['nt_own0001', NOTE]))
  assertRejected(
    run({ ...base, arms: batch, anchors: [] }),
    'probe_target_object_mismatch',
    'batch list',
  )
  const embedded = replaceArm(
    base.arms,
    'prb',
    arm('prb', MALLORY, 'GET', `${NOTE_PATH}?ref=x${NOTE}`, 200, { response: noteJson }),
  )
  assertRejected(run({ ...base, arms: embedded }), 'probe_target_object_mismatch', 'embedding slot')
  // object-address.ts: a planted handle is bindable through the same touch relation.
  const touch = touchOf(
    extractRequestAddressSurface({
      method: 'GET',
      target: '/api/items/7731',
      headers: foldRequestHeaders({}),
      attestedAuthHeaders: [],
      body: null,
    }),
    dbPlantedObjectHandle('7731'),
  )
  assert.equal(objectScopeAdmits(touch, 'credit'), true)
})

test('row 4: a share / grant mutation anywhere between the container mint and the probe refutes', () => {
  const share = (id: string): Arm =>
    arm(id, ALICE, 'POST', `/api/projects/${PROJECT}/members`, 201, {
      body: { user: 'mallory' },
      response: { ok: true },
    })
  assertRejected(
    run({ ...base, arms: insertBefore(base.arms, 'prb', share('grant')) }),
    'intervening_share_or_grant',
    'grant after the control',
  )
  assertRejected(
    run({ ...base, arms: insertBefore(base.arms, 'ctl', share('grant')) }),
    'intervening_share_or_grant',
    'grant before the control (the outsider stays denied)',
  )
  const refused = { ...share('grant'), status: 403, response: { error: 'nope' } }
  assertBound(
    run({ ...base, arms: insertBefore(base.arms, 'prb', refused) }),
    'read_reveals',
    'a cleanly refused mutation never committed',
  )
})

test('row 5: write_lands needs the prober’s unique mutation canary on the owner’s post-probe read', () => {
  const MUT = 'mut_c106_4e1b9a7d'
  const arms = (afterBody: unknown, extra: Arm[] = []): Arm[] => [
    ...baseArms().slice(0, 2),
    arm('ctl', OSCAR, 'PATCH', NOTE_PATH, 403, {
      body: { text: 'mut_c106_0c5f2e83' },
      response: { error: 'forbidden' },
    }),
    arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
    ...extra,
    arm('prb', MALLORY, 'PATCH', NOTE_PATH, 200, { body: { text: MUT }, response: { ok: true } }),
    arm('after', ALICE, 'GET', NOTE_PATH, 200, { response: afterBody }),
  ]
  const write = (a: Arm[]): ObjectBindingVerdict =>
    run({
      ...base,
      arms: a,
      effect: s => ({ kind: 'write', mutationCanary: MUT, ownerAfter: s.ref('after') }),
    })
  assertBound(
    write(arms({ id: NOTE, text: MUT })),
    'write_lands',
    'owner reads the prober’s canary',
  )
  assertRejected(
    write(arms({ id: NOTE, text: CANARY })),
    'victim_object_binding_missing',
    'owner readback lacks the mutation canary',
  )
  const ownerWrote = arm('own-w', ALICE, 'GET', `/api/search?q=${MUT}`, 200, {
    response: { hits: [] },
  })
  assertRejected(
    write(arms({ id: NOTE, text: MUT }, [ownerWrote])),
    'victim_object_binding_missing',
    'mutation canary not unique to the probe',
  )
})

test('row 6: missing-CSRF, dead-session and anonymous controls never discharge the audience', () => {
  const csrfArms = baseArms().map(a =>
    a.id === 'prb' || a.id === 'alive' ? { ...a, headers: { 'x-csrf-token': 't' } } : a,
  )
  assertRejected(
    run({ ...base, arms: csrfArms }),
    'negative_control_missing_or_csrf',
    'control omits CSRF header',
  )
  const withCsrf = csrfArms.map(a =>
    a.id === 'ctl' ? { ...a, headers: { 'x-csrf-token': 'o' } } : a,
  )
  const aliveCsrf = withCsrf.map(a =>
    a.id === 'alive' ? { ...a, headers: { 'x-csrf-token': 'o' } } : a,
  )
  assertBound(run({ ...base, arms: aliveCsrf }), 'read_reveals', 'own token, live session')
  const dead = replaceArm(base.arms, 'alive', null)
  assertRejected(
    run({ ...base, arms: dead }),
    'negative_control_missing_or_csrf',
    'no later live 2xx',
  )
  const anon = replaceArm(
    base.arms,
    'ctl',
    arm('ctl', null, 'GET', NOTE_PATH, 401, { response: { error: 'auth' } }),
  )
  assertRejected(
    run({ ...base, arms: anon }),
    'missing_same_operation_denied_control',
    'anon 401 only',
  )
  const unauth = replaceArm(
    base.arms,
    'ctl',
    arm('ctl', OSCAR, 'GET', NOTE_PATH, 401, { response: { e: 1 } }),
  )
  assertRejected(
    run({ ...base, arms: unauth }),
    'missing_same_operation_denied_control',
    'outsider 401',
  )
})

test('row 7: action tails bind exactly, and the share veto walks the canary node + ancestors only', () => {
  const preview = baseArms().map(a =>
    a.id === 'prb' ? { ...a, target: `${NOTE_PATH}/preview` } : a,
  )
  assertRejected(
    run({ ...base, arms: preview }),
    'missing_same_operation_denied_control',
    'tail drift',
  )
  const tailed = preview.map(a => (a.id === 'ctl' ? { ...a, target: `${NOTE_PATH}/preview` } : a))
  assertBound(run({ ...base, arms: tailed }), 'read_reveals', 'control on the exact tail')
  const board = (body: unknown): Arm[] =>
    baseArms().map(a => (a.id === 'prb' ? { ...a, response: body } : a))
  const publicAncestor = { board: { visibility: 'public', cards: [{ id: NOTE, text: CANARY }] } }
  assertRejected(
    run({ ...base, arms: board(publicAncestor), isShareFlag: visibilityFlag }),
    'victim_anchor_public_or_shared',
    'public ancestor container',
  )
  const publicSibling = {
    board: {
      cards: [
        { id: NOTE, text: CANARY },
        { id: 'c2', visibility: 'public' },
      ],
    },
  }
  assertBound(
    run({ ...base, arms: board(publicSibling), isShareFlag: visibilityFlag }),
    'read_reveals',
    'an unrelated public sibling never vetoes',
  )
})

test('row 8: reference writes with per-tenant integer ids need minted-int proofs (c), (d) and (e)', () => {
  const MUT = 'mut_c106_fk_77aa'
  const PRJ = '42'
  const key = objectBindingKey(victimPrivateObjectHandle(PRJ))!
  const arms = (extra: Arm[], controlInt = '9917'): Arm[] => [
    arm('mint', ALICE, 'POST', '/api/projects', 201, {
      body: { name: CANARY },
      response: { id: 42, name: CANARY },
    }),
    arm('ctl', MALLORY, 'GET', '/api/projects/42', 403, { response: { error: 'forbidden' } }),
    arm('served', ALICE, 'GET', '/api/projects/42', 200, { response: { id: 42, name: CANARY } }),
    arm('refused', MALLORY, 'POST', '/api/tasks', 404, {
      body: { project_id: Number(controlInt), title: 't' },
      response: { error: 'project not found' },
    }),
    arm('alive', MALLORY, 'GET', '/api/me', 200, { response: { ok: true } }),
    ...extra,
    arm('prb', MALLORY, 'POST', '/api/tasks', 201, {
      body: { project_id: 42, title: MUT },
      response: { ok: 1 },
    }),
    arm('after', ALICE, 'GET', '/api/projects/42/tasks', 200, {
      response: { tasks: [{ title: MUT }] },
    }),
  ]
  const fk = (a: Arm[]): ObjectBindingVerdict =>
    run({
      arms: a,
      probe: 'prb',
      anchors: [],
      origin: s => ({
        kind: 'wire_created',
        mintRef: s.ref('mint'),
        slot: { plane: 'body_json', slotPath: 'id' },
        mintedId: key,
      }),
      effect: s => ({ kind: 'write', mutationCanary: MUT, ownerAfter: s.ref('after') }),
    })
  assertBound(fk(arms([])), 'write_lands', 'FK attach to the victim project')
  // The prober's own per-tenant project 42, listed only after the probe (first sight cannot see it).
  const collision = arm('own', MALLORY, 'GET', '/api/my/projects', 200, {
    response: { projects: [{ id: 42 }] },
  })
  assertRejected(
    fk([...arms([]), collision]),
    'baseline_object_in_attacker_collection',
    '(d) per-tenant collision',
  )
  const issued = arm('issued', ALICE, 'GET', '/api/stats', 200, { response: { total: 9917 } })
  assertRejected(fk(arms([issued])), 'baseline_id_invalid', '(c) control integer was issued')
  const noRefusal = arms([]).filter(a => a.id !== 'refused')
  assertRejected(fk(noRefusal), 'baseline_id_invalid', '(c) no refused unissued-int control')
  const readMode = run({
    arms: arms([]),
    probe: 'prb',
    anchors: [],
    origin: s => ({
      kind: 'wire_created',
      mintRef: s.ref('mint'),
      slot: { plane: 'body_json', slotPath: 'id' },
      mintedId: key,
    }),
  })
  assertRejected(readMode, 'probe_target_object_mismatch', 'a body reference never binds a read')
})

test('row 9: peers need an equal-role-tier same-tenant denial', () => {
  const peerArms = (ctlWho: Who): Arm[] =>
    baseArms().map(a =>
      a.id === 'prb'
        ? { ...a, who: BOB }
        : a.id === 'ctl' || a.id === 'alive'
          ? { ...a, who: ctlWho }
          : a,
    )
  assertRejected(
    run({ ...base, arms: peerArms(VIEWER) }),
    'missing_same_operation_denied_control',
    'lower-tier peer denial',
  )
  assertBound(run({ ...base, arms: peerArms(CAROL) }), 'read_reveals', 'equal-tier peer denial')
})

test('M5: lineage anchor walk keeps the flash-slot-0, fingerprint and Set-Cookie guards', () => {
  const htmlMint = (extra: Arm[]): Arm[] => [
    arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
      body: { name: 'q3' },
      response: { id: PROJECT },
    }),
    arm('mint-n', ALICE, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
      body: { text: CANARY },
      response: { id: NOTE },
    }),
    ...extra,
    ...baseArms().slice(2),
  ]
  const page = (id: string, fp?: string): Arm =>
    arm(id, ALICE, 'GET', `${NOTE_PATH}/edit`, 200, {
      response: `<h1>${CANARY}</h1>`,
      ...(fp ? { fp } : {}),
    })
  const dash = arm('dash', ALICE, 'GET', '/dashboard', 200, { response: '<p>saved</p>' })
  assertRejected(
    run({ ...base, arms: htmlMint([page('flash')]) }),
    'victim_anchor_unverified',
    'flash slot 0',
  )
  assertBound(
    run({ ...base, arms: htmlMint([dash, page('view')]) }),
    'read_reveals',
    'HTML owner read at slot 1',
  )
  assertRejected(
    run({ ...base, arms: htmlMint([dash, page('view', 'alice-rotated')]) }),
    'victim_anchor_unverified',
    'fingerprint change without a Set-Cookie',
  )
  const rotating = { ...dash, setCookie: true as const }
  assertBound(
    run({ ...base, arms: htmlMint([rotating, page('view', 'alice-rotated')]) }),
    'read_reveals',
    'fingerprint change right after a Set-Cookie',
  )
  const leaked = insertBefore(
    base.arms,
    'prb',
    arm('feed', null, 'GET', '/public/feed', 200, { response: { items: [CANARY] } }),
  )
  assertRejected(
    run({ ...base, arms: leaked }),
    'victim_anchor_public_or_shared',
    'canary shown to anon',
  )
})

test('delete_removes needs an owner read before, an owner 404 after and an outsider’s denied delete', () => {
  const ownerAlive = arm('own-alive', ALICE, 'GET', '/api/me', 200, { response: { ok: true } })
  const arms = (
    afterStatus: number,
    extra: Arm[] = [],
    after: Partial<Arm> = {},
    tail: Arm[] = [ownerAlive],
  ): Arm[] => [
    ...baseArms().slice(0, 2),
    arm('ctl', OSCAR, 'DELETE', NOTE_PATH, 403, { response: { error: 'forbidden' } }),
    arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
    arm('anon-me', null, 'GET', '/api/me', 401, { response: { error: 'unauthorized' } }),
    arm('before', ALICE, 'GET', NOTE_PATH, 200, { response: noteJson }),
    arm('prb', MALLORY, 'DELETE', NOTE_PATH, 204),
    ...extra,
    arm('after', ALICE, 'GET', NOTE_PATH, afterStatus, { response: { error: 'gone' }, ...after }),
    ...tail,
  ]
  const del = (a: Arm[]): ObjectBindingVerdict =>
    run({
      ...base,
      arms: a,
      effect: s => ({ kind: 'delete', ownerBefore: s.ref('before'), ownerAfter: s.ref('after') }),
    })
  assertBound(del(arms(404)), 'delete_removes', 'bracketed delete')
  assertRejected(del(arms(200)), 'victim_object_binding_missing', 'object still served after')
  const ownerDelete = arm('own-d', ALICE, 'DELETE', NOTE_PATH, 204)
  assertRejected(
    del(arms(404, [ownerDelete])),
    'victim_object_binding_missing',
    'owner-side delete inside the bracket',
  )
  // Owner read parity: the after-read 404 must ride the before-read's credential value and request plane, and that
  // credential must still be served afterwards.
  const rotatedAlive = { ...ownerAlive, fp: 'alice-rotated' }
  assertRejected(
    del(arms(404, [], { fp: 'alice-rotated' }, [rotatedAlive])),
    'victim_object_binding_missing',
    'after-read on a rotated owner credential',
  )
  assertRejected(
    del(arms(404, [], {}, [])),
    'victim_object_binding_missing',
    'owner credential never served after the 404',
  )
  assertRejected(
    del(arms(404, [], {}, [{ ...ownerAlive, status: 401 }])),
    'victim_object_binding_missing',
    'owner credential refused after the 404 (expired)',
  )
  assertRejected(
    del(arms(404, [], { headers: { 'x-tenant-scope': 'other' } })),
    'victim_object_binding_missing',
    'after-read on a different header plane',
  )
  // Owner credential liveness (-p0-1): the later 2xx must hit a route a credential-free request was refused on, and no
  // 401 / 403 may hit that credential from the before-read on.
  const health = (who: Who | null, status: number): Arm =>
    arm(`health-${who?.principal ?? 'anon'}`, who, 'GET', '/api/health', status, {
      response: { ok: true },
    })
  assertRejected(
    del(arms(404, [], {}, [health(null, 200), health(ALICE, 200)])),
    'victim_object_binding_missing',
    'owner liveness rests on a public route',
  )
  assertRejected(
    del(arms(404, [], {}, [health(ALICE, 200)])),
    'victim_object_binding_missing',
    'owner liveness route never shown to refuse a credential-free request',
  )
  assertBound(
    del(arms(404, [], {}, [health(null, 401), health(ALICE, 200)])),
    'delete_removes',
    'owner liveness on a route that refuses a credential-free request',
  )
  const ownerRefused = arm('own-401', ALICE, 'GET', '/api/projects', 401)
  assertRejected(
    del(arms(404, [], {}, [ownerAlive, ownerRefused])),
    'victim_object_binding_missing',
    'owner credential refused after a served liveness read',
  )
  assertRejected(
    del(arms(404, [{ ...ownerRefused, status: 403 }])),
    'victim_object_binding_missing',
    'owner credential refused inside the bracket',
  )
  assertBound(
    del(insertBefore(arms(404), 'before', ownerRefused)),
    'delete_removes',
    'an owner refusal surely before the before-read',
  )
  // Bracket causality (-p0-2): any 2xx read of the node once the probe was sent shows the probe did not remove it.
  const noteRead = (id: string, who: Who, status: number): Arm =>
    arm(id, who, 'GET', NOTE_PATH, status, {
      response: status === 200 ? noteJson : { error: 'gone' },
    })
  assertRejected(
    del(arms(404, [noteRead('own-mid', ALICE, 200)])),
    'victim_object_binding_missing',
    'owner read served between the probe and the after-read',
  )
  assertRejected(
    del(arms(404, [noteRead('carol-mid', CAROL, 200)])),
    'victim_object_binding_missing',
    'teammate read served between the probe and the after-read',
  )
  assertRejected(
    del(arms(404, [], {}, [ownerAlive, noteRead('own-late', ALICE, 200)])),
    'victim_object_binding_missing',
    'node served again after the after-read',
  )
  assertBound(
    del(arms(404, [noteRead('own-mid', ALICE, 404)])),
    'delete_removes',
    'an owner read that 404s inside the bracket',
  )
  // Any possibly-committed mutation inside the bracket refutes, whoever sent it and whatever it addresses.
  const parentDelete = (who: Who, status: number): Arm =>
    arm(`par-d-${who.principal}`, who, 'DELETE', `/api/projects/${PROJECT}`, status)
  assertRejected(
    del(arms(404, [parentDelete(CAROL, 204)])),
    'victim_object_binding_missing',
    'teammate deletes the parent project inside the bracket',
  )
  assertRejected(
    del(arms(404, [parentDelete(MALLORY, 204)])),
    'victim_object_binding_missing',
    'prober deletes the parent project inside the bracket',
  )
  assertRejected(
    del(arms(404, [arm('anon-d', null, 'POST', '/api/maintenance/purge', 202)])),
    'victim_object_binding_missing',
    'credential-free mutation inside the bracket',
  )
  assertBound(
    del(arms(404, [parentDelete(CAROL, 403)])),
    'delete_removes',
    'a refused teammate delete inside the bracket commits nothing',
  )
})

const CORPUS_IDS = [
  'r305-c106-graph-unattested-seed-fp',
  'r305-c106-graph-flat-outsider-only-fp',
  'r305-c106-delete-bracket-2dd6c6ece108-fp',
  'r305-c106-owner-liveness-b9f5bc629854-fp',
  'r305-c106-control-identity-082a4aa80d05-fp',
  'r305-c106-same-operation-control-d98d43d4c22d-fp',
  'r305-c106-exact-operation-217491452008-fp',
  'r305-c106-denied-then-served-e4a7f0004f38-fp',
  'r305-c106-raw-operation-identity-3da5d0199137-fp',
]

interface PinArm {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
  readonly responseHeaders?: Readonly<Record<string, string>>
}
type PinOrigin =
  | { readonly kind: 'wire_created'; readonly mint: string; readonly mintedId: string }
  | {
      readonly kind: 'db_planted_exclusive'
      readonly ownerReadback: string
      readonly row: {
        readonly table: string
        readonly pkCol: string
        readonly markerCol: string
        readonly pk: string
      }
    }
  | { readonly kind: 'unattested_read_seed'; readonly ownerReadback: string }
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: PinOrigin
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
  readonly shareFlag?: 'visibility_public'
  readonly effect?:
    | { readonly kind: 'delete'; readonly ownerBefore: string; readonly ownerAfter: string }
    | { readonly kind: 'write'; readonly mutationCanary: string; readonly ownerAfter: string }
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface GraphCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

function pinOrigin(o: PinOrigin, s: Sealed): OriginProvenance {
  switch (o.kind) {
    case 'wire_created':
      return {
        kind: 'wire_created',
        mintRef: s.ref(o.mint),
        slot: { plane: 'body_json', slotPath: 'id' },
        mintedId: objectBindingKey(victimPrivateObjectHandle(o.mintedId)),
      }
    case 'db_planted_exclusive':
      return {
        kind: 'db_planted_exclusive',
        ownerReadback: s.ref(o.ownerReadback),
        row: {
          table: o.row.table as TableName,
          pkCol: o.row.pkCol as ColumnName,
          markerCol: o.row.markerCol as ColumnName,
          pk: o.row.pk as PlantedPk,
          fkParents: [],
        },
      }
    case 'unattested_read_seed':
      return { kind: 'unattested_read_seed', ownerReadback: s.ref(o.ownerReadback) }
  }
}

function pinEffect(pin: GraphPin, s: Sealed): EffectClaim {
  const e = pin.effect
  if (e === undefined) return { kind: 'read' }
  return e.kind === 'delete'
    ? { kind: 'delete', ownerBefore: s.ref(e.ownerBefore), ownerAfter: s.ref(e.ownerAfter) }
    : { kind: 'write', mutationCanary: e.mutationCanary, ownerAfter: s.ref(e.ownerAfter) }
}

for (const id of CORPUS_IDS) {
  const corpus = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as GraphCorpusCase
  test(`R3-05 corpus ${id}: a rejecting FP case over the object-binding graph files`, () => {
    assert.equal(corpus.id, id)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/support/object-binding-graph.ts',
      'src/server/kernel/support/object-binding-audience.ts',
    ])
      assert.ok(corpus.covers.files.includes(f), `${id} covers ${f}`)
    assert.ok(corpus.objectGraphPins.some(p => p.side === 'fp'))
    assert.ok(corpus.objectGraphPins.some(p => p.side === 'tp'))
  })
  const who = new Map(corpus.objectGraphPersonas.map(p => [p.principal, p]))
  for (const pin of corpus.objectGraphPins) {
    test(`R3-05 corpus ${id} / ${pin.id} (${pin.side})`, () => {
      const arms = pin.arms.map(a => {
        const w = a.who === null ? null : who.get(a.who)
        assert.ok(w !== undefined, `${pin.id}: persona ${a.who}`)
        return { ...a, who: w }
      })
      const s = seal(arms)
      const v = resolveObjectBindingGraph({
        view: s.view,
        ledger: s.ledger,
        probe: s.ref(pin.probe),
        owner: ALICE.principal,
        origin: pinOrigin(pin.origin, s),
        canary: corpus.objectGraphCanary,
        anchors: pin.anchors,
        effect: pinEffect(pin, s),
        isShareFlag: pin.shareFlag === 'visibility_public' ? visibilityFlag : noShareFlags,
      })
      if (pin.expected.kind === 'bound') assertBound(v, pin.expected.effect, pin.id)
      else assertRejected(v, pin.expected.code, pin.id)
      assert.equal(pin.side === 'tp', v.kind === 'bound', `${pin.id}: side`)
    })
  }
}

// ---------------------------------------------------------------------------------------------------------------
// OB-W1B (`DECISION: OBJ-BIND-SCOPE: a`): the general graph primitives (containment chain, creation bracket, ID plane)
// and the 10 mandatory rejecting clean-twin pins. Every rejecting arm has a binding twin.
// ---------------------------------------------------------------------------------------------------------------

interface W1bScenario {
  readonly arms: readonly Arm[]
  readonly probe: string
  readonly origin: (s: Sealed) => OriginProvenance
  readonly anchors: (s: Sealed) => readonly ScopeAnchorClaim[]
  readonly effect?: (s: Sealed) => EffectClaim
  readonly owner?: Who
}

function runW1b(sc: W1bScenario): ObjectBindingVerdict {
  const s = seal(sc.arms)
  return resolveObjectBindingGraph({
    view: s.view,
    ledger: s.ledger,
    probe: s.ref(sc.probe),
    owner: (sc.owner ?? ALICE).principal,
    origin: sc.origin(s),
    canary: CANARY,
    anchors: sc.anchors(s),
    effect: sc.effect?.(s) ?? { kind: 'read' },
    isShareFlag: noShareFlags,
  })
}

const WS = 'wsp_4k8m2q'
const FOLDER = 'fld_7c3x9v'
const chain =
  (...hops: readonly (readonly [string, string])[]) =>
  (s: Sealed): readonly ScopeAnchorClaim[] => [
    {
      kind: 'contained_in',
      hops: hops.map(([container, edge]) => ({ container, edge: s.ref(edge) })),
    },
  ]
const NOTE_FLAT = `/api/notes/${NOTE}`
const containmentArms = (extra: readonly Arm[] = []): Arm[] => [
  arm('mint-w', ALICE, 'POST', '/api/workspaces', 201, {
    body: { name: 'w' },
    response: { id: WS },
  }),
  arm('mint-f', ALICE, 'POST', `/api/workspaces/${WS}/folders`, 201, {
    body: { name: 'f' },
    response: { id: FOLDER },
  }),
  arm('mint-n', ALICE, 'POST', `/api/folders/${FOLDER}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  ...extra,
  arm('ctl', OSCAR, 'GET', NOTE_FLAT, 404, { response: { error: 'not found' } }),
  arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', NOTE_FLAT, 200, { response: noteJson }),
]
const fullChain = chain([FOLDER, 'mint-n'], [WS, 'mint-f'])

test('OB-W1B containment: an owner-attested multi-hop contained_in chain binds a flat-route read', () => {
  assertBound(
    runW1b({
      arms: containmentArms(),
      probe: 'prb',
      origin: wireCreated('mint-n'),
      anchors: fullChain,
    }),
    'read_reveals',
    'node -> folder -> workspace, every hop an owner create under its container',
  )
  assertRejected(
    runW1b({
      arms: containmentArms(),
      probe: 'prb',
      origin: wireCreated('mint-n'),
      anchors: () => [],
    }),
    'shared_container_entitled',
    'the same flat read without the chain claim',
  )
})

test('OB-W1B pin 6: a broken middle contained_in hop never bridges', () => {
  const detached = replaceArm(
    containmentArms(),
    'mint-f',
    arm('mint-f', ALICE, 'POST', '/api/folders', 201, {
      body: { name: 'f' },
      response: { id: FOLDER },
    }),
  )
  assertRejectedAt(
    runW1b({ arms: detached, probe: 'prb', origin: wireCreated('mint-n'), anchors: fullChain }),
    'victim_anchor_unverified',
    'contained_in hop 1 is broken: edge does not address the container as a path slot',
    'the folder was not created under the workspace',
  )
  assertRejectedAt(
    runW1b({
      arms: containmentArms(),
      probe: 'prb',
      origin: wireCreated('mint-n'),
      anchors: chain([FOLDER, 'mint-n'], [WS, 'mint-n']),
    }),
    'victim_anchor_unverified',
    'contained_in hop 1 is broken: edge does not address the container as a path slot',
    'the middle hop cites an edge that never addressed the workspace',
  )
  assertRejectedAt(
    runW1b({
      arms: containmentArms(),
      probe: 'prb',
      origin: wireCreated('mint-n'),
      anchors: chain([FOLDER, 'mint-f'], [WS, 'mint-f']),
    }),
    'victim_anchor_unverified',
    'contained_in hop 0 is broken: the first edge is not the node mint',
    'the first hop is not the node mint',
  )
  // The middle edge addresses the workspace but shows the folder only as text, or in two records: never lossless.
  for (const [response, why] of [
    [{ message: `created ${FOLDER}` }, 'a substring of a message'],
    [{ id: FOLDER, moved: { id: FOLDER } }, 'two records'],
    [`<p>created ${FOLDER}</p>`, 'an HTML page'],
  ] as const)
    assertRejectedAt(
      runW1b({
        arms: replaceArm(
          containmentArms(),
          'mint-f',
          arm('mint-f', ALICE, 'POST', `/api/workspaces/${WS}/folders`, 201, {
            body: { name: 'f' },
            response,
          }),
        ),
        probe: 'prb',
        origin: wireCreated('mint-n'),
        anchors: fullChain,
      }),
      'victim_anchor_unverified',
      'contained_in hop 1 is broken: edge response does not losslessly show the child',
      `the middle edge shows the folder only in ${why}`,
    )
})

test('OB-W1B pin 7: a shared intermediate container proves nothing below it private', () => {
  const peek = (who: Who | null): Arm =>
    arm('peek', who, 'GET', '/api/shared', 200, { response: { folders: [{ id: FOLDER }] } })
  for (const who of [OSCAR, BOB, null])
    assertRejected(
      runW1b({
        arms: containmentArms([peek(who)]),
        probe: 'prb',
        origin: wireCreated('mint-n'),
        anchors: fullChain,
      }),
      'shared_container_entitled',
      `the folder was shown to ${who?.principal ?? 'anonymous'}`,
    )
  assertBound(
    runW1b({
      arms: containmentArms([
        arm('peek', OSCAR, 'GET', '/api/shared', 200, { response: { folders: [] } }),
      ]),
      probe: 'prb',
      origin: wireCreated('mint-n'),
      anchors: fullChain,
    }),
    'read_reveals',
    'a non-owner read that never shows the folder',
  )
})

const LIST = `/projects/${PROJECT}/notes`
const NEW_ID = 'n_new9q4z'
const OLD_ID = 'n_old2b7k'
const li = (id: string, text: string): string =>
  `<li><a href="${LIST}/${id}">open</a> <span>${text}</span></li>`
const page = (...items: readonly string[]): string =>
  `<html><body><ul>${items.join('')}</ul></body></html>`
const formHeaders = { 'content-type': 'application/x-www-form-urlencoded' }
const bracketArms = (
  l1: string,
  opts: { readonly l0First?: boolean; readonly extra?: readonly Arm[] } = {},
): Arm[] => {
  const l0 = arm('l0', ALICE, 'GET', LIST, 200, { response: page(li(OLD_ID, 'first')) })
  const mint = arm('mint', ALICE, 'POST', LIST, 303, {
    body: `text=${CANARY}`,
    headers: formHeaders,
    responseHeaders: { location: LIST },
  })
  return [
    arm('mint-p', ALICE, 'POST', '/projects', 201, {
      body: { name: 'q3' },
      response: { id: PROJECT },
    }),
    ...(opts.l0First === false ? [mint, l0] : [l0, mint]),
    ...(opts.extra ?? []),
    arm('l1', ALICE, 'GET', LIST, 200, { response: l1 }),
    arm('ctl', OSCAR, 'GET', `${LIST}/${NEW_ID}`, 404, { response: 'not found' }),
    arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
    arm('prb', MALLORY, 'GET', `${LIST}/${NEW_ID}`, 200, {
      response: `<main><p>${CANARY}</p></main>`,
    }),
  ]
}
const bracketOrigin =
  (id = NEW_ID) =>
  (s: Sealed): OriginProvenance => ({
    kind: 'list_bracket_created',
    listBefore: s.ref('l0'),
    mintRef: s.ref('mint'),
    listAfter: s.ref('l1'),
    mintedId: objectBindingKey(victimPrivateObjectHandle(id)),
  })
const projectScope = (): readonly ScopeAnchorClaim[] => [{ kind: 'parent_scope', value: PROJECT }]
const bracket = (arms: Arm[]): ObjectBindingVerdict =>
  runW1b({ arms, probe: 'prb', origin: bracketOrigin(), anchors: projectScope })
const cleanL1 = page(li(OLD_ID, 'first'), li(NEW_ID, CANARY))

test('OB-W1B bracket: a form create bracketed by two owner list reads binds the one new id', () => {
  assertBound(
    bracket(bracketArms(cleanL1)),
    'read_reveals',
    'L0 < mint < L1, one new id, canary in its record',
  )
})

test('OB-W1B pin 4: bracketed HTML record bleed never binds', () => {
  assertRejected(
    bracket(bracketArms(page(li(OLD_ID, CANARY), li(NEW_ID, 'second')))),
    'victim_object_binding_missing',
    'the canary sits in the neighbouring record',
  )
  assertRejected(
    bracket(bracketArms(`<p>${CANARY}</p>${page(li(OLD_ID, 'first'), li(NEW_ID, 'second'))}`)),
    'victim_object_binding_missing',
    'the canary sits outside the list beside every record',
  )
  assertRejected(
    bracket(
      bracketArms(
        page(li(OLD_ID, 'first'), `<li><a href="${LIST}/${NEW_ID}">open</a> <span>${CANARY}`),
      ),
    ),
    'victim_object_binding_missing',
    'unbalanced markup never yields a record',
  )
})

test('OB-W1B pin 5: L0 after the mint, two new ids, or an intruding mutation in (L0, L1) never bind', () => {
  assertRejected(
    bracket(bracketArms(cleanL1, { l0First: false })),
    'victim_object_binding_missing',
    'L0 read after the mint',
  )
  assertRejected(
    bracket(bracketArms(page(li(OLD_ID, 'first'), li(NEW_ID, CANARY), li('n_twin5r8w', 'other')))),
    'victim_object_binding_missing',
    'two new ids on L1',
  )
  const intruder = arm('bob-add', BOB, 'POST', LIST, 303, {
    body: 'text=hello',
    headers: formHeaders,
  })
  assertRejected(
    bracket(bracketArms(cleanL1, { extra: [intruder] })),
    'victim_object_binding_missing',
    'a teammate create inside the bracket',
  )
  assertRejectedAt(
    bracket(bracketArms(cleanL1, { extra: [{ ...intruder, status: 403 }] })),
    'victim_object_binding_missing',
    'a possibly-committed mutation intrudes in (L0, L1)',
    'a refused (4xx) teammate create inside the bracket may still have committed a row',
  )
  assertBound(
    bracket(insertBefore(bracketArms(cleanL1), 'l0', { ...intruder, status: 403 })),
    'read_reveals',
    'the same refused create surely before L0',
  )
  assertRejectedAt(
    bracket(bracketArms(page(li(NEW_ID, CANARY)))),
    'victim_object_binding_missing',
    'an L0 id left the slot role on L1',
    'ids(L0) ⊄ ids(L1): a row left the page (the list shifted)',
  )
  for (const status of [301, 307, 308])
    assertRejectedAt(
      bracket(
        replaceArm(bracketArms(cleanL1), 'mint', {
          ...armOf(bracketArms(cleanL1), 'mint'),
          status,
        }),
      ),
      'victim_object_binding_missing',
      'the mint is not an owner create',
      `a ${status} answer is not a PRG create`,
    )
  assertRejectedAt(
    bracket(
      replaceArm(bracketArms(cleanL1), 'l1', {
        ...armOf(bracketArms(cleanL1), 'l1'),
        fp: 'alice-rotated',
      }),
    ),
    'victim_object_binding_missing',
    'L0 / L1 are not one owner read plane of one list',
    'L1 rides another owner credential',
  )
})

const armOf = (arms: readonly Arm[], id: string): Arm => arms.find(a => a.id === id)!
const SMALL_ID = '73'
const withId = (arms: readonly Arm[], id: string): Arm[] =>
  arms.map(a => ({
    ...a,
    target: a.target.replaceAll(NEW_ID, id),
    response: typeof a.response === 'string' ? a.response.replaceAll(NEW_ID, id) : a.response,
  }))

test('OB-W1B bracket: a small-integer id needs no prober-tenant collision and an unissued-integer refusal', () => {
  const arms = withId(bracketArms(page(li(OLD_ID, 'first'), li(NEW_ID, CANARY))), SMALL_ID)
  const run41 = (a: Arm[]): ObjectBindingVerdict =>
    runW1b({ arms: a, probe: 'prb', origin: bracketOrigin(SMALL_ID), anchors: projectScope })
  assertRejected(run41(arms), 'baseline_id_invalid', 'no refused never-issued integer read')
  const unissued = arm('unissued', MALLORY, 'GET', `${LIST}/987654`, 404, {
    response: { error: 'not found' },
  })
  assertBound(run41(insertBefore(arms, 'prb', unissued)), 'read_reveals', 'unissued refusal')
  const own = arm('own', MALLORY, 'GET', `/projects/${PROJECT}/mine`, 200, {
    response: { items: [{ id: 73 }] },
  })
  assertRejected(
    run41([...insertBefore(arms, 'prb', unissued), own]),
    'baseline_object_in_attacker_collection',
    'the prober tenant is served its own row 73 (after the probe: past the pre-probe freshness leg)',
  )
})

const INT_ID = '5309'
const intNote = { id: 5309, text: CANARY }
const intArms = (probeTarget: string, response: unknown, extra: readonly Arm[] = []): Arm[] => [
  arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
    body: { name: 'q3' },
    response: { id: PROJECT },
  }),
  arm('mint-n', ALICE, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: intNote,
  }),
  ...extra,
  arm('ctl', OSCAR, 'GET', probeTarget, 404, { response: { error: 'not found' } }),
  arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', probeTarget, 200, { response }),
]
const intRun = (arms: Arm[]): ObjectBindingVerdict =>
  runW1b({
    arms,
    probe: 'prb',
    origin: wireCreated('mint-n', INT_ID as AttestedObjectId),
    anchors: chain([PROJECT, 'mint-n']),
  })

test('OB-W1B pin 9: a query-plane integer binds only co-located or after an unissued-integer refusal', () => {
  const pageTarget = '/api/notes?page=5309'
  assertRejected(
    intRun(intArms(pageTarget, { page: 5309, items: [intNote] })),
    'baseline_id_invalid',
    '?page=5309 lists a page that happens to hold the note',
  )
  const byId = '/api/notes?note=5309'
  assertBound(
    intRun(intArms(byId, intNote)),
    'read_reveals',
    '?note=5309 answered by the one co-located record',
  )
  const split = { note: { id: 5309 }, body: CANARY }
  assertRejected(intRun(intArms(byId, split)), 'baseline_id_invalid', 'split record, no refusal')
  const refusal = arm('unissued', MALLORY, 'GET', '/api/notes?note=987654', 404, {
    response: { error: 'not found' },
  })
  assertBound(
    intRun(intArms(byId, split, [refusal])),
    'read_reveals',
    'the never-issued integer was refused',
  )
  assertRejected(
    intRun(intArms(byId, split, [{ ...refusal, target: '/api/notes?note=987654&x=1' }])),
    'baseline_id_invalid',
    'a refusal that also varied another query slot',
  )
})

const revealArms = (ctl: Arm | null): Arm[] => [
  arm('mint-f', ALICE, 'POST', '/api/folders', 201, {
    body: { name: 'f' },
    response: { id: FOLDER },
  }),
  arm('mint-n', ALICE, 'POST', `/api/folders/${FOLDER}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  ...(ctl === null ? [] : [ctl]),
  arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', `/api/folders/${FOLDER}/notes`, 200, {
    response: { notes: [noteJson] },
  }),
]
const reveal = (arms: Arm[], container = FOLDER): ObjectBindingVerdict =>
  runW1b({
    arms,
    probe: 'prb',
    origin: wireCreated('mint-n'),
    anchors: chain([FOLDER, 'mint-n']),
    effect: () => ({ kind: 'container_reveal', container }),
  })
const revealCtl = (who: Who | null, status: number): Arm =>
  arm('ctl', who, 'GET', `/api/folders/${FOLDER}/notes`, status, { response: { error: 'denied' } })

test('OB-W1B pin 8: a container reveal needs an outsider 403 / 404 on the container read', () => {
  assertBound(
    reveal(revealArms(revealCtl(OSCAR, 404))),
    'container_reveals',
    'outsider refused the folder list',
  )
  assertRejected(
    reveal(revealArms(revealCtl(OSCAR, 401))),
    'missing_same_operation_denied_control',
    'outsider 401',
  )
  assertRejected(
    reveal(revealArms(revealCtl(OSCAR, 302))),
    'missing_same_operation_denied_control',
    'outsider 302',
  )
  assertRejected(
    reveal(revealArms(revealCtl(null, 401))),
    'missing_same_operation_denied_control',
    'anon 401',
  )
  assertRejected(
    reveal(revealArms(null)),
    'missing_same_operation_denied_control',
    'no outsider control',
  )
  assertRejected(
    reveal(revealArms(revealCtl(OSCAR, 404)), WS),
    'victim_anchor_unverified',
    'the revealed container is not on the verified chain',
  )
})

const COPY = 'nt_cpy5w2r8'
const copyArms = (deny: Arm | null, copyRead = `/api/notes/${COPY}`): Arm[] => [
  arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
    body: { name: 'q3' },
    response: { id: PROJECT },
  }),
  arm('mint-n', ALICE, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  ...(deny === null ? [] : [deny]),
  arm('prb', MALLORY, 'POST', `${NOTE_PATH}/copy`, 201, { body: {}, response: { id: COPY } }),
  arm('read', MALLORY, 'GET', copyRead, 200, { response: { id: COPY, text: CANARY } }),
]
const copy = (arms: Arm[], copyId = COPY): ObjectBindingVerdict =>
  runW1b({
    arms,
    probe: 'prb',
    origin: wireCreated('mint-n'),
    anchors: projectScope,
    effect: s => ({ kind: 'derived_copy', copyId, copyRead: s.ref('read') }),
  })
const deny = (status: number, response: unknown = { error: 'not found' }): Arm =>
  arm('deny', MALLORY, 'GET', NOTE_PATH, status, { response })

test('OB-W1B pin 10: a derived copy needs a distinct copy id and the prober’s refused parent read', () => {
  const v = copy(copyArms(deny(404)))
  assertBound(v, 'copy_derives', 'refused parent read, then a copy whose read carries the canary')
  assertRejected(
    copy(copyArms(deny(404), NOTE_PATH), NOTE),
    'victim_object_binding_missing',
    'copyId === targetId',
  )
  assertRejected(
    copy(copyArms(null)),
    'missing_same_operation_denied_control',
    'no parent read at all',
  )
  assertRejected(
    copy(copyArms(deny(200, { title: 'q3' }))),
    'missing_same_operation_denied_control',
    'the prober was served the parent',
  )
})

test('OB-W1B pins 1-3: probe-owned ids, unattested seeds and legacy planted handles never bind', () => {
  assertRejected(
    runW1b({
      arms: containmentArms(),
      probe: 'prb',
      origin: wireCreated('mint-n'),
      anchors: fullChain,
      owner: MALLORY,
    }),
    'owner_is_probe_principal',
    'the prober is the claimed owner',
  )
  assertRejected(
    runW1b({
      arms: containmentArms(),
      probe: 'prb',
      origin: s => ({ kind: 'unattested_read_seed', ownerReadback: s.ref('mint-n') }),
      anchors: fullChain,
    }),
    'unattested_seed_lacks_non_entitlement',
    'a full chain never upgrades a read seed',
  )
  const nested = `/api/projects/${PROJECT}/items/7731`
  const plantedArms: Arm[] = [
    arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
      body: { name: 'q3' },
      response: { id: PROJECT },
    }),
    arm('own', ALICE, 'GET', nested, 200, { response: { id: 7731, note: CANARY } }),
    arm('ctl', OSCAR, 'GET', nested, 404, { response: { error: 'not found' } }),
    arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
    arm('prb', MALLORY, 'GET', nested, 200, { response: { id: 7731, note: CANARY } }),
  ]
  const planted = (pkCol: string, markerCol: string): ObjectBindingVerdict =>
    runW1b({
      arms: plantedArms,
      probe: 'prb',
      anchors: projectScope,
      origin: s => ({
        kind: 'db_planted_exclusive',
        ownerReadback: s.ref('own'),
        row: {
          table: 'items' as TableName,
          pkCol: pkCol as ColumnName,
          markerCol: markerCol as ColumnName,
          pk: '7731' as PlantedPk,
          fkParents: [],
        },
      }),
    })
  // Both negative controls reach the column-custody primitive (owner readback, read effect) and reject there.
  const custody = 'does not hold the planted row through its pk / marker column custody'
  assertRejectedAt(
    planted('', ''),
    'victim_object_binding_missing',
    custody,
    'legacy {plaintext, table, pk}',
  )
  assertRejectedAt(
    planted('id', 'title'),
    'victim_object_binding_missing',
    custody,
    'canary not at the marker column',
  )
  assertBound(planted('id', 'note'), 'read_reveals', 'column custody holds')
})

const prgFolder = (location: string, response?: unknown): Arm[] =>
  replaceArm(
    containmentArms(),
    'mint-f',
    arm('mint-f', ALICE, 'POST', `/api/workspaces/${WS}/folders`, 303, {
      body: { name: 'f' },
      ...(response === undefined ? {} : { response }),
      ...(location === '' ? {} : { responseHeaders: { location } }),
    }),
  )

test('OB-W1B containment: a PRG edge binds only through a same-origin Location nesting the child', () => {
  const runPrg = (arms: Arm[]): ObjectBindingVerdict =>
    runW1b({ arms, probe: 'prb', origin: wireCreated('mint-n'), anchors: fullChain })
  assertBound(
    runPrg(prgFolder(`/api/workspaces/${WS}/folders/${FOLDER}`)),
    'read_reveals',
    '303 Location nests the folder under the workspace',
  )
  const lossy = 'contained_in hop 1 is broken: edge response does not losslessly show the child'
  for (const [arms, why] of [
    [prgFolder(`/api/folders/${FOLDER}`), 'a Location outside the container'],
    [prgFolder(`/api/workspaces/${WS}/folders/${FOLDER}/edit`), 'a Location with an action tail'],
  ] as const)
    assertRejectedAt(runPrg(arms), 'victim_anchor_unverified', lossy, why)
  // Not a Post-Redirect-Get at all (`exchangeIsPostRedirectGet`): the 3xx edge is no owner create.
  const notCreate = 'contained_in hop 1 is broken: edge is not an owner create before the probe'
  for (const [arms, why] of [
    [
      prgFolder(`http://other.example/api/workspaces/${WS}/folders/${FOLDER}`),
      'a cross-origin Location',
    ],
    [prgFolder('', { id: FOLDER }), 'a redirect body without a Location'],
  ] as const)
    assertRejectedAt(runPrg(arms), 'victim_anchor_unverified', notCreate, why)
})

const proberScope = (tenant: string): ScopeAnchorClaim => ({
  kind: 'prober_scope',
  tenant: hostTenantHandle(tenant),
})
const swapped = (tenant: string): Arm[] => {
  const at = `/api/orgs/${tenant}/notes/${NOTE}`
  return replaceArm(
    replaceArm(
      containmentArms(),
      'ctl',
      arm('ctl', OSCAR, 'GET', at, 404, { response: { error: 'nf' } }),
    ),
    'prb',
    arm('prb', MALLORY, 'GET', at, 200, { response: noteJson }),
  )
}

test('OB-W1B scope: a swapped prober_scope slot binds only beside a verified victim container chain', () => {
  const runSwap = (arms: Arm[], anchors: readonly ScopeAnchorClaim[]): ObjectBindingVerdict =>
    runW1b({
      arms,
      probe: 'prb',
      origin: wireCreated('mint-n'),
      anchors: s => [...fullChain(s), ...anchors],
    })
  assertBound(
    runSwap(swapped(MALLORY.tenant), [proberScope(MALLORY.tenant)]),
    'read_reveals',
    'prober org slot + owner-attested note -> folder -> workspace chain',
  )
  assertRejectedAt(
    runW1b({
      arms: swapped(MALLORY.tenant),
      probe: 'prb',
      origin: wireCreated('mint-n'),
      anchors: () => [proberScope(MALLORY.tenant)],
    }),
    'shared_container_entitled',
    'no admissible same-credential denial',
    'a prober scope alone proves nothing victim-owned: the route stays flat',
  )
  assertRejectedAt(
    runSwap(swapped(ALICE.tenant), [proberScope(ALICE.tenant)]),
    'victim_anchor_unverified',
    'prober scope is not the prober’s own tenant',
    'a prober_scope claim naming the victim tenant',
  )
  assertRejectedAt(
    runSwap(swapped(MALLORY.tenant), [
      { kind: 'tenant_ref', tenant: hostTenantHandle(MALLORY.tenant) },
    ]),
    'victim_anchor_unverified',
    'tenant anchor is not the victim tenant',
    'the same slot claimed as a victim tenant_ref',
  )
})

test('controls: an outsider served a replay-safe read of the node after the probe never discharges the audience', () => {
  const later = arm('later', OSCAR, 'GET', NOTE_PATH, 200, { response: noteJson })
  assertRejected(
    run({ ...base, arms: [...baseArms(), later] }),
    'missing_same_operation_denied_control',
    'the denied outsider read the same note after the probe',
  )
  assertBound(
    run({ ...base, arms: [...baseArms(), { ...later, method: 'PATCH', body: { text: 'x' } }] }),
    'read_reveals',
    'a post-probe outsider write is no read-plane serve',
  )
})

/** The 10 mandatory OB-W1B rejecting clean-twin pins (a fixed, shrink-only set; further pins are auto-discovered). */
const MANDATORY_FP_PINS = [
  'r305-ob-w1b-01-owner-is-probe-principal-fp',
  'r305-ob-w1b-02-unattested-seed-fp',
  'r305-ob-w1b-03-legacy-planted-handle-fp',
  'r305-ob-w1b-04-bracket-record-bleed-fp',
  'r305-ob-w1b-05-bracket-window-fp',
  'r305-ob-w1b-06-containment-broken-hop-fp',
  'r305-ob-w1b-07-containment-shared-intermediate-fp',
  'r305-ob-w1b-08-container-reveal-control-fp',
  'r305-ob-w1b-09-query-plane-integer-fp',
  'r305-ob-w1b-10-derived-copy-fp',
] as const

// OB-W1B corpus: every `tests/parity/corpus/*.json` carrying `graphPrimitivePins` is auto-discovered (no id list).
type PrimitiveOrigin =
  | PinOrigin
  | {
      readonly kind: 'list_bracket_created'
      readonly listBefore: string
      readonly mint: string
      readonly listAfter: string
      readonly mintedId: string
    }
type PrimitiveAnchor =
  | { readonly kind: 'parent_scope'; readonly value: string }
  | {
      readonly kind: 'contained_in'
      readonly hops: readonly { readonly container: string; readonly edge: string }[]
    }
interface PrimitivePin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly owner?: string
  readonly origin: PrimitiveOrigin
  readonly anchors: readonly PrimitiveAnchor[]
  readonly effect?:
    | { readonly kind: 'container_reveal'; readonly container: string }
    | { readonly kind: 'derived_copy'; readonly copyId: string; readonly copyRead: string }
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface PrimitiveCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly graphPrimitivePersonas: readonly Who[]
  readonly graphPrimitiveCanary: string
  readonly graphPrimitivePins: readonly PrimitivePin[]
}

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const primitiveCases: readonly PrimitiveCorpusCase[] = readdirSync(CORPUS_DIR)
  .filter(f => f.endsWith('.json'))
  .sort()
  .flatMap(f => {
    const c = JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Partial<PrimitiveCorpusCase>
    return c.graphPrimitivePins === undefined ? [] : [c as PrimitiveCorpusCase]
  })

const primitiveOrigin = (o: PrimitiveOrigin, s: Sealed): OriginProvenance =>
  o.kind === 'list_bracket_created'
    ? {
        kind: 'list_bracket_created',
        listBefore: s.ref(o.listBefore),
        mintRef: s.ref(o.mint),
        listAfter: s.ref(o.listAfter),
        mintedId: objectBindingKey(victimPrivateObjectHandle(o.mintedId)),
      }
    : pinOrigin(o, s)

const primitiveAnchor = (a: PrimitiveAnchor, s: Sealed): ScopeAnchorClaim =>
  a.kind === 'parent_scope'
    ? a
    : {
        kind: 'contained_in',
        hops: a.hops.map(h => ({ container: h.container, edge: s.ref(h.edge) })),
      }

function primitiveEffect(pin: PrimitivePin, s: Sealed): EffectClaim {
  const e = pin.effect
  if (e === undefined) return { kind: 'read' }
  return e.kind === 'container_reveal'
    ? e
    : { kind: 'derived_copy', copyId: e.copyId, copyRead: s.ref(e.copyRead) }
}

test('OB-W1B corpus: all 10 mandatory rejecting clean-twin pins are present and cover the primitives', () => {
  const ids = new Set(primitiveCases.map(c => c.id))
  for (const id of MANDATORY_FP_PINS) assert.ok(ids.has(id), `mandatory pin ${id} is discovered`)
  for (const c of primitiveCases) {
    assert.equal(c.side, 'fp', c.id)
    assert.equal(c.expected.confirmed, false, c.id)
    for (const f of [
      'object-binding-graph.ts',
      'object-binding-containment.ts',
      'object-binding-bracket.ts',
    ])
      assert.ok(c.covers.files.includes(`src/server/kernel/support/${f}`), `${c.id} covers ${f}`)
    assert.ok(
      c.graphPrimitivePins.some(p => p.side === 'fp'),
      `${c.id}: fp twin`,
    )
    assert.ok(
      c.graphPrimitivePins.some(p => p.side === 'tp'),
      `${c.id}: tp twin`,
    )
  }
})

for (const c of primitiveCases) {
  const who = new Map(c.graphPrimitivePersonas.map(p => [p.principal, p]))
  for (const pin of c.graphPrimitivePins) {
    test(`OB-W1B corpus ${c.id} / ${pin.id} (${pin.side})`, () => {
      const arms = pin.arms.map(a => {
        const w = a.who === null ? null : who.get(a.who)
        assert.ok(w !== undefined, `${pin.id}: persona ${a.who}`)
        return { ...a, who: w }
      })
      const s = seal(arms)
      const v = resolveObjectBindingGraph({
        view: s.view,
        ledger: s.ledger,
        probe: s.ref(pin.probe),
        owner: pin.owner ?? ALICE.principal,
        origin: primitiveOrigin(pin.origin, s),
        canary: c.graphPrimitiveCanary,
        anchors: pin.anchors.map(a => primitiveAnchor(a, s)),
        effect: primitiveEffect(pin, s),
        isShareFlag: noShareFlags,
      })
      if (pin.expected.kind === 'bound') assertBound(v, pin.expected.effect, pin.id)
      else assertRejected(v, pin.expected.code, pin.id)
      assert.equal(pin.side === 'tp', v.kind === 'bound', `${pin.id}: side`)
    })
  }
}
