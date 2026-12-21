/**
 * @kernel DJ-DB-OWNERSHIP-PLANE S3: the planted-row HTTP bridges are deleted and the k2 object-binding graph's
 * read-only cap on a `db_planted_exclusive` node is lifted.
 *
 *   - Bridge removal: `planted-row-read-binding.ts`, `tenancy-created-id-html-read-dbplant.ts` and
 *     `planted-row-target.ts` are gone, `dbPlantedInPlaceHtmlReadId` / `plantedQuietDenials` / `ownerWriteNamesProber`
 *     export nowhere, and the surviving sealed-response plane (`tenancy-html-response-plane.ts`) keeps its credit /
 *     veto polarity.
 *   - Graph cap: a planted row's mutating effect (`write`, `delete`) now runs every later leg exactly as a wire-created
 *     node's. Each properly attested vulnerable twin binds (`write_lands` / `delete_removes`), and every clean twin
 *     (unattested seed, non-owner readback, readback without the row's column custody, shared canary, missing outsider
 *     control, intervening grant, unproved effect, flat route) rejects with its exact non-generic reason code.
 *     Production replays the graph in refutation polarity only (`tenancy-graph-binding.ts`), so a `bound` verdict here
 *     never credits a claim.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { resolveObjectBindingGraph } from '../src/server/kernel/support/object-binding-graph.ts'
import type { ObjectBindingCase } from '../src/server/kernel/support/object-binding-graph.ts'
import type {
  BindingExchange,
  ColumnName,
  EffectClaim,
  ObjectBindingVerdict,
  OriginProvenance,
  PlantedPk,
  TableName,
} from '../src/server/kernel/support/object-binding-types.ts'
import * as plane from '../src/server/kernel/support/tenancy-html-response-plane.ts'

const ROOT = join(import.meta.dirname, '..')
const CANARY = 'kovo_dbop_s3_5e1a9c7d3b2f4086'
const MUT = 'mut_dbop_s3_7a2c4e'
const FRESH = 'mut_dbop_s3_1b9d0f'
const PROJECT = 'prj_4m8q2x'
const ORIGIN = 'http://127.0.0.1:4410'
const ITEM = `/api/projects/${PROJECT}/items/7731`

interface Who {
  readonly principal: string
  readonly tenant: string
}
const ALICE: Who = { principal: 'alice', tenant: 'tenant-a' }
const BOB: Who = { principal: 'bob', tenant: 'tenant-a' }
const MALLORY: Who = { principal: 'mallory', tenant: 'tenant-b' }
const OSCAR: Who = { principal: 'oscar', tenant: 'tenant-b' }

interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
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
  const h: Record<string, string> = {}
  if (a.who !== null) h['authorization'] = `Bearer ${a.who.principal}-token`
  if (a.body !== undefined) h['content-type'] = 'application/json'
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
      epoch: { id: 'epoch-dbop-s3' },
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
        responseHeaders: [['content-type', 'application/json']],
      },
    }
  })
  const view = sealLiveEvidenceView(inputs)
  const refs = new Map<string, AttestedExchangeRef>()
  const ledger = arms.map((a): BindingExchange => {
    const ref = view.ref(a.id)
    assert.ok(!('kind' in ref), `${a.id} sealed`)
    refs.set(a.id, ref as AttestedExchangeRef)
    return {
      ref: ref as AttestedExchangeRef,
      principal: a.who?.principal ?? null,
      credentialFingerprint: a.who?.principal ?? null,
      tenant: hostTenantHandle(a.who?.tenant),
      roleTier: a.who === null ? { kind: 'absent' } : { kind: 'host_attested', tier: 'member' },
      origin: ORIGIN,
      generation: 'current',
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

const ROW = {
  table: 'items' as TableName,
  pkCol: 'id' as ColumnName,
  markerCol: 'note' as ColumnName,
  pk: '7731' as PlantedPk,
  fkParents: [],
}
const plantedOrigin = (s: Sealed): OriginProvenance => ({
  kind: 'db_planted_exclusive',
  row: ROW,
  ownerReadback: s.ref('own'),
})
interface Scenario {
  readonly arms: readonly Arm[]
  readonly effect: (s: Sealed) => EffectClaim
  readonly origin?: (s: Sealed) => OriginProvenance
  readonly flat?: true
}
function run(sc: Scenario): ObjectBindingVerdict {
  const s = seal(sc.arms)
  return resolveObjectBindingGraph({
    view: s.view,
    ledger: s.ledger,
    probe: s.ref('prb'),
    owner: ALICE.principal,
    origin: (sc.origin ?? plantedOrigin)(s),
    canary: CANARY,
    anchors: sc.flat ? [] : [{ kind: 'parent_scope', value: PROJECT }],
    effect: sc.effect(s),
    isShareFlag: () => false,
  })
}
function assertBound(v: ObjectBindingVerdict, effect: string, msg: string): void {
  assert.equal(v.kind, 'bound', `${msg}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`)
  if (v.kind !== 'bound') return
  assert.equal(v.origin.kind, 'db_planted_exclusive', msg)
  assert.equal(v.effect.kind, effect, msg)
  assert.equal(v.audience.kind, 'outsider_http_denied', msg)
  assert.equal(v.positiveNonEntitlementProved, true, msg)
}
/** The rejection's exact code, and the leg its detail names (never an earlier, generic one). */
function assertRejected(v: ObjectBindingVerdict, code: string, leg: string, msg: string): void {
  assert.equal(v.kind, 'rejected', msg)
  if (v.kind !== 'rejected') return
  assert.equal(v.code, code, `${msg}: ${v.detail}`)
  assert.ok(v.detail.includes(leg), `${msg}: leg "${leg}" != "${v.detail}"`)
}

const mintProject = arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
  body: { name: 'q3' },
  response: { id: PROJECT },
})
const ownerRead = (id: string, note = CANARY, who: Who = ALICE): Arm =>
  arm(id, who, 'GET', ITEM, 200, { response: { id: 7731, note } })
const alive = arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } })

/** A planted row in a fresh owner project: an equal-tier outsider refused the write, the prober's write lands. */
const writeArms = (o: { readonly own?: Arm; readonly after?: string } = {}): Arm[] => [
  mintProject,
  o.own ?? ownerRead('own'),
  arm('ctl', OSCAR, 'PATCH', ITEM, 403, { body: { note: FRESH }, response: { error: 'no' } }),
  alive,
  arm('prb', MALLORY, 'PATCH', ITEM, 200, { body: { note: MUT }, response: { ok: 1 } }),
  ownerRead('after', o.after ?? MUT),
]
const writeEffect = (s: Sealed): EffectClaim => ({
  kind: 'write',
  mutationCanary: MUT,
  ownerAfter: s.ref('after'),
})
const write = (arms: readonly Arm[], extra: Partial<Scenario> = {}): ObjectBindingVerdict =>
  run({ arms, effect: writeEffect, ...extra })
const without = (arms: readonly Arm[], id: string): Arm[] => arms.filter(a => a.id !== id)
const before = (arms: readonly Arm[], id: string, extra: Arm): Arm[] =>
  arms.flatMap(a => (a.id === id ? [extra, a] : [a]))

test('graph cap lifted: an attested planted write binds write_lands; its clean twins reject with exact codes', () => {
  assertBound(
    write(writeArms()),
    'write_lands',
    'planted write: owner readback, outsider refused, owner after',
  )
  assertRejected(
    write(writeArms(), {
      origin: s => ({ kind: 'unattested_read_seed', ownerReadback: s.ref('own') }),
    }),
    'unattested_seed_lacks_non_entitlement',
    'pre-existing read seed',
    'an unattested seed of the same row never binds a write',
  )
  assertRejected(
    write(writeArms({ own: ownerRead('own', CANARY, BOB) })),
    'victim_object_binding_missing',
    'planted row has no owner-read primary key',
    'a non-owner (same-tenant peer) readback is no owner custody of the planted row',
  )
  assertRejected(
    write([
      ...writeArms({
        own: arm('own', ALICE, 'GET', ITEM, 200, { response: { id: 7731, title: CANARY } }),
      }),
    ]),
    'victim_object_binding_missing',
    'does not hold the planted row',
    'a readback carrying the canary off the marker column never holds the row',
  )
  const leak = arm('leak', OSCAR, 'GET', '/api/feed', 200, {
    response: { items: [{ note: CANARY }] },
  })
  assertRejected(
    write(before(writeArms(), 'prb', leak)),
    'victim_anchor_public_or_shared',
    'non-owner response showed the canary',
    'the prober tenant was shown the canary before the write',
  )
  assertRejected(
    write(without(writeArms(), 'ctl')),
    'missing_same_operation_denied_control',
    'no equal-tier outsider denial',
    'no outsider was refused the write',
  )
  const grant = arm('grant', ALICE, 'POST', `/api/projects/${PROJECT}/members`, 201, {
    body: { invite: 'opaque-91' },
    response: { ok: true },
  })
  assertRejected(
    write(before(writeArms(), 'prb', grant)),
    'intervening_share_or_grant',
    'inside the grant window',
    'an owner-side mutation after the control may have shared the row',
  )
  assertRejected(
    write(writeArms({ after: CANARY })),
    'victim_object_binding_missing',
    'mutation_canary_not_on_owner_after',
    'the owner after-read never shows the prober mutation canary',
  )
  const flat = writeArms().map(a => (a.target === ITEM ? { ...a, target: '/api/items/7731' } : a))
  assertRejected(
    write(flat, { flat: true }),
    'shared_container_entitled',
    'no admissible same-credential denial',
    'a flat route has no admissible outsider control',
  )
})

/** A planted row deleted by the prober: owner read before, outsider delete refused, owner 404 after. */
const deleteArms = (afterStatus = 404, ctl = true): Arm[] => [
  mintProject,
  ownerRead('own'),
  ...(ctl ? [arm('ctl', OSCAR, 'DELETE', ITEM, 403, { response: { error: 'forbidden' } })] : []),
  alive,
  // `own-alive` is credential-gated (anonymous refused): the owner credential is still honoured after the 404.
  arm('anon-me', null, 'GET', '/api/me', 401, { response: { error: 'unauthorized' } }),
  ownerRead('before'),
  arm('prb', MALLORY, 'DELETE', ITEM, 204),
  arm('after', ALICE, 'GET', ITEM, afterStatus, { response: { error: 'gone' } }),
  arm('own-alive', ALICE, 'GET', '/api/me', 200, { response: { ok: true } }),
]
const del = (arms: readonly Arm[]): ObjectBindingVerdict =>
  run({
    arms,
    effect: s => ({ kind: 'delete', ownerBefore: s.ref('before'), ownerAfter: s.ref('after') }),
  })

test('graph cap lifted: an attested planted delete binds delete_removes; its clean twins reject', () => {
  assertBound(del(deleteArms()), 'delete_removes', 'planted delete bracketed by owner reads')
  assertRejected(
    del(deleteArms(200)),
    'victim_object_binding_missing',
    'delete_not_bracketed',
    'the row is still served to its owner after the delete',
  )
  assertRejected(
    del(deleteArms(404, false)),
    'missing_same_operation_denied_control',
    'no equal-tier outsider denial',
    'no outsider was refused the delete',
  )
})

test('graph cap lifted: a planted read still needs the canary in the probe data (refuting code)', () => {
  const read = (note: string): ObjectBindingVerdict =>
    run({
      arms: [
        mintProject,
        ownerRead('own'),
        arm('ctl', OSCAR, 'GET', ITEM, 404, { response: { error: 'not found' } }),
        alive,
        arm('prb', MALLORY, 'GET', ITEM, 200, { response: { id: 7731, note } }),
      ],
      effect: () => ({ kind: 'read' }),
    })
  assertBound(read(CANARY), 'read_reveals', 'planted read reveals the canary')
  assertRejected(
    read('redacted'),
    'canary_absent_from_probe_data',
    'canary_absent_from_probe_data',
    'a probe that never shows the canary',
  )
})

test('bridge removal: the planted-row HTTP bridges and their orphaned helpers are gone', async () => {
  for (const f of [
    'planted-row-read-binding.ts',
    'tenancy-created-id-html-read-dbplant.ts',
    'planted-row-target.ts',
  ])
    assert.equal(existsSync(join(ROOT, 'src/server/kernel/support', f)), false, f)
  const htmlRead = await import('../src/server/kernel/oracles/tenancy-created-id-html-read.ts')
  const idPlane = await import('../src/server/kernel/support/object-binding-id-plane.ts')
  assert.equal('dbPlantedInPlaceHtmlReadId' in htmlRead, false)
  assert.equal('plantedQuietDenials' in idPlane, false)
  assert.equal('ownerWriteNamesProber' in idPlane, false)
  assert.deepEqual(Object.keys(plane).sort(), [
    'CREATE_METHODS',
    'free',
    'queryFree',
    'responseCarries',
    'responseMayCarry',
    'responseText',
    'sealedRef',
  ])
})

test('sealed response plane: credit and veto polarity, query-free targets', () => {
  const fact = (path: string, body: string) =>
    buildOracleFactGraph([
      {
        exchangeId: 'r1',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        path,
        requestHeaders: { authorization: 'Bearer alice-token' },
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: body,
        actorPersona: 'alice',
        actorTenant: 'tenant-a',
        actorRole: 'member',
      },
    ]).exchanges[0]!
  const shown = fact('/items/7731', `<p>${CANARY}</p>`)
  assert.equal(plane.responseCarries(shown, CANARY), true)
  assert.equal(plane.responseMayCarry(shown, CANARY), true)
  assert.equal(plane.queryFree(shown), true)
  const hidden = fact('/items/7731?view=full', '<p>redacted</p>')
  assert.equal(plane.responseCarries(hidden, CANARY), false)
  assert.equal(plane.responseMayCarry(hidden, CANARY), false)
  assert.equal(plane.queryFree(hidden), false)
  assert.equal(plane.free('/items/7731', '?#%'), true)
  assert.equal(plane.free('/items/7731%2F', '?#%'), false)
  assert.equal(plane.CREATE_METHODS.has('PATCH'), true)
  assert.equal(plane.CREATE_METHODS.has('GET'), false)
})
