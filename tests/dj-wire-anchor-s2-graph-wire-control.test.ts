/**
 * @kernel
 * DJ-WIRE-ANCHOR S2 (R3-05): the k2 object-binding graph's two wire-anchored lifts, each with its paired true positive
 * and the mandatory clean-twin negative controls (synthetic `tenant-a` / `tenant-b` / `tenant-c` personas only):
 *   - `smallIntCanaryCustody` (object-binding-audience.ts): a small integer id the owner's mint showed in two slots
 *     (`id: 4` beside `category_id: 4`) binds only through one-record `(id, canary)` co-location on the mint and the
 *     probe, never when the id went public, was the prober's own, or sits outside the canary record;
 *   - `wireControlRefutesShareVeto` (object-binding-controls.ts): an ancestor share flag on a cross-tenant read is lifted
 *     only by a same-route credential-free 401 plus a live equal-tier third-tenant 403, with no non-owner served the
 *     probed route; a public, community-wide, org-shared or role-mismatched twin keeps `victim_anchor_public_or_shared`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { resolveObjectBindingGraph } from '../src/server/kernel/support/object-binding-graph.ts'
import type { ObjectBindingCase } from '../src/server/kernel/support/object-binding-graph.ts'
import type {
  BindingExchange,
  ObjectBindingVerdict,
} from '../src/server/kernel/support/object-binding-types.ts'

const CANARY = 'kovo_s2_q8d2f7a51c3e8b605'
const PROJECT = 'prj_qxzkwm'
const NOTE = 'nt_hqvzrw'
const ORIGIN = 'http://127.0.0.1:3900'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
const ALICE: Who = { principal: 'alice', tenant: 'tenant-a', tier: 'member' }
const BOB: Who = { principal: 'bob', tenant: 'tenant-a', tier: 'member' }
const CAROL: Who = { principal: 'carol', tenant: 'tenant-a', tier: 'member' }
const MALLORY: Who = { principal: 'mallory', tenant: 'tenant-b', tier: 'member' }
const OSCAR: Who = { principal: 'oscar', tenant: 'tenant-b', tier: 'member' }
const TRENT: Who = { principal: 'trent', tenant: 'tenant-c', tier: 'member' }
const TINA: Who = { principal: 'tina', tenant: 'tenant-c', tier: 'member' }
const VERA: Who = { principal: 'vera', tenant: 'tenant-c', tier: 'viewer' }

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
  extra: Pick<Arm, 'body' | 'response'> = {},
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
      epoch: { id: 'epoch-s2' },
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
  const ledger = arms.map(a => {
    const ref = view.ref(a.id)
    assert.ok(!('kind' in ref), `${a.id} sealed`)
    refs.set(a.id, ref as AttestedExchangeRef)
    return {
      ref: ref as AttestedExchangeRef,
      principal: a.who?.principal ?? null,
      credentialFingerprint: a.who?.principal ?? null,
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
const visibilityFlag = (k: string, v: unknown): boolean => k === 'visibility' && v === 'public'

function run(
  arms: readonly Arm[],
  mintedId: string,
  isShareFlag: ObjectBindingCase['isShareFlag'] = noShareFlags,
): ObjectBindingVerdict {
  const s = seal(arms)
  return resolveObjectBindingGraph({
    view: s.view,
    ledger: s.ledger,
    probe: s.ref('prb'),
    owner: ALICE.principal,
    origin: {
      kind: 'wire_created',
      mintRef: s.ref('mint'),
      slot: { plane: 'body_json', slotPath: 'id' },
      mintedId: objectBindingKey(victimPrivateObjectHandle(mintedId)),
    },
    canary: CANARY,
    anchors: [{ kind: 'parent_scope', value: PROJECT }],
    effect: { kind: 'read' },
    isShareFlag,
  })
}

function assertBound(v: ObjectBindingVerdict, msg: string): void {
  assert.equal(v.kind, 'bound', `${msg}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`)
  if (v.kind === 'bound') {
    assert.equal(v.effect.kind, 'read_reveals', msg)
    assert.equal(v.audience.kind, 'outsider_http_denied', msg)
  }
}

/** Rejected with `code` at the leg whose detail names `stage` (never an earlier, unrelated leg). */
function assertRejectedAt(v: ObjectBindingVerdict, code: string, stage: string, msg: string): void {
  assert.equal(v.kind, 'rejected', msg)
  if (v.kind === 'rejected') {
    assert.equal(v.code, code, `${msg}: ${v.detail}`)
    assert.ok(v.detail.includes(stage), `${msg}: stage ${stage} != ${v.detail}`)
  }
}

const replace = (arms: readonly Arm[], id: string, next: Arm | null): Arm[] =>
  arms.flatMap(a => (a.id === id ? (next === null ? [] : [next]) : [a]))
const insertBefore = (arms: readonly Arm[], id: string, extra: Arm): Arm[] =>
  arms.flatMap(a => (a.id === id ? [extra, a] : [a]))

const mintProject = arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
  body: { name: 'q3' },
  response: { id: PROJECT },
})

// ---------------------------------------------------------------------------------------------------------------
// smallIntCanaryCustody: `id: 4` beside the server-assigned `category_id: 4` on the owner's mint.
// ---------------------------------------------------------------------------------------------------------------

const ITEM_PATH = `/api/projects/${PROJECT}/items/4`
const itemJson = { id: 4, category_id: 4, title: CANARY }
const SMALL_INT = 'first sighted as value_collision'

const smallIntArms = (): Arm[] => [
  mintProject,
  arm('mint', ALICE, 'POST', `/api/projects/${PROJECT}/items`, 201, {
    body: { title: CANARY },
    response: itemJson,
  }),
  arm('ctl', OSCAR, 'GET', ITEM_PATH, 404, { response: { error: 'not found' } }),
  arm('alive-o', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', ITEM_PATH, 200, { response: itemJson }),
]

test('small-int TP: a two-slot id co-located with the canary in one record on mint and probe binds', () => {
  assertBound(run(smallIntArms(), '4'), 'small-int TP')
})

test('small-int clean twin: an outsider denial its principal is later served (any int spelling) never counts', () => {
  for (const target of [ITEM_PATH, `${ITEM_PATH}?fresh=1`, `/api/items?id=4`]) {
    const flip = arm('flip', OSCAR, 'GET', target, 200, { response: { ok: true } })
    assertRejectedAt(
      run(insertBefore(smallIntArms(), 'prb', flip), '4'),
      'missing_same_operation_denied_control',
      'outsider denial',
      `served after: ${target}`,
    )
  }
})

test('small-int clean twin: an id an anonymous caller was shown before the probe keeps the public veto', () => {
  const stats = arm('anon-stats', null, 'GET', `/api/projects/${PROJECT}/stats`, 200, {
    response: { latest_item: 4 },
  })
  assertRejectedAt(
    run(insertBefore(smallIntArms(), 'prb', stats), '4'),
    'victim_anchor_public_or_shared',
    SMALL_INT,
    'public small int',
  )
  const anonRead = arm('anon-read', null, 'GET', ITEM_PATH, 200, { response: { id: 4 } })
  assertRejectedAt(
    run(insertBefore(smallIntArms(), 'prb', anonRead), '4'),
    'victim_anchor_public_or_shared',
    SMALL_INT,
    'anonymous 2xx on the probed address',
  )
})

test('small-int clean twin: the prober’s own same-integer object never binds (observer custody)', () => {
  const own = (response: unknown) =>
    arm('own', MALLORY, 'POST', '/api/projects/prj_mbxkqz/items', 201, {
      body: { title: 'mine' },
      response,
    })
  // The prober's own create AFTER the owner's: the owner's two-slot first sight hides it, its tenant custody does not.
  const after = insertBefore(smallIntArms(), 'ctl', own({ id: 4, category_id: 4, title: 'mine' }))
  assertRejectedAt(run(after, '4'), 'victim_anchor_public_or_shared', SMALL_INT, 'own id after')
  // The prober's own single-slot create BEFORE the owner's: two principals' responses showed it, and it was shown
  // before the owner's mint, so the mint never first-showed it.
  const before = insertBefore(smallIntArms(), 'mint', own({ id: 4, title: 'mine' }))
  assertRejectedAt(run(before, '4'), 'victim_anchor_public_or_shared', SMALL_INT, 'own id before')
})

test('small-int clean twin: an integer outside the canary record (count metadata) never binds', () => {
  const counted = { id: 7, title: CANARY, stats: { count: 4, rank: 4 } }
  const arms = smallIntArms().map(a =>
    a.id === 'mint' || a.id === 'prb' ? { ...a, response: counted } : a,
  )
  assertRejectedAt(run(arms, '4'), 'victim_anchor_public_or_shared', SMALL_INT, 'count metadata')
  const split = {
    items: [
      { id: 4, category_id: 4 },
      { id: 5, title: CANARY },
    ],
  }
  const probeSplit = replace(
    smallIntArms(),
    'prb',
    arm('prb', MALLORY, 'GET', ITEM_PATH, 200, { response: split }),
  )
  assertRejectedAt(
    run(probeSplit, '4'),
    'victim_anchor_public_or_shared',
    SMALL_INT,
    'probe record',
  )
})

test('small-int clean twin: an id the owner’s mint request supplied is never a mint', () => {
  const supplied = smallIntArms().map(a =>
    a.id === 'mint' ? { ...a, body: { title: CANARY, category_id: 4 } } : a,
  )
  assertRejectedAt(
    run(supplied, '4'),
    'victim_object_binding_missing',
    'requester_supplied',
    'requester-supplied id',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// wireControlRefutesShareVeto: an ancestor `visibility: public` scalar on a cross-tenant read.
// ---------------------------------------------------------------------------------------------------------------

const NOTE_PATH = `/api/projects/${PROJECT}/notes/${NOTE}`
const noteJson = { id: NOTE, text: CANARY }
const flagged = { project: { id: PROJECT, visibility: 'public', note: noteJson } }
const SHARE = 'flagged shared'
/** A served page naming neither the note nor its project (an earlier leg would otherwise name the rejection). */
const summary = { visibility: 'public' }

/** Owner mints project + note; anonymous 401 + live third-tenant 403 + prober-tenant 404 on the probed route. */
const shareArms = (prober: Who = MALLORY, peerCtl: Who = OSCAR, third: Who = TRENT): Arm[] => [
  mintProject,
  arm('mint', ALICE, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  arm('anon', null, 'GET', NOTE_PATH, 401, { response: { error: 'unauthorized' } }),
  arm('third', third, 'GET', NOTE_PATH, 403, { response: { error: 'forbidden' } }),
  arm('alive-t', third, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('ctl', peerCtl, 'GET', NOTE_PATH, 404, { response: { error: 'not found' } }),
  arm('alive-o', peerCtl, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', prober, 'GET', NOTE_PATH, 200, { response: flagged }),
]

test('share-veto TP: same-route anonymous 401 + live equal-tier third-tenant 403 lift an ancestor flag', () => {
  assertBound(run(shareArms(), NOTE, visibilityFlag), 'refuted ancestor flag')
  // Its unflagged twin binds too; the flagged one without the wire controls keeps the veto.
  assertBound(run(shareArms(), NOTE), 'unflagged twin')
  const bare = replace(replace(shareArms(), 'anon', null), 'third', null)
  assertRejectedAt(
    run(bare, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'no wire controls',
  )
})

test('share-veto clean twin: an intentionally public record (anonymous 200 on the probed route) keeps the veto', () => {
  const pub = replace(
    shareArms(),
    'anon',
    arm('anon', null, 'GET', NOTE_PATH, 200, { response: summary }),
  )
  assertRejectedAt(
    run(pub, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'public',
  )
  const both = insertBefore(
    shareArms(),
    'prb',
    arm('anon-ok', null, 'GET', NOTE_PATH, 200, { response: summary }),
  )
  assertRejectedAt(
    run(both, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'anon flip',
  )
})

test('share-veto clean twin: a community record (third tenant served the probed route) keeps the veto', () => {
  const served = arm('tina', TINA, 'GET', NOTE_PATH, 200, { response: summary })
  // Another third-tenant member served the probed route, beside a third-tenant denial there.
  const beside = insertBefore(shareArms(), 'prb', served)
  assertRejectedAt(
    run(beside, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'served',
  )
  // Restricted only on another route: that denial is no same-operation control.
  const elsewhere = replace(
    beside,
    'third',
    arm('third', TRENT, 'GET', `${NOTE_PATH}/history`, 403, { response: { error: 'forbidden' } }),
  )
  assertRejectedAt(
    run(elsewhere, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'other route',
  )
  const elsewhereOnly = replace(elsewhere, 'tina', null)
  assertRejectedAt(
    run(elsewhereOnly, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'denied only elsewhere',
  )
})

test('share-veto clean twin: an org-shared same-tenant peer round keeps the veto', () => {
  const peer = shareArms(BOB, CAROL)
  assertBound(run(peer, NOTE), 'unflagged peer twin')
  assertRejectedAt(
    run(peer, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'peer round',
  )
})

test('share-veto clean twin: a lower-role third-tenant denial never lifts the veto', () => {
  const lower = shareArms(MALLORY, OSCAR, VERA)
  assertRejectedAt(
    run(lower, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'viewer 403',
  )
})

test('share-veto clean twin: a dead third-tenant session or a later mutation never lifts the veto', () => {
  const dead = replace(shareArms(), 'alive-t', null)
  assertRejectedAt(
    run(dead, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'dead session',
  )
  const grant = arm('grant', ALICE, 'POST', `/api/projects/${PROJECT}/members`, 201, {
    body: { role: 'reader' },
    response: { ok: true },
  })
  const granted = insertBefore(shareArms(), 'ctl', grant)
  assertRejectedAt(
    run(granted, NOTE, visibilityFlag),
    'victim_anchor_public_or_shared',
    SHARE,
    'grant window',
  )
})
