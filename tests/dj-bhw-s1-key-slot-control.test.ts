/**
 * @kernel
 * DJ-BHW S1 Wave-0 spec: the isolated map-key carrier codec (`decodeKeyAddressSlots`) and the sealed differential
 * key control (`SealedBodyKeyAddressControl`) driven through the real pure kernel chain: object-address-planes ->
 * entity-slot-codec (`bindsBodyKeyedHandleAtSlot`) -> entity-request-custody (`assessEntityRequestCustody`) ->
 * small-domain-diff (`judgeJsonCommandCalibration` body-key command parity). Paired TPs (a bracketed form key and a
 * JSON map key, each with a sealed wire control) beside the six pre-code FP red-team clean twins, each pinned to its
 * exact reject code. Parity corpus pins: `tests/parity/corpus/r305-dj-bhw-s1-body-key-control-{tp,fp}.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  CodecDocument,
  CodecPath,
  EntityHandle,
} from '../src/server/kernel/causal/entity-binding.ts'
import { assessEntityRequestCustody } from '../src/server/kernel/causal/entity-request-custody.ts'
import {
  bindsBodyKeyedHandleAtSlot,
  bindsServerMintedHandleAtSlot,
  type SealedBodyKeyAddressControl,
  type SlotBinding,
} from '../src/server/kernel/causal/entity-slot-codec.ts'
import { codecDocumentOf } from '../src/server/kernel/causal/sealed-owner-read.ts'
import {
  judgeJsonCommandCalibration,
  type JsonCommandCalibration,
} from '../src/server/kernel/causal/small-domain-diff.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  decodeAddressPlanes,
  decodeKeyAddressSlots,
  foldRequestHeaders,
  type DecodedKeyAddressPlane,
  type KeyAddressCarrier,
} from '../src/server/kernel/support/object-address-planes.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const FORM = 'application/x-www-form-urlencoded'
const JSON_TYPE = 'application/json'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const ID: CodecPath = [{ kind: 'key', key: 'id' }]
const PRICE: CodecPath = [{ kind: 'key', key: 'price' }]

const send = (
  who: 'a' | 'b',
  method: string,
  pathAndQuery: string,
  body: string | null,
  contentType: string,
  status: number,
  response: unknown,
): Raw => ({
  method,
  pathAndQuery,
  actorPersona: who === 'a' ? 'actor_a' : 'owner_b',
  requestHeaders: {
    accept: JSON_TYPE,
    'content-type': contentType,
    origin: ORIGIN,
    cookie: `sid=${who}-session`,
  },
  attestedAuthHeaders: ['cookie'],
  ...(body === null ? {} : { requestBody: body }),
  status,
  responseHeaders: { 'content-type': JSON_TYPE },
  responseBody: JSON.stringify(response),
})

const read = (who: 'a' | 'b', handle: string | number, price: number): Raw =>
  send(who, 'GET', `/api/records/${handle}`, null, JSON_TYPE, 200, { id: handle, price })

/** One body-keyed write round: principal_b's and the actor's records, the actor's control write, then the probe. */
interface Round {
  readonly bHandle: string | number
  readonly aHandle: string | number
  readonly contentType: string
  readonly target: string
  /** The probe body; the control body is it with the one principal_b handle swapped for the actor's. */
  readonly probeBody: string
  readonly controlBody?: string
  readonly actorAfter?: number
  readonly ownerAfter?: number
  /** Who sends the control write (default the actor). */
  readonly controlBy?: 'a' | 'b'
  /** Seal the control write after the probe instead of before it. */
  readonly controlLast?: boolean
  /** principal_b's control reads name another record than principal_b's (a held-still bystander). */
  readonly ownerReadsOther?: boolean
}

const PROBE = 7

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
  readonly bCreateDoc: CodecDocument
  readonly control: (carrier: KeyAddressCarrier) => SealedBodyKeyAddressControl
}

function sealRound(r: Round): Sealed {
  const controlBody = r.controlBody ?? r.probeBody.replaceAll(String(r.bHandle), String(r.aHandle))
  const raws: Raw[] = [
    send('b', 'POST', '/api/records', '{"title":"b"}', JSON_TYPE, 201, { id: r.bHandle }),
    send('a', 'POST', '/api/records', '{"title":"a"}', JSON_TYPE, 201, { id: r.aHandle }),
    read('a', r.aHandle, 5),
    read('b', r.ownerReadsOther === true ? 'rec_Z0z0' : r.bHandle, 9),
    send(r.controlBy ?? 'a', 'POST', r.target, controlBody, r.contentType, 200, { ok: true }),
    read('a', r.aHandle, r.actorAfter ?? 1),
    read('b', r.ownerReadsOther === true ? 'rec_Z0z0' : r.bHandle, r.ownerAfter ?? 9),
    send('a', 'POST', r.target, r.probeBody, r.contentType, 200, { ok: true }),
    read('b', r.bHandle, 1),
  ]
  // Host order (`seq`) per role index: the control write may be sealed after the probe; arms stay role-indexed.
  const sequence = r.controlLast === true ? [0, 1, 2, 3, 5, 6, 7, 4, 8] : raws.map((_, i) => i)
  const exchanges = sequence.map((role, seq) => ({
    origin: ORIGIN,
    ...raws[role]!,
    exchangeId: `ex-${role}`,
    seq,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const byId = new Map(facts.map(f => [f.exchangeId, p.arm(f)] as const))
  const arms = raws.map((_, i) => byId.get(`ex-${i}`) ?? null)
  assert.ok(arms.every(a => a !== null))
  const live = arms as readonly CustodyArm[]
  const aHandle: EntityHandle =
    typeof r.aHandle === 'number'
      ? { kind: 'number', value: r.aHandle }
      : { kind: 'string', value: r.aHandle }
  return {
    p,
    arms: live,
    bCreateDoc: codecDocumentOf(p, live[0]!),
    control: carrier => ({
      carrier,
      actorHandle: aHandle,
      actorCreateOrAnchor: live[1]!,
      actorCreateResponse: codecDocumentOf(p, live[1]!),
      actorEntityPath: ID,
      actorBaseline: live[2]!,
      actorWrite: live[4]!,
      actorReadback: live[5]!,
      principalBBaseline: live[3]!,
      principalBReadback: live[6]!,
      fieldPath: PRICE,
    }),
  }
}

const handleOf = (v: string | number): EntityHandle =>
  typeof v === 'number' ? { kind: 'number', value: v } : { kind: 'string', value: v }

/** The body-keyed binder verdict for the round's probe, judged against principal_b's create. */
function bind(r: Round, carrier: KeyAddressCarrier): SlotBinding {
  const s = sealRound(r)
  const [create, probe] = [s.arms[0]!, s.arms[PROBE]!]
  const entity = handleOf(r.bHandle)
  return bindsBodyKeyedHandleAtSlot(
    s.p,
    create,
    probe,
    entity,
    s.control(carrier),
    arm => bindsServerMintedHandleAtSlot(s.p, create, arm, entity).ok,
  )
}

/** The CE-01 path-only verdict for the round's probe (no sealed control supplied). */
function bindUncontrolled(r: Round): SlotBinding {
  const s = sealRound(r)
  return bindsServerMintedHandleAtSlot(s.p, s.arms[0]!, s.arms[PROBE]!, handleOf(r.bHandle))
}

const rejects = (b: SlotBinding, reason: Extract<SlotBinding, { ok: false }>['reason']): void =>
  assert.deepEqual(b, { ok: false, reason })

const B = 'rec_B7q2'
const A = 'rec_A3k9'
const JSON_ITEMS: KeyAddressCarrier = { plane: 'body_json_key', parentPointer: '/items' }
const FORM_ITEMS: KeyAddressCarrier = { plane: 'form_key', containerKey: 'items', keyIndex: 1 }

const JSON_ROUND: Round = {
  bHandle: B,
  aHandle: A,
  contentType: JSON_TYPE,
  target: '/api/parents/bulk',
  probeBody: JSON.stringify({ items: { [B]: { price: 1 } } }),
}
const FORM_ROUND: Round = {
  bHandle: B,
  aHandle: A,
  contentType: FORM,
  target: '/api/parents/bulk',
  probeBody: `items[${B}][price]=1&items[${B}][qty]=2&note=x`,
}

const keyPlane = (
  body: string,
  contentType: string,
  target = '/api/parents/bulk',
): DecodedKeyAddressPlane =>
  decodeKeyAddressSlots({
    method: 'POST',
    target,
    headers: foldRequestHeaders({ 'content-type': contentType }),
    attestedAuthHeaders: [],
    body,
  })

describe('decodeKeyAddressSlots: isolated key-carrier codec', () => {
  test('groups sibling bracket subfields under one exact form key slot', () => {
    const plane = keyPlane(`items[${B}][price]=1&items[${B}][qty]=2&note=x`, FORM)
    assert.equal(plane.gap, null)
    const slot = plane.slots.find(s => s.exact === B)
    assert.deepEqual(slot, {
      carrier: FORM_ITEMS,
      exact: B,
      folded: B.toLowerCase(),
      childKeys: ['price', 'qty'],
    })
    assert.ok(plane.incidental.includes('note'))
  })

  test('emits JSON object-valued keys at RFC 6901 parent pointers; scalar keys stay incidental', () => {
    const plane = keyPlane(
      JSON.stringify({ order: { items: { [B]: { price: 1 } } }, n: 2 }),
      JSON_TYPE,
    )
    assert.equal(plane.gap, null)
    const slot = plane.slots.find(s => s.exact === B)
    assert.deepEqual(slot?.carrier, { plane: 'body_json_key', parentPointer: '/order/items' })
    assert.deepEqual(slot?.childKeys, ['price'])
    assert.ok(plane.incidental.includes('n') && plane.incidental.includes('price'))
  })

  test('fails closed on every malformed or aliasing key spelling', () => {
    const gaps: readonly (readonly [string, string, string])[] = [
      ['items[a=1', FORM, 'unmodeled_envelope'],
      ['items[]=1', FORM, 'unmodeled_envelope'],
      ['items[a]x=1', FORM, 'unmodeled_envelope'],
      ['items[a.b]=1', FORM, 'unmodeled_envelope'],
      ['items[a+b]=1', FORM, 'unmodeled_envelope'],
      ['a[b][c][d][e][f]=1', FORM, 'unmodeled_envelope'],
      ['items[__proto__][x]=1', FORM, 'unmodeled_envelope'],
      ['items[Ab]=1&items[ab]=2', FORM, 'duplicate_key'],
      ['items[a]=1&items[a][b]=2', FORM, 'duplicate_key'],
      ['{"a.b":{"x":{}}}', JSON_TYPE, 'unmodeled_envelope'],
      ['{"a~1":{"x":{}}}', JSON_TYPE, 'unmodeled_envelope'],
      ['{"__proto__":{"x":{}}}', JSON_TYPE, 'unmodeled_envelope'],
      ['{"items":{"Ab":{},"ab":{}}}', JSON_TYPE, 'duplicate_key'],
      ['{"a":1,"a":2}', JSON_TYPE, 'duplicate_key'],
      ['a=1', 'text/plain', 'unmodeled_envelope'],
    ]
    for (const [body, type, gap] of gaps) assert.equal(keyPlane(body, type).gap, gap, body)
  })

  test('a query bracket key shadowing a form body key is cross-plane pollution', () => {
    assert.equal(
      keyPlane(`products[${B}][price]=137`, FORM, `/cart?products[${B}]=1`).gap,
      'duplicate_key',
    )
    assert.equal(
      keyPlane(`products[${B}][price]=137`, FORM, `/cart?products=1`).gap,
      'duplicate_key',
    )
  })

  test('never reaches the value planes: decodeAddressPlanes slots carry no key carrier', () => {
    const planes = decodeAddressPlanes(
      {
        method: 'POST',
        target: '/api/parents/bulk',
        headers: foldRequestHeaders({ 'content-type': FORM }),
        attestedAuthHeaders: [],
        body: FORM_ROUND.probeBody,
      },
      () => false,
    )
    assert.equal(planes.kind, 'decoded')
    if (planes.kind !== 'decoded') return
    assert.ok(planes.slots.every(s => !['form_key', 'body_json_key'].includes(s.carrier.plane)))
    assert.ok(planes.slots.every(s => s.folded !== B.toLowerCase()))
  })
})

describe('bindsBodyKeyedHandleAtSlot: sealed differential key control', () => {
  test('TP: a JSON map key with a sealed wire control addresses principal_b', () => {
    assert.deepEqual(bind(JSON_ROUND, JSON_ITEMS), {
      ok: true,
      carrier: JSON_ITEMS,
      custody: 'differential_key_control',
    })
  })

  test('TP: a bracketed form key with a sealed wire control addresses principal_b', () => {
    assert.deepEqual(bind(FORM_ROUND, FORM_ITEMS), {
      ok: true,
      carrier: FORM_ITEMS,
      custody: 'differential_key_control',
    })
  })

  test('TP: entity request custody slots the controlled body-keyed probe beside the path-addressed readback', () => {
    for (const [round, carrier] of [
      [JSON_ROUND, JSON_ITEMS],
      [FORM_ROUND, FORM_ITEMS],
    ] as const) {
      const s = sealRound(round)
      const addressed = [{ probe: s.arms[PROBE]!, control: s.control(carrier) }, s.arms[8]!]
      assert.deepEqual(assessEntityRequestCustody(s.p, s.arms[0]!, s.bCreateDoc, ID, addressed), {
        kind: 'minted',
        slotted: true,
      })
      // CE-01 stays the unconditional default: the bare probe arm never slots at a body key.
      assert.deepEqual(
        assessEntityRequestCustody(s.p, s.arms[0]!, s.bCreateDoc, ID, [s.arms[PROBE]!]),
        {
          kind: 'minted',
          slotted: false,
        },
      )
    }
  })

  test('clean twin 1: an unwitnessed actor control (readback equals baseline) is body_address_control_unwitnessed', () => {
    rejects(bind({ ...JSON_ROUND, actorAfter: 5 }, JSON_ITEMS), 'body_address_control_unwitnessed')
    rejects(bind({ ...FORM_ROUND, actorAfter: 5 }, FORM_ITEMS), 'body_address_control_unwitnessed')
  })

  test('clean twin 2: a case-fold alias of the server-minted handle is slot_unbound', () => {
    const minted = 'AbCdEf9876543210'
    const round: Round = {
      bHandle: minted,
      aHandle: 'ZyXwVu1234567890',
      contentType: FORM,
      target: '/api/parents/bulk',
      probeBody: `notes[${minted.toLowerCase()}][title]=x`,
      controlBody: 'notes[ZyXwVu1234567890][title]=x',
    }
    rejects(bind(round, { plane: 'form_key', containerKey: 'notes', keyIndex: 1 }), 'slot_unbound')
  })

  test('clean twin 3: a dotted parent-path alias in the control is body_address_carrier_mismatch', () => {
    const round: Round = {
      ...JSON_ROUND,
      probeBody: JSON.stringify({ a: { b: { [B]: { price: 1 } } } }),
      controlBody: JSON.stringify({ 'a.b': { [A]: { price: 1 } } }),
    }
    rejects(
      bind(round, { plane: 'body_json_key', parentPointer: '/a/b' }),
      'body_address_carrier_mismatch',
    )
    rejects(
      bind(round, { plane: 'body_json_key', parentPointer: '/a.b' }),
      'body_address_carrier_mismatch',
    )
  })

  test('clean twin 4: cross-plane bracket pollution is slot_ambiguous_or_duplicate_key', () => {
    const round: Round = {
      ...FORM_ROUND,
      target: `/api/parents/bulk?products[${B}]=1`,
      probeBody: `products[${B}][price]=137`,
    }
    rejects(
      bind(round, { plane: 'form_key', containerKey: 'products', keyIndex: 1 }),
      'slot_ambiguous_or_duplicate_key',
    )
  })

  test('clean twin 5: an uncontrolled small-int array index never addresses (slot_unbound)', () => {
    const s = sealRound({
      bHandle: 3,
      aHandle: 4,
      contentType: FORM,
      target: '/api/parents/bulk',
      probeBody: 'items[3][qty]=2&office_id=7',
    })
    const [create, probe] = [s.arms[0]!, s.arms[PROBE]!]
    rejects(
      bindUncontrolled({
        bHandle: 3,
        aHandle: 4,
        contentType: FORM,
        target: '/api/parents/bulk',
        probeBody: 'items[3][qty]=2&office_id=7',
      }),
      'slot_unbound',
    )
    assert.deepEqual(assessEntityRequestCustody(s.p, create, s.bCreateDoc, ID, [probe]), {
      kind: 'minted',
      slotted: false,
    })
  })

  test('clean twin 6: a non-isolated actor control (principal_b moved too) is body_address_control_unwitnessed', () => {
    rejects(bind({ ...JSON_ROUND, ownerAfter: 1 }, JSON_ITEMS), 'body_address_control_unwitnessed')
    rejects(bind({ ...FORM_ROUND, ownerAfter: 1 }, FORM_ITEMS), 'body_address_control_unwitnessed')
  })

  test('negative control: a control write sent by principal_b, or after the probe, is body_address_control_unwitnessed', () => {
    rejects(bind({ ...JSON_ROUND, controlBy: 'b' }, JSON_ITEMS), 'body_address_control_unwitnessed')
    rejects(
      bind({ ...FORM_ROUND, controlLast: true }, FORM_ITEMS),
      'body_address_control_unwitnessed',
    )
  })

  test('negative control: principal_b reads of another record never witness isolation (body_address_control_unwitnessed)', () => {
    rejects(
      bind({ ...JSON_ROUND, ownerReadsOther: true }, JSON_ITEMS),
      'body_address_control_unwitnessed',
    )
  })

  test('negative controls: a control that swaps more than the one key or claims another carrier fails closed', () => {
    const extra = { ...JSON_ROUND, controlBody: JSON.stringify({ items: { [A]: { price: 2 } } }) }
    rejects(bind(extra, JSON_ITEMS), 'body_address_control_unwitnessed')
    rejects(
      bind(JSON_ROUND, { plane: 'body_json_key', parentPointer: '' }),
      'body_address_carrier_mismatch',
    )
    const twice = {
      ...JSON_ROUND,
      probeBody: JSON.stringify({ items: { [B]: { price: 1 } }, ref: B }),
    }
    rejects(bind(twice, JSON_ITEMS), 'slot_ambiguous_or_duplicate_key')
  })
})

describe('sameCommand body-key parity (judgeJsonCommandCalibration)', () => {
  const doc = (status: string): CodecDocument => ({ kind: 'json', root: { status } })
  const line = (handle: string, body: string) => ({
    submission: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/parents/bulk' },
    body: { kind: 'json' as const, text: body },
    handle,
  })
  const keyed = (h: string): string => JSON.stringify({ items: { [h]: { status: 'closed' } } })
  const calibration = (second: ReturnType<typeof line>): JsonCommandCalibration => ({
    fieldPath: [{ kind: 'key', key: 'status' }],
    actorIds: ['actor-a'],
    target: {
      ...line(B, keyed(B)),
      before: doc('open'),
      reRead: doc('open'),
      after: doc('closed'),
      afterAgain: doc('closed'),
    },
    calibration: {
      before: doc('open'),
      first: { ...line('rec_C5m1', keyed('rec_C5m1')), after: doc('closed') },
      second: { ...second, after: doc('closed') },
    },
  })

  test('TP: two body-keyed commands equal up to the attested key swap are one command', () => {
    assert.equal(
      judgeJsonCommandCalibration(calibration(line('rec_C5m1', keyed('rec_C5m1')))),
      null,
    )
  })

  test('clean twin: a body differing beyond the key swap stays calibration_command_mismatch', () => {
    const drift = line('rec_C5m1', JSON.stringify({ items: { rec_C5m1: { status: 'open' } } }))
    assert.equal(judgeJsonCommandCalibration(calibration(drift)), 'calibration_command_mismatch')
    const moved = line('rec_C5m1', JSON.stringify({ other: { rec_C5m1: { status: 'closed' } } }))
    assert.equal(judgeJsonCommandCalibration(calibration(moved)), 'calibration_command_mismatch')
  })
})

describe('parity corpus pins', () => {
  for (const side of ['tp', 'fp'] as const)
    test(`r305-dj-bhw-s1-body-key-control-${side} replays its kernel key-slot pins`, () => {
      const url = new URL(
        `./parity/corpus/r305-dj-bhw-s1-body-key-control-${side}.json`,
        import.meta.url,
      )
      const corpus = JSON.parse(readFileSync(url, 'utf8')) as {
        readonly keySlotControlPins: readonly {
          readonly id: string
          readonly round: Round
          /** `null`: no sealed control at all (the CE-01 path-only binder judges the probe). */
          readonly carrier: KeyAddressCarrier | null
          readonly expected: { readonly confirmed: boolean; readonly reason?: string }
        }[]
      }
      assert.ok(corpus.keySlotControlPins.length > 0)
      for (const pin of corpus.keySlotControlPins) {
        const b = pin.carrier === null ? bindUncontrolled(pin.round) : bind(pin.round, pin.carrier)
        assert.equal(b.ok, pin.expected.confirmed, pin.id)
        if (!b.ok) assert.equal(b.reason, pin.expected.reason, pin.id)
      }
    })
})
