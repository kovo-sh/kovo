/**
 * @kernel
 * `decodeAddressPlanes` (object-address-planes.ts) keeps a JSON body leaf's type in `AddressSlot.valueType`. Post-merge
 * R3-05 P0 (`kernel-r305-fix-p0-kernel-r3-80d3e243771b-p0-d74f816b1a`): `exact` was `String(leaf.value)`, so a direct
 * write control sending a second field as a JSON string while the probe sent the same digits as a JSON number compared
 * equal in `sameWriteBody` and `write_lands` bound on a denial a type-validating server explains by the varied type.
 * The R3-05 corpus case `r305-c106-json-type-control-a6698c9a2ea0-fp` is replayed pin by pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import {
  decodeAddressPlanes,
  foldRequestHeaders,
} from '../src/server/kernel/support/object-address-planes.ts'
import type { AddressSlot } from '../src/server/kernel/support/object-address-planes.ts'
import { resolveObjectBindingGraph } from '../src/server/kernel/support/object-binding-graph.ts'
import type {
  BindingExchange,
  ObjectBindingVerdict,
} from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4600'
const json = (v: unknown): string | null =>
  v === undefined || v === null ? null : JSON.stringify(v)

function bodySlots(body: string): readonly AddressSlot[] {
  const planes = decodeAddressPlanes(
    {
      method: 'PATCH',
      target: '/api/items/it_1',
      headers: foldRequestHeaders({ 'content-type': 'application/json' }),
      attestedAuthHeaders: [],
      body,
    },
    () => false,
  )
  assert.equal(planes.kind, 'decoded')
  return planes.kind === 'decoded' ? planes.slots.filter(s => s.carrier.plane === 'body_json') : []
}
/** The operation identity of one leaf: its wire type plus its verbatim decoded value. */
const exactOf = (body: string, slotPath: string): string | undefined => {
  const s = bodySlots(body).find(
    x => x.carrier.plane === 'body_json' && x.carrier.slotPath === slotPath,
  )
  return s === undefined ? undefined : JSON.stringify([s.valueType, s.exact])
}

test('OB-R3: a GraphQL document leaf lifts each inline literal to its own typed slot beside a value-free document slot', () => {
  const doc =
    'query Q { list(id: "L1", filter: { tag: "t9" }, ids: ["a", "b"], first: 1.0, on: true) { id } }'
  const slots = bodySlots(JSON.stringify({ query: doc }))
  assert.deepEqual(
    slots.map(s => [
      s.carrier.plane === 'body_json' && s.carrier.slotPath,
      s.valueType,
      s.exact,
      s.folded,
    ]),
    [
      [
        'query',
        'graphql_document',
        doc.replace(/"L1"|"t9"|"a"|"b"|1\.0|true/g, '\u0000'),
        doc.replace(/"L1"|"t9"|"a"|"b"|1\.0|true/g, '\u0000').toLowerCase(),
      ],
      ['query(id)', 'graphql_string', 'L1', 'l1'],
      ['query(filter.tag)', 'graphql_string', 't9', 't9'],
      ['query(ids.0)', 'graphql_string', 'a', 'a'],
      ['query(ids.1)', 'graphql_string', 'b', 'b'],
      ['query(first)', 'graphql_number', '1.0', '1'],
      ['query(on)', 'json_literal', 'true', 'true'],
    ],
  )
  // Only literals under a multi-element list are `listed`.
  assert.deepEqual(
    slots.map(s => s.carrier.plane === 'body_json' && s.carrier.listed),
    [false, false, false, true, true, false, false],
  )
  // A GraphQL string and number of the same digits never share a typed identity.
  assert.notEqual(
    exactOf(JSON.stringify({ query: '{ a(n: "7") { id } }' }), 'query(n)'),
    exactOf(JSON.stringify({ query: '{ a(n: 7) { id } }' }), 'query(n)'),
  )
})

test('OB-R3: a document holding any value outside its lifted literals keeps its leaf whole', () => {
  for (const doc of [
    'query { list(id: "L1", tag: T9) { id } }',
    'query Q($t: String = "t9") { list(id: "L1", tag: $t) { id } }',
    'query Q @cached(key: "t9") { list(id: "L1") { id } }',
    'query Q($t: String @scope(on: true)) { list(id: "L1", tag: $t) { id } }',
    'query { list(id: "L1") { id } other: list(id: "t9") { id } }',
    'query A { list(id: "L1") { id } } query B { viewer { name } }',
    '"t9" query { list(id: "L1") { id } }',
    'query { list(id: 99999999999999999999) { id } }',
    'query { list(id: "L1\u0000") { id } }',
    '{ viewer { name } }',
    'list(id: "L1")',
  ]) {
    const slots = bodySlots(JSON.stringify({ query: doc }))
    assert.deepEqual(
      slots.map(s => [s.valueType, s.exact]),
      [['json_string', doc]],
      doc,
    )
  }
})

test('a JSON string and a JSON number of the same digits never share a typed identity', () => {
  assert.notEqual(exactOf('{"rank":"7"}', 'rank'), exactOf('{"rank":7}', 'rank'))
  assert.notEqual(exactOf('{"rank":"-0"}', 'rank'), exactOf('{"rank":-0}', 'rank'))
  assert.notEqual(exactOf('{"rank":"1e21"}', 'rank'), exactOf('{"rank":1e21}', 'rank'))
  assert.notEqual(exactOf('{"rank":0}', 'rank'), exactOf('{"rank":-0}', 'rank'))
  // A string's escapes decode: one decoded text, one identity.
  assert.equal(exactOf('{"rank":"7"}', 'rank'), exactOf('{"rank":"\\u0037"}', 'rank'))
})

// P0 `kernel-r305-fix-p0-kernel-r3-2ddee2ac2742-p0-7bbe7d6f60`: a number's `exact` was its shortest round-trip numeral,
// so a control sending `7.0` / `7e0` where the probe sent `7` compared equal, though a strict integer decoder refuses it.
test('a JSON number keeps its verbatim wire numeral: spellings of one double never share an identity', () => {
  for (const [a, b] of [
    ['7', '7.0'],
    ['7', '7e0'],
    ['7', '70E-1'],
    ['700', '7E2'],
    ['1.5', '1.50'],
    ['-0', '-0.0'],
    ['0', '0e0'],
  ] as const) {
    assert.notEqual(
      exactOf(`{"rank":${a}}`, 'rank'),
      exactOf(`{"rank":${b}}`, 'rank'),
      `${a} vs ${b}`,
    )
    assert.equal(exactOf(`{"rank":${b}}`, 'rank'), JSON.stringify(['json_number', b]))
  }
  // Whitespace around a numeral is not part of it.
  assert.equal(exactOf('{"rank": 7.0 }', 'rank'), exactOf('{"rank":7.0}', 'rank'))
  // The folded search key stays the decoded value: `7.0` still finds an id spelled `7`.
  const listed = bodySlots('{"rank":[7.0,1E2,-0.0]}')
  assert.ok(listed.every(s => s.valueType === 'json_number'))
  assert.deepEqual(
    listed.map(s => [s.folded, s.exact]),
    [
      ['7', '7.0'],
      ['100', '1E2'],
      ['0', '-0.0'],
    ],
  )
})

test('the folded search key stays the bare decoded value; a string exact keeps its text verbatim', () => {
  const [num] = bodySlots('{"rank":7}')
  const [str] = bodySlots('{"rank":"Ab\\"7"}')
  assert.equal(num?.folded, '7')
  assert.equal(str?.folded, 'ab"7')
  assert.equal(str?.exact, 'Ab"7', 'a string exact is its decoded text verbatim (never re-escaped)')
  // P0 6af9855f4f: the JSON type rides in `valueType`, never as delimiter bytes a claimed canary span could cover.
  assert.equal(str?.valueType, 'json_string')
  assert.equal(num?.exact, '7')
  assert.equal(num?.valueType, 'json_number')
})

// P0 `kernel-r305-fix-p0-kernel-r3-60c1301648fd-p0-fd3c92b855`: a boolean, `null` or empty-container leaf emitted no
// slot, so a control body varying only such a leaf compared equal to the probe's in `exactList` / `sameWriteBody`.
test('every JSON body terminal is a typed slot: booleans, null and empty containers never vanish', () => {
  for (const [a, b] of [
    ['true', 'false'],
    ['null', '{}'],
    ['null', '[]'],
    ['[]', '{}'],
    ['true', '"true"'],
    ['null', '"null"'],
    ['false', '0'],
  ] as const)
    assert.notEqual(exactOf(`{"x":${a}}`, 'x'), exactOf(`{"x":${b}}`, 'x'), `${a} vs ${b}`)
  for (const lit of ['true', 'false', 'null', '{}', '[]'])
    assert.equal(exactOf(`{"x":${lit}}`, 'x'), JSON.stringify(['json_literal', lit]))
  // A field present as `null` is a slot a body without that field lacks.
  assert.notEqual(bodySlots('{"a":"v","b":null}').length, bodySlots('{"a":"v"}').length)
  // Listed literals keep their index path and list position.
  assert.deepEqual(
    bodySlots('{"flags":[true,null,{},[]]}').map(s => [s.carrier, s.exact]),
    [
      [{ plane: 'body_json', slotPath: 'flags[0]', listed: true }, 'true'],
      [{ plane: 'body_json', slotPath: 'flags[1]', listed: true }, 'null'],
      [{ plane: 'body_json', slotPath: 'flags[2]', listed: true }, '{}'],
      [{ plane: 'body_json', slotPath: 'flags[3]', listed: true }, '[]'],
    ],
  )
  // A scalar or empty root is one slot at the root path.
  assert.deepEqual(
    bodySlots('{}').map(s => s.exact),
    ['{}'],
  )
  // The depth ceiling still exhausts on an over-deep empty container (never read as a literal).
  const deep = `${'{"a":'.repeat(16)}{}${'}'.repeat(16)}`
  const planes = decodeAddressPlanes(
    {
      method: 'PATCH',
      target: '/api/items/it_1',
      headers: foldRequestHeaders({ 'content-type': 'application/json' }),
      attestedAuthHeaders: [],
      body: deep,
    },
    () => false,
  )
  assert.deepEqual(planes, { kind: 'undecidable', gap: 'unreadable_plane' })
})

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
interface PinArm {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  /** The request body text verbatim (a numeral spelling `body` cannot carry through `JSON.stringify`). */
  readonly bodyText?: string
  readonly response?: unknown
}
type Arm = Omit<PinArm, 'who'> & { readonly who: Who | null }
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: {
    readonly kind: 'wire_created'
    readonly mint: string
    readonly mintedId: string
  }
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
  readonly effect: {
    readonly kind: 'write'
    readonly mutationCanary: string
    readonly ownerAfter: string
  }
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

const bodyOf = (a: Arm): string | null => a.bodyText ?? json(a.body)
const headersOf = (a: Arm): Record<string, string> => ({
  ...(a.who === null ? {} : { authorization: `Bearer ${a.who.principal}-credential` }),
  ...(bodyOf(a) === null ? {} : { 'content-type': 'application/json' }),
})

function verdictOf(pin: GraphPin, arms: readonly Arm[], canary: string): ObjectBindingVerdict {
  const view = sealLiveEvidenceView(
    arms.map((a, i) => {
      const headers = headersOf(a)
      const text = json(a.response)
      return {
        exchangeId: a.id,
        epoch: { id: 'epoch-json-type' },
        seq: i + 1,
        sent: 100 * i + 1,
        done: 100 * i + 9,
        target: a.target,
        status: a.status,
        responseBody:
          text === null
            ? { kind: 'absent' as const }
            : {
                kind: 'raw_wire' as const,
                text,
                wireBytes: Buffer.byteLength(text),
                declaredBytes: null,
                captureTruncated: false,
              },
        request: {
          origin: ORIGIN,
          method: a.method,
          headers,
          attestedAuthHeaders: a.who === null ? [] : ['authorization'],
          body: bodyOf(a),
        },
        wire: {
          requestHeaders: Object.entries(headers),
          responseHeaders: [['content-type', 'application/json'] as const],
        },
      }
    }),
  )
  const refOf = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: refOf(a.id),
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
      body: bodyOf(a),
    },
  }))
  const owner = arms.find(a => a.id === pin.origin.mint)?.who
  assert.ok(owner, `${pin.id}: owner of ${pin.origin.mint}`)
  return resolveObjectBindingGraph({
    view,
    ledger,
    probe: refOf(pin.probe),
    owner: owner.principal,
    origin: {
      kind: 'wire_created',
      mintRef: refOf(pin.origin.mint),
      slot: { plane: 'body_json', slotPath: 'id' },
      mintedId: objectBindingKey(victimPrivateObjectHandle(pin.origin.mintedId)),
    },
    canary,
    anchors: pin.anchors,
    effect: {
      kind: 'write',
      mutationCanary: pin.effect.mutationCanary,
      ownerAfter: refOf(pin.effect.ownerAfter),
    },
    isShareFlag: () => false,
  })
}

/**
 * `a6698c9a2ea0`: a control varying a non-canary field's JSON type. `13a66b20e780` (post-merge P0
 * `kernel-r305-fix-p0-kernel-r3-3e348b139fa3-p0-6af9855f4f`): a worker-claimed mutation canary spanning a string leaf's
 * quotes or a whole numeral, so a control of the other JSON type filled the canary span. `9760b0cabdaa` (post-merge P0
 * `kernel-r305-fix-p0-kernel-r3-2ddee2ac2742-p0-7bbe7d6f60`): a control spelling a non-canary number differently.
 * `1cbb91b660a1` (post-merge P0 `kernel-r305-fix-p0-kernel-r3-60c1301648fd-p0-fd3c92b855`): a control varying only a
 * boolean, `null` or empty-container leaf.
 */
const CASE_IDS = [
  'r305-c106-json-type-control-a6698c9a2ea0-fp',
  'r305-c106-canary-type-marker-13a66b20e780-fp',
  'r305-c106-numeral-spelling-9760b0cabdaa-fp',
  'r305-c106-json-literal-1cbb91b660a1-fp',
] as const

for (const caseId of CASE_IDS) {
  const corpus = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${caseId}.json`), 'utf8'),
  ) as GraphCorpusCase

  test(`R3-05 corpus ${caseId}: a rejecting FP case over the object address planes`, () => {
    assert.equal(corpus.id, caseId)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/support/object-address-planes.ts',
      'src/server/kernel/support/object-binding-audience.ts',
    ])
      assert.ok(corpus.covers.files.includes(f), `covers ${f}`)
    assert.ok(corpus.objectGraphPins.some(p => p.side === 'fp'))
    assert.ok(corpus.objectGraphPins.some(p => p.side === 'tp'))
  })

  const personas = new Map(corpus.objectGraphPersonas.map(p => [p.principal, p]))
  for (const pin of corpus.objectGraphPins) {
    test(`R3-05 corpus ${caseId} / ${pin.id} (${pin.side})`, () => {
      const arms = pin.arms.map(a => {
        const who = a.who === null ? null : personas.get(a.who)
        assert.ok(who !== undefined, `${pin.id}: persona ${a.who}`)
        return { ...a, who }
      })
      const v = verdictOf(pin, arms, corpus.objectGraphCanary)
      if (pin.expected.kind === 'bound') {
        assert.equal(
          v.kind,
          'bound',
          `${pin.id}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`,
        )
        if (v.kind === 'bound') assert.equal(v.effect.kind, pin.expected.effect, pin.id)
      } else {
        assert.equal(v.kind, 'rejected', pin.id)
        if (v.kind === 'rejected') assert.equal(v.code, pin.expected.code, `${pin.id}: ${v.detail}`)
      }
      assert.equal(pin.side === 'tp', v.kind === 'bound', `${pin.id}: side`)
    })
  }
}
