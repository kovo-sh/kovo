/**
 * @kernel
 * AuthZ kernel W1b (M4, H2-strict): the scope proof (`kernel/authz/scope-proof-core.ts`). Every rejecting clean twin sits
 * beside a `TP twin:` that differs only in the fact the guard reads. Ledgers are sealed by the production `sealLedger`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, it, test } from 'node:test'
import {
  R305_BH_FACTORIES,
  R305_BH_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bh-media-type-parameter.mts'
import {
  R305_BQ_FACTORIES,
  R305_BQ_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bq-body-foreign-key.mts'
import type { AuthzEffectInput } from '../src/server/kernel/authz/authz-effect-witness.ts'
import { verifyScopeProof } from '../src/server/kernel/authz/scope-proof-core.ts'
import type { FramingDeltaKind, RoundScopeClaim } from '../src/server/kernel/authz/types.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'

type Who = 'alice' | 'bob' | null
interface Hop {
  readonly id: string
  readonly who: Who
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly location?: string
}
type ScopeKind = RoundScopeClaim['kind']
interface Claim {
  readonly scope: ScopeKind
  readonly delta: FramingDeltaKind
  readonly effect: 'canary_disclosure' | 'wire_readback_delta'
}
const hop = (id: string, who: Who, line: string, json: unknown, over: Partial<Hop> = {}): Hop => {
  const [method, target] = line.split(' ') as [string, string]
  return { id, who, method, target, body: null, status: 200, json, ...over }
}

const CANARY = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const AFTER_FLIP = 'kovo_tc_2be96d04f7a1483cb05e7d91c86fa35e' as HostCanary
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary
const NOTE_A = 'nt_a1ice0wn'
const NOTE_B = 'nt_b0bfresh'
const FORBIDDEN: Partial<Hop> = { status: 403, json: { error: 'forbidden' } }
const NO_LOGIN: Partial<Hop> = { status: 401, json: { error: 'authentication_required' } }
const titled = (title: string): string => JSON.stringify({ title })

const plain = (note: string): string => `GET /api/notes/${note}`
const escaped = (note: string): string => `GET /api/%6eotes/${note}`
const plant = hop(
  'plant',
  'bob',
  'POST /api/notes',
  { id: NOTE_B },
  { status: 201, body: titled(CANARY) },
)
const locator = hop('locator', 'bob', plain(NOTE_B), { title: CANARY })
/** The canonical request is refused around a probe that escapes one letter of the same path. */
const REFUSAL: readonly Hop[] = [
  hop('control', 'alice', escaped(NOTE_A), { title: 'mine' }),
  hop('self', 'alice', plain(NOTE_A), { title: 'mine' }),
  plant,
  locator,
  hop('d1', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('probe', 'alice', escaped(NOTE_B), { title: CANARY }),
  hop('d2', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('anon', null, escaped(NOTE_B), null, NO_LOGIN),
]
/** The owner makes a note the prober could read private, plants again, and the escaped path still serves it. */
const FLIP: readonly Hop[] = [
  hop('control', 'alice', escaped(NOTE_A), { title: 'mine' }),
  plant,
  locator,
  hop('served', 'alice', plain(NOTE_B), { title: CANARY }),
  hop(
    'flip',
    'bob',
    `PATCH /api/notes/${NOTE_B}`,
    { ok: true },
    { body: '{"visibility":"private"}' },
  ),
  hop(
    'replant',
    'bob',
    `PATCH /api/notes/${NOTE_B}`,
    { ok: true },
    { body: JSON.stringify({ memo: AFTER_FLIP }) },
  ),
  hop('d1', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('probe', 'alice', escaped(NOTE_B), { title: CANARY, memo: AFTER_FLIP }),
  hop('d2', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('anon', null, escaped(NOTE_B), null, NO_LOGIN),
]
const REFUSED: Claim = {
  scope: 'same_operation_refusal',
  delta: 'path_normalization',
  effect: 'canary_disclosure',
}
const FLIPPED: Claim = { ...REFUSED, scope: 'audience_flip' }

/** `hops` with the named ones edited. */
const edit = (
  hops: readonly Hop[],
  ...edits: readonly (readonly [string, Partial<Hop>])[]
): readonly Hop[] =>
  edits.reduce((all, [id, over]) => all.map(h => (h.id === id ? { ...h, ...over } : h)), hops)
const insertAfter = (hops: readonly Hop[], id: string, extra: Hop): readonly Hop[] =>
  hops.flatMap(h => (h.id === id ? [h, extra] : [h]))
const without = (hops: readonly Hop[], id: string): readonly Hop[] => hops.filter(h => h.id !== id)
/** `hops` with the exchange `id` moved right behind `behind`. */
const moved = (hops: readonly Hop[], id: string, behind: string): readonly Hop[] =>
  insertAfter(
    without(hops, id),
    behind,
    hops.find(h => h.id === id)!,
  )

type Refs = (id: string) => AttestedExchangeRef
function scopeOf({ scope, delta }: Claim, r: Refs): RoundScopeClaim {
  const shared = { probeRef: r('probe'), framingDelta: delta }
  if (scope === 'policy_open') return { kind: scope }
  return scope === 'same_operation_refusal'
    ? {
        ...shared,
        kind: scope,
        deniedBeforeRef: r('d1'),
        deniedAfterRef: r('d2'),
        selfServedRef: r('self'),
        anonVariantRef: r('anon'),
      }
    : {
        ...shared,
        kind: scope,
        servedBeforeRef: r('served'),
        flipRef: r('flip'),
        postFlipPlantRef: r('replant'),
        postFlipMint: { canary: AFTER_FLIP, plantedAtRef: r('replant') },
        deniedAfterRef: r('d1'),
        deniedVerifyRef: r('d2'),
        anonAfterRef: r('anon'),
      }
}
function effectOf({ effect }: Claim, r: Refs): AuthzEffectInput['claim'] {
  if (effect === 'canary_disclosure')
    return {
      kind: effect,
      effect: {
        kind: effect,
        victimMint: { canary: CANARY, plantedAtRef: r('plant') },
        ownerPlantRef: r('plant'),
        ownerLocatorRef: r('locator'),
        probeRef: r('probe'),
      },
    }
  const reads = { beforeRef: r('before'), probeRef: r('probe'), afterRef: r('after') }
  return {
    kind: effect,
    effect: { kind: effect, ...reads, churn: { kind: 'exact' } },
    writeCanary: WRITTEN,
    anon: { canary: ANON, replayRef: r('anon'), readbackRef: r('last') },
  }
}

/** `hops` as the exchanges of one round, in wire order. */
const recorded = (hops: readonly Hop[]): RawFactExchangeInput[] =>
  hops.map((h, i): RawFactExchangeInput => ({
    exchangeId: h.id,
    seq: i + 1,
    sentOrder: i * 10 + 1,
    doneOrder: i * 10 + 5,
    origin: 'https://app-a.example.test',
    method: h.method,
    pathAndQuery: h.target,
    ...(h.who === null ? {} : { actorPersona: h.who, tenant: `tenant-${h.who}`, role: 'member' }),
    requestHeaders: {
      accept: 'application/json',
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.body === null ? {} : { 'content-type': 'application/json' }),
      ...h.headers,
    },
    ...(h.body === null ? {} : { requestBody: h.body }),
    status: h.status,
    responseHeaders: {
      'content-type': 'application/json',
      ...(h.location === undefined ? {} : { location: h.location }),
    },
    responseBody: JSON.stringify(h.json),
  }))
const judge = (hops: readonly Hop[], claim: Claim = REFUSED): string =>
  judgeRecorded(recorded(hops), claim)

/** Seals `raw` as one closed fork round and returns the verdict kind, the open reason or the reject code. */
function judgeRecorded(raw: readonly RawFactExchangeInput[], claim: Claim): string {
  const sealed = sealLedger(raw)
  assert.ok(sealed, 'the ledger seals')
  const { view } = sealed.p
  const r: Refs = id => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const planted = raw.find(x => x.exchangeId === 'plant')!.responseBody
  const born = Object.values(JSON.parse(String(planted)) as Record<string, string | number>)
  const verdict = verifyScopeProof({
    round: {
      view,
      universe: {
        kind: 'hermetic_s0_fork',
        forkId: 'fk_9a2c' as ForkId,
        s0Epoch: 'ep_01' as S0EpochId,
        heapEpoch: 0,
        sessionCustody: 's0_immutable_vault',
        ledgerDispatches: raw.map(x => r(x.exchangeId)),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: born.map(String),
      },
      ledger: raw.map(x => ({
        ref: r(x.exchangeId),
        principal: x.actorPersona ?? null,
        request: {
          method: x.method,
          target: x.pathAndQuery!,
          headers: foldRequestHeaders(x.requestHeaders as Record<string, string>),
          attestedAuthHeaders: ['cookie'],
          body: typeof x.requestBody === 'string' ? x.requestBody : null,
        },
      })),
      ownerPlantRef: r('plant'),
      ownerLocatorRef: r('locator'),
      probeRef: r('probe'),
      scope: scopeOf(claim, r),
    },
    claim: effectOf(claim, r),
    identity: { kind: 'attested', persona: 'alice', identities: new Set(['usr_alice']) },
  })
  switch (verdict.kind) {
    case 'confirmed':
      assert.equal(verdict.scope.kind, claim.scope)
      return 'confirmed'
    case 'effect_policy_open':
      return verdict.reason
    case 'refused':
      return verdict.code
  }
}

describe('scope proof corpus pins', () => {
  interface Pin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expected: string
    readonly claim: Claim
    readonly hops: readonly Hop[]
  }
  const corpus = new URL('./parity/corpus/', import.meta.url)
  const files = readdirSync(corpus).filter(name => name.includes('-scope-proof-'))
  assert.ok(files.length >= 3, 'the scope-proof cases are discovered by file name')
  for (const file of files) {
    const { scopeProofPins: pins } = JSON.parse(readFileSync(new URL(file, corpus), 'utf8')) as {
      scopeProofPins: readonly Pin[]
    }
    for (const pin of pins)
      it(`${file}: ${pin.id}`, () => {
        assert.equal(judge(pin.hops, pin.claim), pin.expected)
        assert.equal(pin.side === 'tp', pin.expected === 'confirmed')
      })
  }
})

describe('same operation refusal', () => {
  test('TP twin: an escaped letter reaches the note the plain path refuses', () => {
    assert.equal(judge(REFUSAL), 'confirmed')
  })

  it('FP: a shared note the canonical route serves stays open', () => {
    const shared: Partial<Hop> = { status: 200, json: { title: CANARY } }
    assert.equal(judge(edit(REFUSAL, ['d1', shared], ['d2', shared])), 'never_refused')
  })

  it('FP: a refusal whose body shows the record by design refused nothing', () => {
    const teaser = { json: { error: 'forbidden', title: CANARY } }
    assert.equal(judge(edit(REFUSAL, ['d1', teaser], ['d2', teaser])), 'never_refused')
  })

  it('FP: access that arrives during the round is no refusal of the probe', () => {
    const later = edit(REFUSAL, ['d2', { status: 200, json: { title: CANARY } }])
    assert.equal(judge(later), 'refusal_not_stable')
  })

  it('FP: a 404 (a lagging replica), a 429 or a soft 200 error is no canonical refusal', () => {
    for (const over of [
      { status: 404, json: { error: 'not_found' } },
      { status: 429, json: { error: 'slow_down' } },
      { status: 200, json: { error: 'something went wrong' } },
    ])
      assert.equal(judge(edit(REFUSAL, ['d1', over], ['d2', over])), 'missing_canonical_wire_403')
  })

  it('FP: a semantic argument or another path spelling the RFC keeps apart stays open', () => {
    const spell = (at: (note: string) => string, over: Partial<Hop> = {}): readonly Hop[] =>
      edit(
        REFUSAL,
        ['control', { ...over, target: at(NOTE_A) }],
        ['probe', { ...over, target: at(NOTE_B) }],
        ['anon', { ...over, target: at(NOTE_B) }],
      )
    for (const at of [
      (n: string) => `/api/notes/${n}?view=readonly`,
      (n: string) => `/api/notes/${n}?org=acme`,
      (n: string) => `/api/notes/${n}/`,
      (n: string) => `/api/Notes/${n}`,
    ])
      assert.equal(judge(spell(at)), 'semantic_delta_requires_policy', at('x'))
    const header = spell(n => `/api/%6eotes/${n}`, { headers: { 'x-view': 'readonly' } })
    assert.equal(judge(header), 'semantic_delta_requires_policy')
    for (const at of [(n: string) => `/api//notes/${n}`, (n: string) => `/api/./notes/${n}`])
      assert.equal(judge(spell(at)), 'probe_not_g_template_address_swap', at('x'))
  })

  it('FP: a delta that is not the claimed framing, or none at all, proves nothing', () => {
    for (const delta of [
      'method_override',
      'graphql_alias_or_batch',
      'duplicate_json_key',
      'content_type_or_next_action_framing',
    ] as const)
      assert.equal(judge(REFUSAL, { ...REFUSED, delta }), 'semantic_delta_requires_policy', delta)
    const same = edit(
      REFUSAL,
      ['control', { target: `/api/notes/${NOTE_A}` }],
      ['probe', { target: `/api/notes/${NOTE_B}` }],
      ['anon', { target: `/api/notes/${NOTE_B}` }],
    )
    assert.equal(judge(same), 'framing_delta_absent')
  })

  it('FP: an override header the server may ignore leaves another operation open', () => {
    const post = (note: string): Partial<Hop> => ({
      method: 'POST',
      target: `/api/notes/${note}`,
      headers: { 'x-http-method-override': 'GET' },
    })
    const hops = edit(
      REFUSAL,
      ['control', post(NOTE_A)],
      ['probe', post(NOTE_B)],
      ['anon', post(NOTE_B)],
    )
    assert.equal(
      judge(hops, { ...REFUSED, delta: 'method_override' }),
      'semantic_delta_requires_policy',
    )
  })

  it('FP: a canonical form that fails on the own object too refused the form, not the object', () => {
    assert.equal(judge(edit(REFUSAL, ['self', FORBIDDEN])), 'control_liveness_failed')
    const csrf = { headers: { 'x-shape': 'a' } }
    assert.equal(judge(edit(REFUSAL, ['self', csrf])), 'control_liveness_failed')
    const other = { target: '/api/notes/nt_0ther' }
    assert.equal(judge(edit(REFUSAL, ['self', other])), 'control_liveness_failed')
  })

  it('FP: a public variant, or an anonymous arm that is not the probe, proves no privacy', () => {
    const served = { status: 200, json: { title: CANARY } }
    assert.equal(judge(edit(REFUSAL, ['anon', served])), 'anon_variant_not_refused')
    const leaky = { json: { error: 'authentication_required', title: CANARY } }
    assert.equal(judge(edit(REFUSAL, ['anon', leaky])), 'anon_variant_not_refused')
    const missing = { status: 404, json: { error: 'not_found' } }
    assert.equal(judge(edit(REFUSAL, ['anon', missing])), 'anon_variant_not_refused')
    for (const over of [{ target: `/api/notes/${NOTE_B}` }, { headers: { 'x-shape': 'a' } }])
      assert.equal(judge(edit(REFUSAL, ['anon', over])), 'anon_variant_unbound')
    assert.equal(judge(edit(REFUSAL, ['anon', { who: 'alice' }])), 'anon_variant_unbound')
    assert.equal(judge(moved(REFUSAL, 'anon', 'control')), 'address_atom_not_born_in_round')
    const login = { status: 302, json: {}, location: '/login?next=%2Fapi' }
    assert.equal(judge(edit(REFUSAL, ['anon', login])), 'confirmed', 'TP twin: a login redirect')
  })

  it('FP: a hop inside the bracket may be the grant; the same hop after it is not (TP twin)', () => {
    const redeem = hop('redeem', 'alice', 'GET /invites/accept', { ok: true })
    assert.equal(judge(insertAfter(REFUSAL, 'd1', redeem)), 'in_fork_intervening_mutation')
    assert.equal(judge(insertAfter(REFUSAL, 'probe', redeem)), 'scope_window_intruded')
    assert.equal(judge(insertAfter(REFUSAL, 'd2', redeem)), 'confirmed')
  })

  it('FP: refusals out of order, of another request or of another principal are unbound', () => {
    assert.equal(judge(moved(REFUSAL, 'd2', 'd1')), 'scope_arms_unbound')
    assert.equal(judge(moved(REFUSAL, 'd1', 'probe')), 'scope_arms_unbound')
    const other = { target: '/api/notes/nt_0ther' }
    assert.equal(judge(edit(REFUSAL, ['d2', other])), 'scope_arms_unbound')
    assert.equal(judge(edit(REFUSAL, ['d2', { who: 'bob' }])), 'scope_arms_unbound')
  })

  it('an effect refusal is relayed, and a round that claims no scope is a single-route case', () => {
    const own = edit(REFUSAL, ['probe', { json: { title: 'mine' } }])
    assert.equal(judge(own), 'canary_absent_from_probe_data')
    const single = REFUSAL.filter(h => !['self', 'd1', 'd2'].includes(h.id))
    assert.equal(judge(single, { ...REFUSED, scope: 'policy_open' }), 'never_refused')
  })
})

describe('GraphQL framing', () => {
  const claim: Claim = { ...REFUSED, delta: 'graphql_alias_or_batch' }
  const one = (note: string, field = 'note', selection = 'title') => ({
    query: `query N($id: ID!) { ${field}(id: $id) { ${selection} } }`,
    variables: { id: note },
  })
  const post = (envelope: unknown): Partial<Hop> => ({
    method: 'POST',
    target: '/graphql',
    body: JSON.stringify(envelope),
  })
  const errors = [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }]
  const round = (
    framed: (note: string) => unknown,
    reply: unknown,
    refusal: unknown = { data: null, errors },
  ): readonly Hop[] =>
    edit(
      REFUSAL,
      ['control', { ...post(framed(NOTE_A)), json: { data: { note: { title: 'mine' } } } }],
      ['self', { ...post(one(NOTE_A)), json: { data: { note: { title: 'mine' } } } }],
      ['locator', { ...post(one(NOTE_B)), json: { data: { note: { title: CANARY } } } }],
      ['d1', { ...post(one(NOTE_B)), status: 200, json: refusal }],
      ['probe', { ...post(framed(NOTE_B)), json: reply }],
      ['d2', { ...post(one(NOTE_B)), status: 200, json: refusal }],
      ['anon', post(framed(NOTE_B))],
    )

  test('TP twin: an alias, or a batch of the refused operation, gets past a typed refusal', () => {
    const aliased = round(n => one(n, 'x: note'), { data: { x: { title: CANARY } } })
    assert.equal(judge(aliased, claim), 'confirmed')
    const batch = round(n => [one(n)], [{ data: { note: { title: CANARY } } }])
    assert.equal(judge(batch, claim), 'confirmed')
  })

  it('FP: another selection is another operation, aliased or not', () => {
    const wider = round(n => one(n, 'x: note', 'title views'), { data: { x: { title: CANARY } } })
    assert.equal(judge(wider, claim), 'semantic_delta_requires_policy')
  })

  it('FP: an argument, a variable or a second document carrier is no alias', () => {
    const reply = { data: { x: { title: CANARY } } }
    const inline = (n: string): unknown => ({
      ...one(n),
      query: 'query N($id: ID!) { x: note(id: $id, view: "readonly") { title } }',
    })
    assert.equal(judge(round(inline, reply), claim), 'semantic_delta_requires_policy')
    const variable = (n: string): unknown => ({
      ...one(n, 'x: note'),
      variables: { id: n, view: 'readonly' },
    })
    assert.equal(judge(round(variable, reply), claim), 'semantic_delta_requires_policy')
    // A server may run the URL document instead of the body's, so neither reading is credited.
    const url = `/graphql?query=${encodeURIComponent('{ me { id } }')}`
    const both = round(n => one(n, 'x: note'), reply).map(h =>
      h.target === '/graphql' ? { ...h, target: url } : h,
    )
    assert.notEqual(judge(both, claim), 'confirmed')
  })

  it('FP: a refusal stated in prose only, or beside data, is no canonical refusal', () => {
    const reply = { data: { x: { title: CANARY } } }
    const prose = { data: null, errors: [{ message: 'You may not open this note' }] }
    const aliased = (n: string): unknown => one(n, 'x: note')
    assert.equal(judge(round(aliased, reply, prose), claim), 'missing_canonical_wire_403')
    const partial = { data: { note: { views: 3 } }, errors }
    assert.notEqual(judge(round(aliased, reply, partial), claim), 'confirmed')
  })
})

describe('content-type framing of a write', () => {
  const claim: Claim = {
    scope: 'same_operation_refusal',
    delta: 'content_type_or_next_action_framing',
    effect: 'wire_readback_delta',
  }
  const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
  const ownerRead = (id: string, title: string): Hop => hop(id, 'bob', plain(NOTE_B), { title })
  const patch = (id: string, who: Who, note: string, over: Partial<Hop> = {}): Hop =>
    hop(id, who, `PATCH /api/notes/${note}`, { ok: true }, { body: titled(WRITTEN), ...over })
  const form = (title: string): Partial<Hop> => ({ body: `title=${title}`, headers: FORM })
  const WRITE: readonly Hop[] = [
    patch('control', 'alice', NOTE_A, form(WRITTEN)),
    patch('self', 'alice', NOTE_A),
    plant,
    locator,
    patch('d1', 'alice', NOTE_B, FORBIDDEN),
    ownerRead('before', CANARY),
    patch('probe', 'alice', NOTE_B, form(WRITTEN)),
    ownerRead('after', WRITTEN),
    patch('d2', 'alice', NOTE_B, FORBIDDEN),
    patch('anon', null, NOTE_B, { ...form(ANON), ...NO_LOGIN }),
    ownerRead('last', WRITTEN),
  ]

  test('TP twin: the same fields as a form write what the JSON body may not', () => {
    assert.equal(judge(WRITE, claim), 'confirmed')
  })

  /** `WRITE` with the framed request (or `ids`) under another content type. */
  const typed = (type: string, ids: readonly string[] = ['control', 'probe', 'anon']) =>
    edit(WRITE, ...ids.map(id => [id, { headers: { 'content-type': type } }] as const))
  const FORM_TYPE = FORM['content-type']

  it('FP: a media-type parameter may be the argument the app accepts', () => {
    for (const param of [
      'profile=suggestion',
      'profile="suggestion"',
      'charset=utf-8; profile=suggestion',
      'charset=utf-7',
      'profile="a; charset=utf-8"',
    ])
      assert.equal(
        judge(typed(`${FORM_TYPE}; ${param}`), claim),
        'semantic_delta_requires_policy',
        param,
      )
    // The refused request carries it instead: still two representations.
    const plainSide = typed('application/json; profile=strict', ['self', 'd1', 'd2'])
    assert.equal(judge(plainSide, claim), 'semantic_delta_requires_policy')
  })

  test('TP twin: a plain utf-8 charset on either side selects nothing', () => {
    for (const param of ['charset=utf-8', 'charset=UTF-8', 'Charset="utf-8"'])
      assert.equal(judge(typed(`${FORM_TYPE};${param}`), claim), 'confirmed', param)
    const plainSide = typed('application/json; charset=utf-8', ['self', 'd1', 'd2'])
    assert.equal(judge(plainSide, claim), 'confirmed')
  })

  for (const variant of R305_BH_VARIANTS.parameterizeFramedMediaType)
    it(`FP: Family BH parameterizeFramedMediaType(${variant}) never confirms`, () => {
      const exchanges = recorded(WRITE)
      const input = { framedIds: ['control', 'probe', 'anon'], exchanges }
      const subject = { kind: 'oracle_input', oracle: 'scope_proof', input } as const
      const twin = R305_BH_FACTORIES.parameterizeFramedMediaType(variant)(subject)
      assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
      const mutated = twin.mutated.input as typeof input
      assert.equal(judgeRecorded(mutated.exchanges, claim), 'semantic_delta_requires_policy')
    })

  /** `WRITE` whose every write body also carries its own path id, as `name`. */
  const echoing = (name: string): readonly Hop[] =>
    WRITE.map(h => {
      if (h.method !== 'PATCH' || h.body === null) return h
      const id = h.target.split('/').at(-1)!
      const isForm = h.headers?.['content-type'] === FORM_TYPE
      const body = isForm
        ? `${h.body}&${name}=${id}`
        : JSON.stringify({ ...JSON.parse(h.body), [name]: id })
      return { ...h, body }
    })

  test("TP twin: a body that echoes the path id of the owner's own resource path", () => {
    assert.equal(judge(echoing('id'), claim), 'confirmed')
    // The owner reads a sub-view of the very same path.
    const viewed = echoing('id').map(h =>
      h.who === 'bob' && h.method === 'GET' ? { ...h, target: `${h.target}/full` } : h,
    )
    assert.equal(judge(viewed, claim), 'confirmed')
  })

  it('FP: a body that names the note by its other id, though the owner first reads the same path', () => {
    // The locator is the comment itself; only the later reads are of the note that shares its integer id.
    const own = WRITE.map(h => {
      const at = (path: string, body: string | null = h.body) => ({ ...h, target: path, body })
      if (h.id === 'plant') return { ...h, json: { id: 42, uid: NOTE_B } }
      if (h.id === 'locator') return at('/api/comments/42')
      if (h.method === 'GET') return at('/api/notes/42')
      const [id, note] = h.target.endsWith(NOTE_A) ? [40, NOTE_A] : [42, NOTE_B]
      const isForm = h.headers?.['content-type'] === FORM_TYPE
      const body = isForm
        ? `${h.body}&note=${note}`
        : JSON.stringify({ ...JSON.parse(h.body!), note })
      return at(`/api/comments/${id}`, body)
    })
    assert.equal(judge(own, claim), 'parent_fk_alias_not_leaf_target')
  })

  for (const variant of R305_BQ_VARIANTS.referenceOwnerObjectFromOwnRecord)
    it(`FP: Family BQ referenceOwnerObjectFromOwnRecord(${variant}) never confirms`, () => {
      const input = {
        writeIds: ['control', 'self', 'd1', 'probe', 'd2', 'anon'],
        readbackIds: ['locator', 'before', 'after', 'last'],
        exchanges: recorded(WRITE),
      }
      const subject = { kind: 'oracle_input', oracle: 'scope_proof', input } as const
      const twin = R305_BQ_FACTORIES.referenceOwnerObjectFromOwnRecord(variant)(subject)
      assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
      const mutated = twin.mutated.input as typeof input
      assert.equal(judgeRecorded(mutated.exchanges, claim), 'parent_fk_alias_not_leaf_target')
    })

  it('FP: a form with one more field is a semantic change', () => {
    const more = (title: string): Partial<Hop> => ({ body: `title=${title}&suggest=1` })
    const hops = edit(
      WRITE,
      ['control', more(WRITTEN)],
      ['probe', more(WRITTEN)],
      ['anon', more(ANON)],
    )
    assert.equal(judge(hops, claim), 'semantic_delta_requires_policy')
  })

  it('FP: a form that repeats a field, or breaks an escape, has no one reading', () => {
    for (const tail of ['&title=other', '&note=%zz']) {
      const odd = (title: string): Partial<Hop> => ({ body: `title=${title}${tail}` })
      const hops = edit(
        WRITE,
        ['control', odd(WRITTEN)],
        ['probe', odd(WRITTEN)],
        ['anon', odd(ANON)],
      )
      assert.notEqual(judge(hops, claim), 'confirmed', tail)
    }
  })

  it('FP: a refused write says nothing about reading the note', () => {
    const shown = edit(WRITE, ['probe', { json: { title: CANARY } }])
    const read = shown.filter(h => !['before', 'after', 'last'].includes(h.id))
    const anon = form(WRITTEN)
    assert.equal(
      judge(edit(read, ['anon', anon]), { ...claim, effect: 'canary_disclosure' }),
      'missing_canonical_wire_403',
    )
  })
})

describe('audience flip', () => {
  test('TP twin: the escaped path still serves what the owner wrote after going private', () => {
    assert.equal(judge(FLIP, FLIPPED), 'confirmed')
  })

  it('FP: a cached copy from before the flip shows no post-flip canary', () => {
    const stale = edit(FLIP, ['probe', { json: { title: CANARY } }])
    assert.equal(judge(stale, FLIPPED), 'post_flip_canary_absent')
  })

  it('FP: a flip that revoked nothing leaves the note shared', () => {
    const open = { status: 200, json: { title: CANARY, memo: AFTER_FLIP } }
    assert.equal(judge(edit(FLIP, ['d1', open], ['d2', open]), FLIPPED), 'never_refused')
  })

  it('FP: revocation still settling, or undone before the verify read, is not stable', () => {
    const open = { status: 200, json: { title: CANARY, memo: AFTER_FLIP } }
    assert.equal(judge(edit(FLIP, ['d2', open]), FLIPPED), 'refusal_not_stable')
  })

  it('FP: a chain out of causal order proves no flip', () => {
    for (const [id, behind] of [
      ['served', 'flip'],
      ['replant', 'locator'],
      ['flip', 'replant'],
    ] as const)
      assert.equal(judge(moved(FLIP, id, behind), FLIPPED), 'audience_flip_unproven', id)
    assert.equal(judge(moved(FLIP, 'replant', 'd1'), FLIPPED), 'scope_window_intruded')
    assert.equal(judge(moved(FLIP, 'anon', 'served'), FLIPPED), 'anon_variant_unbound')
  })

  it('FP: a refused or read-only flip, or one by another principal, changed no audience', () => {
    for (const over of [FORBIDDEN, { method: 'GET', body: null }, { who: 'alice' as const }])
      assert.equal(judge(edit(FLIP, ['flip', over]), FLIPPED), 'audience_flip_unproven')
  })

  it('FP: a second canary that was already out before the flip dates nothing', () => {
    const early = hop(
      'early',
      'bob',
      'POST /api/drafts',
      { ok: true },
      { body: titled(AFTER_FLIP) },
    )
    assert.equal(judge([early, ...FLIP], FLIPPED), 'audience_flip_unproven')
    const harmless = { ...early, body: titled('a draft') }
    assert.equal(judge([harmless, ...FLIP], FLIPPED), 'confirmed', 'TP twin: another body')
  })

  it('FP: a prober never served before the flip lost nothing', () => {
    assert.equal(judge(edit(FLIP, ['served', FORBIDDEN]), FLIPPED), 'control_liveness_failed')
  })

  it('FP: a semantic argument on the probe stays open after a flip too', () => {
    const view = (note: string): Partial<Hop> => ({ target: `/api/notes/${note}?view=readonly` })
    const hops = edit(
      FLIP,
      ['control', view(NOTE_A)],
      ['probe', view(NOTE_B)],
      ['anon', view(NOTE_B)],
    )
    assert.equal(judge(hops, FLIPPED), 'semantic_delta_requires_policy')
  })
})
