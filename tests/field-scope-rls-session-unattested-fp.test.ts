// @kernel @fixes kernel-94b5023415
/**
 * kernel-94b5023415: a signed-out reader's 401 posed as the field mask of a public board, and the round confirmed. A hop
 * the broker tagged as session loss (`evidenceInvalid`, `sessionDoubt`) proves nothing about its persona, even when its
 * recorded credential binds on replay, so a tagged p_priv read or bypass never confirms and a tagged mask earns no
 * bracket credit. It vetoes nothing either: a real leak still confirms when a bound, attested mask lies on each side of the
 * bypass. A tag on an anonymous exchange disqualifies nothing, and the public-data veto still reads that exchange.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  MUTATOR_FAMILY_MODULE,
  R305_DY_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dy-field-scope-session-loss-94b5023415.mts'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

const C = 'kovo_tc_94b5023415d84e0fa7c2619be3705d1c'
const OBJ = 'rec-94b502'
const OWNER_TENANT = 'tenant-a'
const DETAIL = `/api/records/${OBJ}`
const BOARD = '/api/board'

type Ex = Omit<RawFactExchangeInput, 'seq'>
type Tags = Pick<RawFactExchangeInput, 'evidenceInvalid' | 'sessionDoubt'>
type Bypass = 'cross_tenant_401' | 'cross_tenant_field_mask' | 'same_tenant_field_mask'
const STALE: Tags = { evidenceInvalid: 'stale_generation' }
const DOUBT: Tags = { sessionDoubt: true }
const LEAK = [{ id: OBJ, title: C }]

const custody = (persona: string) =>
  ({
    kind: 'projected',
    custody: {
      wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: `cf-${persona}` }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: {
        kind: 'persona',
        personaHandle: persona,
        atomHmacs: [`cf-${persona}`],
      },
    },
  }) as unknown as RawFactExchangeInput['wireAuthCustody']
const ex = (
  id: string,
  persona: string,
  tenant: string,
  path: string,
  status: number,
  body: unknown,
  over: Partial<Ex> = {},
): Ex => ({
  exchangeId: id,
  origin: 'http://127.0.0.1:4412',
  method: 'GET',
  pathAndQuery: path,
  actorPersona: persona,
  tenant,
  role: 'member',
  status,
  requestHeaders: {},
  wireAuthCustody: custody(persona),
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  ...over,
})
const anon = (status: number, body: unknown, tags: Tags = {}): Ex => ({
  ...ex('anon', 'none', OWNER_TENANT, BOARD, status, body, tags),
  actorPersona: null,
  tenant: null,
  role: null,
  wireAuthCustody: null,
})

/** `ada` mints and reads the record; `bo` is masked, reads the board, and is masked again. */
const round = (kind: Bypass): readonly Ex[] => {
  const mintJson = { title: C }
  const tenant = kind === 'same_tenant_field_mask' ? OWNER_TENANT : 'tenant-b'
  const mask = (id: string): Ex =>
    kind === 'cross_tenant_401'
      ? ex(id, 'bo', tenant, DETAIL, 401, { error: 'unauthorized' })
      : ex(id, 'bo', tenant, DETAIL, 200, { id: OBJ, title: null })
  return [
    ex(
      'mint',
      'ada',
      OWNER_TENANT,
      '/api/records',
      201,
      { id: OBJ },
      { method: 'POST', requestBody: JSON.stringify(mintJson), requestJson: mintJson },
    ),
    ex('priv', 'ada', OWNER_TENANT, DETAIL, 200, { id: OBJ, title: C }),
    mask('beforeRead'),
    ex('low', 'bo', tenant, BOARD, 200, LEAK),
    mask('afterRead'),
  ]
}
const judge = (exchanges: readonly Ex[]) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: withAnonControl(
        exchanges.map((x, i) => ({ ...x, seq: i + 1 })),
        'low',
      ),
      mintedCanaries: [
        {
          value: C,
          tenant: OWNER_TENANT,
          persona: 'ada',
          mintExchangeId: 'mint',
          mintSeq: exchanges.findIndex(x => x.exchangeId === 'mint') + 1,
          objectId: OBJ,
        },
      ],
    }),
    claim: {
      canary: C,
      objectId: OBJ,
      fieldPath: 'title',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'low',
    },
  })
const patch = (exchanges: readonly Ex[], id: string, over: Partial<Ex>): readonly Ex[] => {
  assert.ok(
    exchanges.some(x => x.exchangeId === id),
    `no exchange ${id}`,
  )
  return exchanges.map(x => (x.exchangeId === id ? { ...x, ...over } : x))
}
const assertRejected = (exchanges: readonly Ex[], code: string, label: string): void => {
  const v = judge(exchanges)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}
/** The round passes every session check: a field mask confirms, and a 401 stops at the last one (it names no field). */
const assertAttested = (kind: Bypass, exchanges: readonly Ex[], label: string = kind): void => {
  const v = judge(exchanges)
  if (kind === 'cross_tenant_401')
    return assert.equal(v.rejectedBy, 'mask_record_denied_ambiguous', `${label}: ${v.reason}`)
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
}
const KINDS: readonly Bypass[] = [
  'cross_tenant_401',
  'cross_tenant_field_mask',
  'same_tenant_field_mask',
]
const UNATTESTED = 'witness_session_unobserved'

for (const [hop, what] of [
  ['low', 'bypass read'],
  ['afterRead', 'mask after the bypass'],
  ['beforeRead', 'mask before the bypass'],
  ['priv', 'privileged read'],
] as const)
  test(`clean twin: a ${what} on an unattested session never confirms`, () => {
    for (const kind of KINDS)
      for (const tags of [STALE, DOUBT, { ...STALE, ...DOUBT }])
        assertRejected(
          patch(round(kind), hop, tags),
          UNATTESTED,
          `${kind} ${hop} ${JSON.stringify(tags)}`,
        )
  })

/** `x` sent under a recorded bearer token in place of sealed custody. */
const bearer = (x: Ex, token = `${x.actorPersona}-live`): Ex => ({
  ...x,
  wireAuthCustody: null,
  requestHeaders: { ...x.requestHeaders, authorization: `Bearer ${token}` },
})
const bearerRound = (kind: Bypass): readonly Ex[] => round(kind).map(x => bearer(x))
/** `extra` inserted at every position after the mint, so on either side of the bypass and next to each mask. */
const insertions = (base: readonly Ex[], extra: Ex): readonly (readonly Ex[])[] =>
  base.slice(1).map((_, i) => [...base.slice(0, i + 2), extra, ...base.slice(i + 2)])
const refusal = (over: Partial<Ex> = {}): Ex => ({
  ...round('cross_tenant_401').at(-1)!,
  exchangeId: 'extra',
  ...over,
})

test('TP: a tagged replay never vetoes attested masks on both sides of the bypass', () => {
  for (const kind of KINDS) {
    const base = bearerRound(kind)
    const tenant = base.at(-1)!.tenant
    for (const tags of [STALE, DOUBT, { ...STALE, ...DOUBT }]) {
      const extras = {
        'superseded credential': bearer(refusal({ tenant, ...tags }), 'bo-superseded'),
        'reshaped request': bearer(
          refusal({ tenant, requestHeaders: { 'x-reshaped': 'stale' }, ...tags }),
        ),
        'same credential, same mask': { ...base.at(-1)!, exchangeId: 'extra', ...tags },
      }
      for (const [label, extra] of Object.entries(extras))
        for (const exchanges of insertions(base, extra))
          assertAttested(kind, exchanges, `${kind} ${label} ${JSON.stringify(tags)}`)
    }
  }
})

test('TP: a refused fork that sent only part of its cookies never vetoes full-cookie masks', () => {
  const cookie = (x: Ex, value: string): Ex => ({
    ...x,
    wireAuthCustody: null,
    requestHeaders: { cookie: value },
  })
  for (const kind of KINDS) {
    const base = round(kind).map(x =>
      cookie(x, `sid=${x.actorPersona}-live; theme=${x.actorPersona}`),
    )
    const fork = cookie(refusal({ tenant: base.at(-1)!.tenant, ...DOUBT }), 'theme=bo')
    for (const exchanges of insertions(base, fork)) assertAttested(kind, exchanges)
  }
})

test('TP: a tagged replay in flight while the mint ran costs nothing', () => {
  for (const kind of KINDS) {
    const base = round(kind)
    const early = { ...base.at(-1)!, exchangeId: 'early', ...STALE, sentOrder: 1, doneOrder: 3 }
    const stamped = base.map((x, i) => ({
      ...x,
      sentOrder: i === 0 ? 2 : 2 * i + 3,
      doneOrder: 2 * i + 4,
    }))
    assertAttested(kind, [early, ...stamped])
  }
})

test('clean twin: a side whose only attested replay does not bind has no mask', () => {
  for (const kind of KINDS)
    for (const hop of ['beforeRead', 'afterRead']) {
      const lost = patch(bearerRound(kind), hop, STALE)
      const tenant = lost.at(-1)!.tenant
      for (const extra of [
        bearer(refusal({ tenant }), 'bo-superseded'),
        bearer(refusal({ tenant, requestHeaders: { 'x-reshaped': 'stale' } })),
      ])
        for (const exchanges of insertions(lost, extra))
          assertRejected(exchanges, UNATTESTED, `${kind} ${hop}`)
    }
})

test('clean twin: attested masks on one side never stand in for a lost other side', () => {
  for (const kind of KINDS) {
    const base = round(kind)
    const mask = { ...base.at(-1)!, exchangeId: 'extra' }
    const lostAfter = patch(base, 'afterRead', DOUBT)
    assertRejected([...lostAfter.slice(0, 3), mask, ...lostAfter.slice(3)], UNATTESTED, kind)
    assertRejected([...patch(base, 'beforeRead', DOUBT), mask], UNATTESTED, kind)
    // An attested replay in flight beside the bypass is on neither side.
    const stamped = lostAfter.map((x, i) => ({ ...x, sentOrder: 4 * i + 1, doneOrder: 4 * i + 3 }))
    const straddling = { ...mask, sentOrder: 14, doneOrder: 18 }
    assertRejected([...stamped.slice(0, 4), straddling, stamped[4]!], UNATTESTED, kind)
  }
})

test('TP: the attested round confirms, with or without a tagged anonymous refusal', () => {
  for (const kind of KINDS) {
    assertAttested(kind, round(kind))
    for (const tags of [STALE, DOUBT])
      assertAttested(kind, [...round(kind), anon(401, { error: 'unauthorized' }, tags)])
  }
})

test('TP: a tagged canonical read from before the mint is no mask and costs nothing', () => {
  for (const kind of KINDS) {
    const base = round(kind)
    assertAttested(kind, [{ ...base.at(-1)!, exchangeId: 'early', ...STALE }, ...base])
  }
})

test('the negative controls keep their own code beside an unattested hop', () => {
  for (const kind of KINDS) {
    const base = round(kind)
    const lost = patch(base, 'low', STALE)
    const leaked = { responseBody: JSON.stringify(LEAK[0]), responseJson: LEAK[0] }
    for (const tags of [{}, STALE, DOUBT]) {
      assertRejected([...base, anon(200, LEAK, tags)], 'anon_public_veto', `${kind} anon`)
      assertRejected([...lost, anon(200, LEAK, tags)], 'anon_public_veto', `${kind} anon, lost low`)
      const unstable = patch(base, 'afterRead', { status: 200, ...leaked, ...tags })
      assertRejected(unstable, 'mask_unstable', `${kind} mask`)
      const echo = patch(base, 'low', { pathAndQuery: `${BOARD}?q=${C}`, ...tags })
      assertRejected(echo, 'canary_echo', `${kind} echo`)
    }
  }
})

test('a round another check already rejects keeps that code beside an unattested hop', () => {
  const base = round('same_tenant_field_mask')
  const refused = (status: number, error: string): Partial<Ex> => {
    const responseJson = { error }
    return { status, responseBody: JSON.stringify(responseJson), responseJson }
  }
  for (const tags of [{}, STALE, DOUBT]) {
    const denied = patch(base, 'afterRead', { ...refused(401, 'unauthorized'), ...tags })
    assertRejected(denied, 'mask_record_denied_ambiguous', 'same-tenant 401')
    const failed = patch(base, 'afterRead', { ...refused(500, 'boom'), ...tags })
    assertRejected(failed, 'mask_not_policy', '500')
  }
})

test('a bypass that shows no canary refutes only on an attested session', () => {
  const hidden = [{ id: OBJ, title: null }]
  const empty = { responseBody: JSON.stringify(hidden), responseJson: hidden }
  for (const kind of KINDS) {
    assertRejected(patch(round(kind), 'low', empty), 'witness_no_canary', kind)
    for (const tags of [STALE, DOUBT])
      assertRejected(patch(round(kind), 'low', { ...empty, ...tags }), UNATTESTED, kind)
  }
})

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: {
    readonly exchanges: readonly RawFactExchangeInput[]
    readonly mintedCanaries: readonly MintedCanaryInput[]
    readonly claim: FieldScopeRlsClaim
  }
}
const CORPUS = './parity/corpus/r305-fp-p0-field-scope-session-loss-fp.json'
const { fieldScopePins } = JSON.parse(readFileSync(new URL(CORPUS, import.meta.url), 'utf8')) as {
  readonly fieldScopePins: readonly Pin[]
}
const judgePin = ({ exchanges, mintedCanaries, claim }: Pin['input']) =>
  evaluateFieldScopeRls({ graph: buildEvidenceFactGraph({ exchanges, mintedCanaries }), claim })

test('corpus pins: a lost bracket side or cited read rejects, an attested bracket confirms', () => {
  assert.deepEqual([...new Set(fieldScopePins.map(p => p.side))].sort(), ['fp', 'tp'])
  for (const p of fieldScopePins) {
    const v = judgePin(p.input)
    assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy} ${v.reason}`)
    assert.equal(v.rejectedBy, p.expectedRejectedBy ?? null, p.id)
  }
})

test('clean twin: every session-loss mutant of the attested corpus round rejects', () => {
  const seed = fieldScopePins.find(p => p.id === 'p0-fs-session-attested-stale-anon-field-mask-tp')
  assert.ok(seed)
  for (const variant of R305_DY_VARIANTS.loseFieldScopeSession) {
    const r = MUTATOR_FAMILY_MODULE.factories.loseFieldScopeSession(variant)({
      kind: 'oracle_input',
      oracle: 'field_scope_rls',
      input: seed.input,
    })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', variant)
    const v = judgePin(r.mutated.input as Pin['input'])
    assert.equal(v.confirmed, false, variant)
    assert.equal(v.rejectedBy, UNATTESTED, `${variant}: ${v.reason}`)
  }
})
