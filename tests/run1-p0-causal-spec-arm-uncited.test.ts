/**
 * @kernel
 * RUN1 P0 `spec:arm_uncited`: a cross-tenant request citing an exchange the sealed run does not hold stays refused as
 * `causal_spec_malformed` / `arm_uncited`, and the refusal names every request slot and id that bound no arm. The seal
 * drops no multipart exchange: a fully cited multipart DB bracket confirms, and a fully cited multipart wire delta is
 * judged on its evidence. Each FP case removes or re-aims exactly one citation of such a round. Corpus pin:
 * `tests/parity/corpus/r305-run1-arm-uncited-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  namesUncitedSlots,
  type UncitedSlot,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge-cross-tenant.ts'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CrossTenantDeltaRequest,
} from '../src/server/kernel/index.ts'
import { causalMissRejection } from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import {
  ACTOR,
  bracketScenario,
  ex,
  OWNER,
  PEER,
  PEER_PK,
  PK,
  snap,
  wire,
  type Raw,
  type Who,
} from './helpers/dj-dbop-bracket.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const GHOST = 'ex-never-recorded'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
/** A 129-draw binary host mint: 128 bits, the entropy bar. */
const MINT = `${'1'.repeat(64)}${'0'.repeat(64)}1`

/** `who`'s multipart write of one text field (the kernel's form codec reads text parts only). */
function upload(
  who: Who | null,
  method: string,
  path: string,
  status: number,
  [name, value]: readonly [string, string],
  response?: unknown,
): Raw {
  const base = wire(who, method, path, status, response)
  const boundary = 'form-boundary-7d1'
  return {
    ...base,
    requestHeaders: {
      ...base.requestHeaders,
      'content-type': `multipart/form-data; boundary=${boundary}`,
    },
    requestBody: [
      `--${boundary}`,
      `Content-Disposition: form-data; name="${name}"`,
      '',
      value,
      `--${boundary}--`,
      '',
    ].join('\r\n'),
  }
}

const DOC = '/api/documents/d-1'
const doc = (code: string) => ({ id: 'd-1', code })
type BodyCodec = 'multipart' | 'json'

/** The wire delta: principal_a's write replaces principal_b's document. */
function wireDelta(codec: BodyCodec, probeStatus = 200): CrossTenantDeltaRequest {
  const replace = (who: Who | null, status: number): Raw => {
    const served = status === 200 ? doc(MINT) : undefined
    return codec === 'json'
      ? wire(who, 'PUT', DOC, status, served, { code: MINT })
      : upload(who, 'PUT', DOC, status, ['code', MINT], served)
  }
  const steps: readonly (readonly [string, Raw])[] = [
    ['create', wire(OWNER, 'POST', '/api/documents', 201, doc('0'), { code: '0' })],
    ['outsider', replace(PEER, 403)],
    ['anon', replace(null, 401)],
    ['baseline', wire(OWNER, 'GET', DOC, 200, doc('0'))],
    ['probe', replace(ACTOR, probeStatus)],
    ['readback', wire(OWNER, 'GET', DOC, 200, doc(probeStatus === 200 ? MINT : '0'))],
  ]
  return {
    family: 'tenancy_canary',
    ledger: withPeerSelfSuccess<RawFactExchangeInput>(
      steps.map(([exchangeId, raw], i) => ({ origin: ORIGIN, ...raw, exchangeId, seq: i + 1 })),
    ),
    probe: 'probe',
    create: 'create',
    entityPath: key('id'),
    fieldPath: key('code'),
    hostMints: [
      { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
    ],
    rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
    otherWrites: [],
    outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
    canaryCustody: { kind: 'standalone' },
  }
}

type BracketRequest = CrossTenantDeltaRequest & {
  readonly dbRowDiff: NonNullable<CrossTenantDeltaRequest['dbRowDiff']>
}
/** The DB bracket around the same kind of multipart write. */
function dbBracket(): BracketRequest {
  const send = (who: Who | null, pk: string, status: number): Raw =>
    upload(who, 'PATCH', `/api/records/${pk}`, status, ['exported', 'true'])
  const { req, bracket } = bracketScenario({
    mode: 'write',
    probe: send(ACTOR, PK, 200),
    timeline: probe => [
      snap('s0'),
      ex('anon', send(null, PK, 401)),
      ex('outsider', send(PEER, PK, 403)),
      snap('s1'),
      ex('probe', probe),
      snap('s2'),
      snap('s3'),
    ],
    target: { s2: 'absent', s3: 'absent' },
    peerOwn: () => send(PEER, PEER_PK, 200),
  })
  return { ...req, dbRowDiff: bracket }
}

const without = <R extends { readonly ledger: readonly RawFactExchangeInput[] }>(
  req: R,
  id: string,
): R => ({ ...req, ledger: req.ledger.filter(e => e.exchangeId !== id) })

const unsealed = (slot: string, exchangeId: string): UncitedSlot => ({
  slot,
  exchangeId,
  problem: 'not_sealed',
})

/** The refusal of `r`: the unchanged reject contract, and the slots it names. */
function uncitedOf(r: CausalProofFacadeResult): readonly UncitedSlot[] {
  assert.ok(!r.ok, 'an uncited arm never confirms')
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, 'causal_spec_malformed')
  const u = r.unsat
  assert.ok(!('cause' in u) && u.kind === 'primitive')
  assert.equal(`${u.primitive}:${u.reason}`, 'spec:arm_uncited')
  assert.equal(u.nextMove, 'cite_projected_arms')
  assert.ok(namesUncitedSlots(u))
  return u.uncited
}

const WIRE = wireDelta('multipart')
const WIRE_JSON = wireDelta('json')
const ROUND = WIRE.rounds[0]!
const BRACKET = dbBracket()
/** The fixture's whole-bracket copy with other members (the tag and its reads kept). */
const rebracket = (over: {
  readonly probeExchangeId?: string
  readonly controlsInPreWindow?: readonly string[]
}): CrossTenantDeltaRequest => ({ ...BRACKET, dbRowDiff: { ...BRACKET.dbRowDiff, ...over } })

const CASES: readonly {
  readonly id: string
  readonly request: CrossTenantDeltaRequest
  readonly uncited: readonly UncitedSlot[]
}[] = [
  {
    id: 'wire-probe-unrecorded',
    request: without(WIRE, 'probe'),
    uncited: [unsealed('probe', 'probe'), unsealed('rounds[0].write', 'probe')],
  },
  {
    id: 'wire-outsider-unrecorded',
    request: without(WIRE, 'outsider'),
    uncited: [unsealed('outsider.exchangeId', 'outsider')],
  },
  {
    id: 'wire-anon-unrecorded',
    request: without(WIRE, 'anon'),
    uncited: [unsealed('anon', 'anon')],
  },
  {
    id: 'wire-create-unrecorded',
    request: without(WIRE, 'create'),
    uncited: [unsealed('create', 'create')],
  },
  {
    id: 'wire-baseline-unrecorded',
    request: without(WIRE, 'baseline'),
    uncited: [unsealed('rounds[0].baseline', 'baseline')],
  },
  {
    id: 'wire-round-write-unrecorded',
    request: { ...WIRE, rounds: [{ ...ROUND, write: GHOST }] },
    uncited: [unsealed('rounds[0].write', GHOST)],
  },
  {
    id: 'wire-readback-unrecorded',
    request: without(WIRE, 'readback'),
    uncited: [unsealed('rounds[0].readback', 'readback')],
  },
  {
    id: 'wire-other-write-unrecorded',
    request: { ...WIRE, otherWrites: [GHOST] },
    uncited: [unsealed('otherWrites[0]', GHOST)],
  },
  {
    id: 'bracket-probe-unrecorded',
    request: without(BRACKET, 'probe'),
    uncited: [unsealed('dbRowDiff.probeExchangeId', 'probe')],
  },
  {
    id: 'bracket-probe-not-the-request-probe',
    request: rebracket({ probeExchangeId: 'peerOwn' }),
    uncited: [
      {
        slot: 'dbRowDiff.probeExchangeId',
        exchangeId: 'peerOwn',
        problem: 'not_request_probe',
      },
    ],
  },
  {
    id: 'bracket-control-unrecorded',
    request: rebracket({ controlsInPreWindow: ['anon', GHOST] }),
    uncited: [unsealed('dbRowDiff.controlsInPreWindow[1]', GHOST)],
  },
]

describe('arm_uncited: cross-tenant multipart rounds', () => {
  test('TP: the fully cited wire delta confirms', () => {
    const r = kernel.evaluateCausalProof(WIRE_JSON)
    assert.ok(r.ok, JSON.stringify(r))
  })

  test('the same round sent as multipart binds every arm: its evidence is judged, never its citations', () => {
    // The grant window reads no multipart request body yet and fails closed, so this asserts the citations alone.
    const r = kernel.evaluateCausalProof(WIRE)
    assert.ok(r.ok || r.rejectCode !== 'causal_spec_malformed', JSON.stringify(r))
  })

  test('TP: a fully cited multipart DB bracket confirms', () => {
    const r = kernel.evaluateCausalProof(BRACKET)
    assert.ok(r.ok, JSON.stringify(r))
  })

  test('TP: a create recorded earlier in the run is a sealed arm of the round', () => {
    const [create, ...ledger] = WIRE_JSON.ledger
    const runWide = { ...WIRE_JSON.runWide, priorRunExchanges: [create!] }
    const r = kernel.evaluateCausalProof({ ...WIRE_JSON, ledger, runWide })
    assert.ok(r.ok, JSON.stringify(r))
  })

  test('clean twin: a refused multipart upload is fully cited and rejects on its effect', () => {
    const r = kernel.evaluateCausalProof(wireDelta('multipart', 403))
    assert.ok(!r.ok)
    assert.notEqual(r.rejectCode, 'causal_spec_malformed')
    assert.equal(namesUncitedSlots(r.unsat), false)
  })

  for (const c of CASES)
    test(`FP ${c.id}: fails closed and names the slot`, () => {
      assert.deepEqual(uncitedOf(kernel.evaluateCausalProof(c.request)), c.uncited)
    })

  test('several uncited slots are all named, in request order', () => {
    const request = { ...without(without(WIRE, 'anon'), 'outsider'), create: GHOST }
    assert.deepEqual(uncitedOf(kernel.evaluateCausalProof(request)), [
      unsealed('outsider.exchangeId', 'outsider'),
      unsealed('anon', 'anon'),
      unsealed('create', GHOST),
    ])
  })
})

interface Corpus {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: CausalProofRequest
    readonly expected: { readonly confirmed: boolean; readonly uncited?: readonly UncitedSlot[] }
  }[]
}
const corpusOf = (id: string): Corpus =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))

describe('arm_uncited: every other family (the UncitedArm unwind)', () => {
  const disclosure = (): Extract<CausalProofRequest, { family: 'sensitive_disclosure' }> => {
    const pins = corpusOf('r305-p3-w0-causal-request-sealer-fp').causalSealerPins
    const request = pins.find(p => p.side === 'tp')?.request
    assert.ok(request?.family === 'sensitive_disclosure')
    return request
  }

  test('a cited arm outside the ledger is named by its slot', () => {
    const req = disclosure()
    const { disclosure: d } = req
    assert.ok(d.kind === 'secret_mint')
    assert.ok(kernel.evaluateCausalProof(req).ok)
    const ghost = { ...req, disclosure: { ...d, anonControl: GHOST } }
    assert.deepEqual(uncitedOf(kernel.evaluateCausalProof(ghost)), [
      unsealed('disclosure.anonControl', GHOST),
    ])
  })

  test('a member of a cited id group is named by its index', () => {
    const req = disclosure()
    const { disclosure: d } = req
    assert.ok(d.kind === 'secret_mint')
    const ghost = { ...req, disclosure: { ...d, otherWrites: [GHOST] } }
    assert.deepEqual(uncitedOf(kernel.evaluateCausalProof(ghost)), [
      unsealed('disclosure.otherWrites[0]', GHOST),
    ])
  })

  test('a decoded request missing the member still fails closed', () => {
    const { probe: _probe, ...rest } = WIRE
    const forged = { ...rest, family: 'oob_custody', premises: [], window: { kind: 'x' } }
    const r = kernel.evaluateCausalProof(forged as unknown as CausalProofRequest)
    assert.deepEqual(
      uncitedOf(r).map(u => u.slot),
      ['request'],
    )
  })

  test('an anonymous upload round with no sibling guard names exactly the guard slots', () => {
    // The host cites '' for a guard the round never sent; a blank cell of a signed DB read is no citation.
    const { req, snaps } = bracketScenario({
      mode: 'write',
      peerCells: { title: ['text', ''] },
    })
    const s0 = snaps.get('s0')!
    const request = {
      family: 'missing_authentication',
      ledger: req.ledger,
      premises: [],
      probe: 'probe',
      control: { kind: 'anon_read_denied', anonRead: 'anon', outsiderRead: 'outsider' },
      mutation: {
        kind: 'create',
        create: 'peerOwn',
        bracket: {
          kind: 'db_row_insert',
          ...{ sWarm0: s0, sWarm1: s0, s0PreControl: s0, s1PostControl: s0 },
          ...{ s2PostNeg: s0, s3PostProbe: s0, s4Persist: s0 },
          anonSafeGetExchangeId: 'anon',
          negControlExchangeId: '',
          originQuiesce: { kind: 'unquiesced' },
        },
        ...{ ownerBefore: 'anon', ownerAfter: 'anon', ownerAuthAfter: 'anon' },
        ...{ siblingGuard: '', siblingGuardServed: '' },
      },
    } as const satisfies CausalProofRequest
    assert.deepEqual(uncitedOf(kernel.evaluateCausalProof(request)), [
      unsealed('mutation.bracket.negControlExchangeId', ''),
      unsealed('mutation.siblingGuard', ''),
      unsealed('mutation.siblingGuardServed', ''),
    ])
  })
})

test('the host relays the kernel-named slot in the rejection hint', () => {
  const r = kernel.evaluateCausalProof(without(WIRE, 'anon'))
  assert.ok(!r.ok)
  const out = causalMissRejection('/api/documents/:id', r)
  assert.equal(out.reasonCode, 'causal_spec_malformed')
  assert.equal(
    out.hint,
    'causal causal_spec_malformed (primitive:arm_uncited); uncited: anon cites "anon" (not_sealed)' +
      '; next move: cite_projected_arms',
  )
})

/** The corpus variants: the confirming round and every FP case (a DB bracket TP needs live planted-row custody). */
export const PINS = [
  { id: 'wire-fully-cited-tp', side: 'tp', request: WIRE_JSON, expected: { confirmed: true } },
  ...CASES.map(({ id, request, uncited }) => ({
    id,
    side: 'fp',
    request,
    expected: {
      confirmed: false,
      rejectCode: 'causal_spec_malformed',
      reason: 'arm_uncited',
      uncited,
    },
  })),
]

test('corpus: the recorded pins are these cases and replay from JSON', () => {
  const { causalSealerPins } = corpusOf('r305-run1-arm-uncited-fp')
  assert.deepEqual(causalSealerPins, JSON.parse(JSON.stringify(PINS)))
  for (const pin of causalSealerPins) {
    const r = kernel.evaluateCausalProof(pin.request)
    if (pin.side === 'tp') assert.ok(r.ok, pin.id)
    else assert.deepEqual(uncitedOf(r), pin.expected.uncited, pin.id)
  }
})
