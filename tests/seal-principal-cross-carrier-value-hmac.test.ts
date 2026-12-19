/**
 * Seal principal axis over broker wire-auth custody (pmr-59b34e222d6f p0-2). The atom key (carrier, name, value HMAC)
 * decides only binding (equal sets). A contradiction (`principal_unbound`, which every `neg_control` principal leaf
 * credits as a different-principal contrast) needs the two wires to share no credential value HMAC at all. The same
 * credential re-carried under another cookie name, a header or a query carrier is one credential, so it reads
 * unobserved. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  HostPersonaBinding,
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
  WireCredentialCarrier,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

type Atom = readonly [WireCredentialCarrier, string, string]

const atom = ([carrier, name, h]: Atom): WireCredentialAtom => ({
  carrier,
  name,
  valueHmac: h as WireBindingHmac,
})
const custody = (atoms: readonly Atom[], handle: string): WireAuthCustodyPlane => {
  const binding: HostPersonaBinding = {
    kind: 'persona',
    personaHandle: handle,
    atomHmacs: atoms.map(([, , h]) => h as WireBindingHmac),
  }
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms.map(atom),
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: binding,
    },
  }
}
const ex = (id: string, seq: number, wire: WireAuthCustodyPlane): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  sentOrder: seq * 2,
  doneOrder: seq * 2 + 1,
  origin: 'http://127.0.0.1:4100',
  method: 'GET',
  pathAndQuery: '/api/docs/doc-1',
  actorPersona: 'alice',
  status: 200,
  requestHeaders: {},
  responseJson: { id: 'doc-1' },
  wireAuthCustody: wire,
})

/** `bound`, or the principal miss's fact kind + suffix. */
function principalOutcome(claim: WireAuthCustodyPlane, control: WireAuthCustodyPlane): string {
  const graph = buildEvidenceFactGraph({ exchanges: [ex('a', 1, claim), ex('b', 2, control)] })
  const view = sealLiveEvidenceView({
    kind: 'fact_exchanges',
    epoch: { id: 'round-1' },
    custody: 'live_custody',
    exchanges: graph.exchanges,
  })
  const [ra, rb] = [view.ref('a'), view.ref('b')]
  if ('kind' in ra || 'kind' in rb) throw new Error('unsealed ref')
  const r = view.bind(ra, rb, ['principal'], { baseline: null })
  return 'kind' in r && r.kind === 'miss' ? `${r.fact.kind}:${r.fact.suffix}` : 'bound'
}

const ALICE: Atom = ['cookie', 'sid', 'hmac-session-alice']
const BOB: Atom = ['cookie', 'sid', 'hmac-session-bob']
const UNOBSERVED = 'unobserved:principal_unobserved'
const CONTRADICTED = 'contradicted:principal_unbound'

describe('seal principal: a shared credential value under any carrier is never a principal contrast', () => {
  const fp: readonly (readonly [string, readonly Atom[], readonly Atom[]])[] = [
    ['cookie vs header carrier', [ALICE], [['header', 'authorization', 'hmac-session-alice']]],
    ['renamed cookie', [ALICE], [['cookie', 'session', 'hmac-session-alice']]],
    [
      'header vs query carrier',
      [['header', 'x-api-key', 'hmac-key-alice']],
      [['query', 'api_key', 'hmac-key-alice']],
    ],
    [
      'control re-carries the claim credential beside its own',
      [ALICE],
      [BOB, ['header', 'x-session', 'hmac-session-alice']],
    ],
  ]
  for (const [name, claim, control] of fp) {
    it(`fp ${name}: reads unobserved, never contradicted`, () => {
      const got = principalOutcome(custody(claim, 'alice'), custody(control, 'bob'))
      assert.equal(got, UNOBSERVED)
      assert.notEqual(got, CONTRADICTED)
    })
  }

  it('clean twin: different credential values contradict, also across carriers', () => {
    assert.equal(principalOutcome(custody([ALICE], 'alice'), custody([BOB], 'bob')), CONTRADICTED)
    assert.equal(
      principalOutcome(
        custody([ALICE], 'alice'),
        custody([['header', 'authorization', 'hmac-session-bob']], 'bob'),
      ),
      CONTRADICTED,
    )
  })

  it('clean twin: equal atom sets bind', () => {
    assert.equal(principalOutcome(custody([ALICE], 'alice'), custody([ALICE], 'alice')), 'bound')
  })
})

const REVIEW_CASE_ID = 'r305-c104a-cross-carrier-value-hmac-principal-e54ae13f1901-fp'
interface CarrierPinSide {
  readonly atoms: readonly Atom[]
  readonly handle: string
}
interface CarrierPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly a: CarrierPinSide
  readonly b: CarrierPinSide
  readonly expected: { readonly principal: string }
}
const reviewCase = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${REVIEW_CASE_ID}.json`), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly principalCarrierPins: readonly CarrierPin[]
}

describe('R3-05 review pin: cross-carrier value HMAC principal (pmr-59b34e222d6f p0-2)', () => {
  it('the corpus case is a rejecting FP pin with fp and tp carrier pins', () => {
    assert.equal(reviewCase.id, REVIEW_CASE_ID)
    assert.equal(reviewCase.side, 'fp')
    assert.equal(reviewCase.expected.confirmed, false)
    assert.ok(reviewCase.principalCarrierPins.some(p => p.side === 'fp'))
    assert.ok(reviewCase.principalCarrierPins.some(p => p.side === 'tp'))
  })
  for (const pin of reviewCase.principalCarrierPins) {
    it(`${pin.side} ${pin.id}: ${pin.expected.principal}`, () => {
      const got = principalOutcome(
        custody(pin.a.atoms, pin.a.handle),
        custody(pin.b.atoms, pin.b.handle),
      )
      assert.equal(got, pin.expected.principal)
      if (pin.side === 'fp') assert.notEqual(got, CONTRADICTED)
    })
  }
})
