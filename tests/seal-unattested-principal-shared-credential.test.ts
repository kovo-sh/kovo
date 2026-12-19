/**
 * Seal principal axis over UNATTESTED request headers (no broker wire-auth custody), c60-3c0b727695. The sibling of
 * the attested pmr-59b34e222d6f p0-2 fix: credentials compare as atoms (one per `Cookie` pair, one per other credential
 * header), never as whole serialized header strings. The same session cookie plus a benign jar cookie, a rotated
 * anti-forgery cookie, or one credential re-carried under another carrier shares a credential value, so it reads
 * unobserved, never the `principal_unbound` contradiction every `neg_control` principal leaf credits as a different
 * principal. Pure, sync, <1s.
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

type Headers = Readonly<Record<string, string>>

const ex = (id: string, seq: number, requestHeaders: Headers): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  sentOrder: seq * 2,
  doneOrder: seq * 2 + 1,
  origin: 'http://127.0.0.1:4100',
  method: 'GET',
  pathAndQuery: '/api/docs/doc-1',
  status: 200,
  requestHeaders,
  responseJson: { id: 'doc-1' },
})

/** `bound`, or the principal miss's fact kind + suffix. */
function principalOutcome(claim: Headers, control: Headers): string {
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

const UNOBSERVED = 'unobserved:principal_unobserved'
const CONTRADICTED = 'contradicted:principal_unbound'

describe('seal unattested principal: a shared credential value is never a principal contrast', () => {
  const fp: readonly (readonly [string, Headers, Headers])[] = [
    ['extra jar cookie', { cookie: 'session=abc' }, { cookie: 'session=abc; theme=dark' }],
    [
      'rotated anti-forgery cookie',
      { cookie: 'session=abc; xsrf=t1' },
      { cookie: 'session=abc; xsrf=t2' },
    ],
    ['renamed cookie', { cookie: 'session=abc' }, { cookie: 'sid=abc' }],
    ['cookie vs credential header', { cookie: 'session=abc' }, { authorization: 'abc' }],
    [
      'control re-carries the claim credential beside its own',
      { authorization: 'Bearer alice-token' },
      { authorization: 'Bearer alice-token', cookie: 'session=bob' },
    ],
    [
      'repeated cookie name (server picks one copy)',
      { cookie: 'session=alice' },
      { cookie: 'session=bob; session=alice' },
    ],
  ]
  for (const [name, claim, control] of fp) {
    it(`fp ${name}: reads unobserved, never contradicted`, () => {
      const got = principalOutcome(claim, control)
      assert.equal(got, UNOBSERVED)
      assert.notEqual(got, CONTRADICTED)
    })
  }

  it('clean twin: genuinely distinct session credentials contradict', () => {
    assert.equal(
      principalOutcome({ cookie: 'session=alice' }, { cookie: 'session=bob' }),
      CONTRADICTED,
    )
    assert.equal(
      principalOutcome({ authorization: 'Bearer alice-token' }, { cookie: 'session=bob' }),
      CONTRADICTED,
    )
  })

  it('clean twin: equal credential atom sets bind, cookie order aside', () => {
    assert.equal(principalOutcome({ cookie: 'session=abc' }, { cookie: 'session=abc' }), 'bound')
    assert.equal(
      principalOutcome({ cookie: 'session=abc; theme=dark' }, { cookie: 'theme=dark;session=abc' }),
      'bound',
    )
  })

  it('a malformed cookie pair stays an atom: it never vanishes into a binding', () => {
    assert.equal(
      principalOutcome({ cookie: 'session=abc' }, { cookie: 'session=abc; stray' }),
      UNOBSERVED,
    )
  })

  it('an opaque whole cookie plane (KIS digest) compares whole, only against another opaque plane', () => {
    const [fpA, fpB] = [
      { cookie: 'kis-fp:754cfcd43ebf8517' },
      { cookie: 'kis-fp:274df8cf287cad0d' },
    ]
    assert.equal(principalOutcome(fpA, fpB), CONTRADICTED)
    assert.equal(principalOutcome(fpA, { ...fpA }), 'bound')
    assert.equal(principalOutcome(fpA, { cookie: 'session=bob' }), UNOBSERVED)
    assert.equal(principalOutcome({ cookie: '=kis-fp:754cfcd43ebf8517' }, fpA), UNOBSERVED)
  })
})

type AttestedAtom = readonly [WireCredentialCarrier, string, string]
interface UnattestedPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly a: Headers
  readonly b: Headers
  readonly expected: { readonly principal: string }
}
interface AttestedPinSide {
  readonly atoms: readonly AttestedAtom[]
  readonly handle: string
}
interface AttestedPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly a: AttestedPinSide
  readonly b: AttestedPinSide
  readonly expected: { readonly principal: string }
}
const REVIEW_CASE_ID = 'r305-c60-3c0b727695-unattested-principal-bypass-fp'
const reviewCase = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${REVIEW_CASE_ID}.json`), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly unattestedPrincipalPins: readonly UnattestedPin[]
  readonly attestedPrincipalPins: readonly AttestedPin[]
}

function attestedPrincipalOutcome(a: AttestedPinSide, b: AttestedPinSide): string {
  const plane = (side: AttestedPinSide): WireAuthCustodyPlane => {
    const wireCredentialAtoms: WireCredentialAtom[] = side.atoms.map(([carrier, name, h]) => ({
      carrier,
      name,
      valueHmac: h as WireBindingHmac,
    }))
    const hostPersonaBinding: HostPersonaBinding = {
      kind: 'persona',
      personaHandle: side.handle,
      atomHmacs: wireCredentialAtoms.map(x => x.valueHmac),
    }
    return {
      kind: 'projected',
      custody: {
        wireCredentialAtoms,
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding,
      },
    }
  }
  const graph = buildEvidenceFactGraph({
    exchanges: [
      { ...ex('a', 1, {}), wireAuthCustody: plane(a) },
      { ...ex('b', 2, {}), wireAuthCustody: plane(b) },
    ],
  })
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

describe('R3-05 review pin: unattested & attested principal bypasses (c60-3c0b727695)', () => {
  it('the corpus case is a rejecting FP pin with unattested and attested pins', () => {
    assert.equal(reviewCase.id, REVIEW_CASE_ID)
    assert.equal(reviewCase.side, 'fp')
    assert.equal(reviewCase.expected.confirmed, false)
    assert.ok(reviewCase.unattestedPrincipalPins.some(p => p.side === 'fp'))
    assert.ok(reviewCase.unattestedPrincipalPins.some(p => p.side === 'tp'))
    assert.ok(reviewCase.attestedPrincipalPins.some(p => p.side === 'fp'))
    assert.ok(reviewCase.attestedPrincipalPins.some(p => p.side === 'tp'))
  })
  for (const pin of reviewCase.unattestedPrincipalPins) {
    it(`unattested ${pin.side} ${pin.id}: ${pin.expected.principal}`, () => {
      const got = principalOutcome(pin.a, pin.b)
      assert.equal(got, pin.expected.principal)
      if (pin.side === 'fp') {
        assert.notEqual(got, CONTRADICTED)
        assert.notEqual(got, 'bound')
      }
    })
  }
  for (const pin of reviewCase.attestedPrincipalPins) {
    it(`attested ${pin.side} ${pin.id}: ${pin.expected.principal}`, () => {
      const got = attestedPrincipalOutcome(pin.a, pin.b)
      assert.equal(got, pin.expected.principal)
      if (pin.side === 'fp') {
        assert.notEqual(got, CONTRADICTED)
        assert.notEqual(got, 'bound')
      }
    })
  }
})
