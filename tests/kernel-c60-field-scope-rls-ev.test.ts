// @kernel
/**
 * C60-1FILE-FIELD-SCOPE-RLS (@kernel, R3-05): `field-scope-rls.ts` reads host order, request bodies and response bodies
 * only through one sealed EvidenceView (legacy host-window custody). Pins:
 *   - the share/grant mask window: a grant host order cannot place wholly before or wholly after every credited mask
 *     (stamps overlapping a mask, unstamped beside stamped masks) rejects `intervening_grant`, where completion `seq`
 *     alone placed it outside the window; stamped and unstamped clean twins (grant strictly before) confirm;
 *   - a mint request kept only pre-parsed (lossy) never counts its canary slot; a cut public response vetoes;
 *   - the ledger `mintSeq` must name the mint exchange (stamped mints included);
 *   - the `r305-c60-field-scope-rls-straddle-fp` corpus `fieldScopePins` replay against the real oracle.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateFieldScopeRls,
  type FieldScopeRlsClaim,
} from '../src/server/kernel/oracles/field-scope-rls.ts'

interface PinInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly claim: FieldScopeRlsClaim
}
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: PinInput
}
interface Corpus {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly fieldScopePins: readonly Pin[]
}
const corpus = (id: string): Corpus =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Corpus
const CORPUS = corpus('r305-c60-field-scope-rls-straddle-fp')
/** R3-05 review: a status-less exchange the view excludes is unobservable, never an empty body (veto stands). */
const SIGHTING = corpus('r305-c60-field-scope-rls-statusless-sighting-fp')
/** R3-05 independent review: a mask overlapping the bypass passes the coarse gate but never credits a bracket side. */
const STRADDLED_BRACKET = corpus('r305-c60-review-field-scope-bypass-straddling-mask-fp')
/** R3-05 independent review (pmr-e02a2d2ee3de): unstamped mint, witness stamped before mint, and status-less priv reject order_before_mint without obligation. */
const MINT_ORDER_REVIEW = corpus('r305-pmr-e02a2d2ee3de-review-field-scope-mint-order-fp')
/** R3-05 independent review (c60-2b4c8a0565): committed non-grant RLS-attribute writes inside the mask window veto. */
const ATTR_WRITE_REVIEW = corpus('r305-c60-2b4c8a0565-review-field-scope-attr-write-mask-window-fp')

const run = (i: PinInput) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({ exchanges: i.exchanges, mintedCanaries: i.mintedCanaries }),
    claim: i.claim,
  })
const tpInput = (id: string): PinInput =>
  structuredClone(CORPUS.fieldScopePins.find(p => p.id === id)!.input)
const STAMPED_TP = 'c60-field-scope-rls-share-stamped-before-window-tp'
const UNSTAMPED_TP = 'c60-field-scope-rls-share-unstamped-before-window-tp'
type Mut = { -readonly [K in keyof RawFactExchangeInput]: RawFactExchangeInput[K] }
const edit = (i: PinInput, id: string, f: (x: Mut) => void): PinInput => {
  const out = structuredClone(i) as { exchanges: Mut[] } & PinInput
  f(out.exchanges.find(x => x.exchangeId === id)!)
  // Keep the transcript monotonic: re-sort by the edited seq, then renumber 1..n (relative order is what is pinned).
  out.exchanges
    .sort((a, b) => a.seq - b.seq)
    .forEach((x, n) => {
      x.seq = n + 1
    })
  return out
}

const replayPins = (c: Corpus): void => {
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(
    c.fieldScopePins.some(p => p.side === 'fp') && c.fieldScopePins.some(p => p.side === 'tp'),
  )
  for (const p of c.fieldScopePins) {
    assert.equal(p.oracle, 'field_scope_rls')
    const v = run(p.input)
    if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
  }
}
test('corpus pin: straddled / mixed-stamp share rejects intervening_grant, clean twins confirm', () =>
  replayPins(CORPUS))
test('corpus pin: a status-less public exchange showing c in a raw body never confirms', () =>
  replayPins(SIGHTING))
test('corpus pin: a before-side mask straddling or unordered against the bypass never brackets it', () =>
  replayPins(STRADDLED_BRACKET))
test('corpus pin: R3-05 review mint-order gate rejects unstamped mint, witness before mint, and status-less priv without obligation', () => {
  replayPins(MINT_ORDER_REVIEW)
  for (const p of MINT_ORDER_REVIEW.fieldScopePins) {
    assert.equal(Object.hasOwn(run(p.input), 'obligation'), false, p.id)
  }
})

test('share window: stamps after every mask stay outside; overlapping the last mask or the bypass-side window rejects', () => {
  const after = edit(tpInput(STAMPED_TP), 'owner_share', x => {
    x.seq = 7
    x.sentOrder = 130
    x.doneOrder = 140
  })
  assert.equal(run(after).confirmed, true, run(after).reason)
  const overlapLast = edit(after, 'owner_share', x => {
    x.sentOrder = 115
  })
  assert.equal(run(overlapLast).rejectedBy, 'intervening_grant')
  // Unstamped transcripts keep the completion-seq window: a share between the masks rejects, before them confirms.
  const inside = edit(tpInput(UNSTAMPED_TP), 'owner_share', x => {
    x.seq = 4.5
  })
  assert.equal(run(inside).rejectedBy, 'intervening_grant')
  assert.equal(run(tpInput(UNSTAMPED_TP)).confirmed, true)
})

test('mint request kept only pre-parsed (lossy) never proves a single canary slot', () => {
  const lossy = edit(tpInput(UNSTAMPED_TP), 'mint', x => {
    x.requestBody = null
  })
  assert.equal(run(lossy).rejectedBy, 'canary_mint_ambiguous_field')
})

test('a cut public response is unobserved (never confirms, never an observed anon veto)', () => {
  const base = tpInput(UNSTAMPED_TP)
  const anon: RawFactExchangeInput = {
    exchangeId: 'anon_cut',
    seq: 7,
    origin: 'http://127.0.0.1:4410',
    method: 'GET',
    pathAndQuery: '/api/employees/emp-42',
    actorPersona: null,
    tenant: null,
    role: null,
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json', 'content-length': '4096' },
    responseBody: '{"id":"emp-42","name":"Ali',
  }
  const v = run({ ...base, exchanges: [...base.exchanges, anon] })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'anon_public_veto_unobserved', v.reason)
  const whole = {
    ...anon,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"emp-42"}',
  }
  assert.equal(run({ ...base, exchanges: [...base.exchanges, whole] }).confirmed, true)
})

test('ledger mintSeq must name the mint exchange (stamped mint included)', () => {
  const stamped = tpInput(STAMPED_TP)
  assert.equal(run(stamped).confirmed, true)
  const wrong = { ...stamped, mintedCanaries: [{ ...stamped.mintedCanaries[0]!, mintSeq: 2 }] }
  assert.equal(run(wrong).rejectedBy, 'canary_mint_unbound')
  const unset = { ...stamped, mintedCanaries: [{ ...stamped.mintedCanaries[0]!, mintSeq: null }] }
  assert.equal(run(unset).confirmed, true)
})

test('observations straddling the mint and a mask straddling the bypass never credit', () => {
  const privStraddle = edit(tpInput(STAMPED_TP), 'priv', x => {
    x.sentOrder = 15
  })
  assert.equal(run(privStraddle).rejectedBy, 'order_before_mint')
  const maskStraddle = edit(tpInput(STAMPED_TP), 'mask_after', x => {
    x.sentOrder = 95
  })
  assert.equal(run(maskStraddle).rejectedBy, 'witness_session_unobserved')
})

test('c60-2b4c8a0565: a non-grant RLS-attribute write inside the mask window rejects; before the window confirms', () => {
  const attrWrites: readonly [string, string, unknown][] = [
    ['PATCH', '/api/employees/emp-42', { department: 'eng' }],
    ['PUT', '/api/users/bob', { team: 't-1', clearance: 'secret' }],
  ]
  for (const [method, path, body] of attrWrites) {
    const asAttr = (x: Mut): void => {
      x.method = method
      x.pathAndQuery = path
      x.requestBody = JSON.stringify(body)
      x.requestJson = body
    }
    const before = edit(tpInput(UNSTAMPED_TP), 'owner_share', asAttr)
    const g = buildEvidenceFactGraph({
      exchanges: before.exchanges,
      mintedCanaries: before.mintedCanaries,
    })
    // The write carries no share/grant signal: the old grant-only veto let it through.
    assert.equal(
      g.interveningMutations.find(m => m.exchangeId === 'owner_share')?.isShareOrGrant,
      false,
    )
    assert.equal(run(before).confirmed, true, `${path}: ${run(before).reason}`)
    const inside = edit(before, 'owner_share', x => {
      x.seq = 4.5
    })
    assert.equal(run(inside).rejectedBy, 'intervening_grant', path)
  }
})

test('corpus pin: R3-05 review c60-2b4c8a0565 non-grant attribute writes in the mask window reject; outside / refused confirm', () => {
  replayPins(ATTR_WRITE_REVIEW)
  for (const p of ATTR_WRITE_REVIEW.fieldScopePins) {
    const g = buildEvidenceFactGraph(p.input)
    const w = g.interveningMutations.find(m => m.exchangeId === 'attr_write')
    // Committed writes carry no share/grant signal (the old grant-only veto passed them); a 4xx refusal never enters.
    if (p.id.includes('refused')) assert.equal(w, undefined, p.id)
    else assert.equal(w?.isShareOrGrant, false, p.id)
  }
})
