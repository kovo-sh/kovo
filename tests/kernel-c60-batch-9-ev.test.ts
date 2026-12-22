// @kernel
/**
 * C60-BATCH-9 (<1s, $0): `stale-privilege-guard.ts` and `compute-expr-wire.ts` read custody only through sealed
 * `EvidenceView`s.
 *   - Order (stale privilege): distinct host timestamps, else the sealed view's host order (`hydratable_entries`,
 *     `legacy_host_window`: untimed transcripts keep the completion-seq fallback). Credit needs a provable `before`; the
 *     capability-emitter veto set and the Rule B post-revocation hop set keep every entry not provably on the safe side,
 *     so an unsequenced or concurrent entry only ever vetoes.
 *   - Wire (compute_expr): request planes are the sealed raw body plus its lossless JSON decode (raw text wins over the
 *     host's pre-parsed record); a repeated JSON key has no single reading and never fills the control slot.
 * The rejecting corpus case `r305-c60-batch-9-stale-priv-straddle-fp` (and its evPins) is run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  operandOutsideExpr,
  requestPlanes,
  requestText,
} from '../src/server/kernel/support/compute-expr-wire.ts'
import { reasonOf, replayLegacyComputeExprPin } from './helpers/algebraic-eval-round-kit.ts'
import {
  evaluateStalePrivilegeUseGuard,
  type StalePrivilegeEntry,
} from '../src/server/kernel/support/stale-privilege-guard.ts'
import type { OutcomeExchange } from '../src/server/kernel/support/typed-outcome.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-batch-9-stale-priv-straddle-fp'

type Input = Record<string, any>
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: 'stale_privilege_guard' | 'compute_expr_wire'
  readonly expectedRejectedBy?: string
  readonly input: Input
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests/parity/corpus', `${CASE_ID}.json`), 'utf8'),
) as { side: string; expected: { confirmed: boolean }; covers: { files: string[] }; evPins: Pin[] }

/** A mutable deep clone of the named pin's input. */
const pin = (id: string): Input => structuredClone(corpus.evPins.find(x => x.id === id)!.input)

/** Runs the stale-privilege guard over a pin input (`null` = confirms). */
function guard(i: Input): string | null {
  const byId = new Map<string, StalePrivilegeEntry>(i.entries.map((e: Input) => [e.exchangeId, e]))
  return evaluateStalePrivilegeUseGuard({
    normCls: i.normCls,
    temporalOracleConfirmed: i.temporalOracleConfirmed,
    termEx: byId.get(i.termExchangeId),
    terminalCtrl: i.terminalCtrlId ? byId.get(i.terminalCtrlId) : undefined,
    preChainControlIds: i.preChainControlIds,
    postChainReadbackIds: i.postChainReadbackIds,
    chainExchangeIds: i.chainExchangeIds,
    entriesById: byId,
    hasForeignTenantData: i.hasForeignTenantData,
    foreignPersistedMutation: i.foreignPersistedMutation,
    termMintedCred: i.termMintedCred,
    isStub: i.isStub,
    sameCred: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null),
  })
}
/** Runs the shared operand-provenance check over a pin input (`null` = the twins agree). */
function wire(i: Input): string | null {
  const [a, b] = [
    { exchange: i.a, expr: i.cs[0].expr, idSource: null },
    { exchange: i.b, expr: i.cs[1].expr, idSource: null },
  ]
  return operandOutsideExpr(i.cs, [[a, b]], i.control)?.exchangeId ?? null
}
const verdict = (p: Pin): string | null =>
  p.oracle === 'stale_privilege_guard' ? guard(p.input) : wire(p.input)
/** Sets `patch` on the named entry of a stale-privilege pin input (`undefined` deletes the field). */
function patchEntry(i: Input, id: string, patch: Input): Input {
  const e = i.entries.find((x: Input) => x.exchangeId === id)
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) delete e[k]
    else e[k] = v
  }
  return i
}

describe('C60-BATCH-9 EvidenceView corpus pins (@kernel)', () => {
  it('ships a rejecting fp case covering both migrated files with fp variants and clean twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of ['stale-privilege-guard.ts', 'compute-expr-wire.ts'])
      assert.ok(
        corpus.covers.files.some(x => x.endsWith(f)),
        f,
      )
    for (const oracle of ['stale_privilege_guard', 'compute_expr_wire'])
      assert.deepEqual(
        [...new Set(corpus.evPins.filter(p => p.oracle === oracle).map(p => p.side))].sort(),
        ['fp', 'tp'],
        oracle,
      )
  })

  for (const p of corpus.evPins)
    it(`${p.side} ${p.id}`, () => {
      const v = verdict(p)
      if (p.side === 'tp') assert.equal(v, null, String(v))
      else {
        assert.notEqual(v, null)
        if (p.oracle === 'stale_privilege_guard')
          assert.ok(
            v!.startsWith('terminal_impact_unproven') && v!.includes(p.expectedRejectedBy!),
            v!,
          )
        else assert.equal(v, p.input.a.exchangeId)
      }
    })
})

describe('C60-BATCH-9 stale-privilege host order (@kernel)', () => {
  it('a self-owned mint provably before the terminal rejects; only an ordered upstream hop credits it', () => {
    const ordered = patchEntry(pin('c60b9-self-mint-unsequenced'), 'b9-mint', { seq: 3 })
    assert.match(String(guard(ordered)), /own-tenant stale-privilege claim/)
    assert.equal(guard(pin('c60b9-elevation-ordered-clean-twin')), null)
  })

  it('an unsequenced or concurrent upstream hop never credits the mint it fed (credit needs a provable before)', () => {
    for (const seq of [undefined, 3]) {
      const i = patchEntry(pin('c60b9-elevation-ordered-clean-twin'), 'b9-invites', { seq })
      assert.match(String(guard(i)), /own-tenant stale-privilege claim/, `invites seq=${seq}`)
    }
  })

  it('a mint after the terminal never sources the terminal credential; any order doubt keeps it in', () => {
    const after = patchEntry(pin('c60b9-self-mint-unsequenced'), 'b9-mint', { seq: 9 })
    // C60-FB36F0CF8F: an empty emitter set is absent provenance, never a vacuous elevation credit.
    assert.match(String(guard(after)), /own-tenant stale-privilege claim/)
    assert.notEqual(guard(pin('c60b9-self-mint-concurrent')), null)
  })

  it('distinct timestamps order before the sealed view; equal timestamps fall back to it', () => {
    const tied = pin('c60b9-elevation-timestamp-clean-twin')
    for (const e of tied.entries) e.timestampMs = 50_000
    assert.notEqual(guard(tied), null, 'tied timestamps and no sequence: nothing is ordered')
    tied.entries.forEach((e: Input, k: number) => (e.seq = k + 1))
    assert.equal(guard(tied), null, 'tied timestamps fall back to the sealed completion order')
  })

  it('a malformed sequence leaves every pair unordered (fail closed, never a partial order)', () => {
    const i = patchEntry(pin('c60b9-elevation-ordered-clean-twin'), 'b9-ctl', { seq: 2.5 })
    assert.notEqual(guard(i), null)
  })

  it('Rule B checks an unsequenced post-revocation hop; a provably pre-revocation hop is skipped', () => {
    assert.match(
      String(guard(pin('c60b9-rule-b-unsequenced-regenerated'))),
      /credential_regenerated_after_revocation/,
    )
    const before = pin('c60b9-rule-b-unsequenced-regenerated')
    patchEntry(before, 'b9-b-term', { seq: 0 })
    assert.equal(guard(before), null)
    assert.equal(guard(pin('c60b9-rule-b-same-credential-clean-twin')), null)
  })
})

describe('C60-BATCH-9 compute_expr sealed wire planes (@kernel)', () => {
  const ex = (o: Input): OutcomeExchange => ({
    status: 200,
    method: 'POST',
    pathAndQuery: '/api/render',
    requestHeaders: { 'content-type': 'application/json' },
    ...o,
  })

  it('raw wire text wins over the folded record; a repeated JSON key has no JSON plane', () => {
    const planes = requestPlanes(ex({ requestBody: '{"t":"a","t":"b"}', requestJson: { t: 'b' } }))
    assert.equal(planes[1], '{"t":"a","t":"b"}')
    assert.equal(planes[2], '')
  })

  it('a raw JSON body decodes losslessly without a record; a record-only body seals as its JSON text', () => {
    assert.equal(requestPlanes(ex({ requestBody: '{"t":"a"}' }))[2], '{"t":"a"}')
    const recordOnly = requestPlanes(ex({ requestJson: { t: 'a' } }))
    assert.deepEqual([recordOnly[1], recordOnly[2]], ['{"t":"a"}', '{"t":"a"}'])
  })

  it('a non-JSON body keeps its raw text and no JSON plane; no body is empty', () => {
    const form = requestPlanes(ex({ requestBody: 't=a&u=b', requestHeaders: {} }))
    assert.deepEqual([form[1], form[2]], ['t=a&u=b', ''])
    assert.deepEqual(requestPlanes(ex({ method: 'GET' })).slice(1, 3), ['', ''])
    assert.ok(requestText(ex({ pathAndQuery: '/q?x=1' })).startsWith('/q?x=1\n'))
  })

  it('a repeated key in the control body fills no slot either', () => {
    const i = pin('c60b9-wire-single-reading-clean-twin')
    i.control.exchange.requestBody = '{"title":"kovo","title":"kovo"}'
    assert.equal(wire(i), i.a.exchangeId)
  })
})

describe('C60-BATCH-9 R3-05 review: a cut store response never empties the twin exclusion set (@kernel)', () => {
  const REVIEW_ID = 'r305-c60-batch-9-review-cut-store-minted-excusal-fp'
  const review = JSON.parse(
    readFileSync(join(ROOT, 'tests/parity/corpus', `${REVIEW_ID}.json`), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    kernelPins: {
      id: string
      side: 'tp' | 'fp'
      input: Input
      expected: { confirmed: boolean; reasonCode: string }
    }[]
  }

  it('ships a rejecting fp review case with fp variants and a clean twin', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.deepEqual([...new Set(review.kernelPins.map(p => p.side))].sort(), ['fp', 'tp'])
  })

  // P2-2D-4a1: `compute_expr` settles on the `algebraic_eval` round; the recorded legacy pins replay as rejections.
  for (const p of review.kernelPins)
    it(`${p.side} ${p.id} replays as a rejection`, () => {
      const r = replayLegacyComputeExprPin(structuredClone(p.input))
      assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
    })
})
