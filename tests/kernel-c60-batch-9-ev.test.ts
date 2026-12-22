// @kernel
/**
 * C60-BATCH-9 (<1s, $0): `stale-privilege-guard.ts` reads custody only through sealed `EvidenceView`s (and so did
 * the `compute-expr-wire.ts` request planes until 2D-4a1 deleted them).
 *   - Order (stale privilege): distinct host timestamps, else the sealed view's host order (`hydratable_entries`,
 *     `legacy_host_window`: untimed transcripts keep the completion-seq fallback). Credit needs a provable `before`; the
 *     capability-emitter veto set and the Rule B post-revocation hop set keep every entry not provably on the safe side,
 *     so an unsequenced or concurrent entry only ever vetoes.
 *   - Wire (compute_expr): 2D-4a1 deleted the sealed request planes with the legacy oracle; the wire pins replay
 *     through the `algebraic_eval` round and reject.
 * The rejecting corpus case `r305-c60-batch-9-stale-priv-straddle-fp` (and its evPins) is run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { reasonOf, replayLegacyComputeExprPin } from './helpers/algebraic-eval-round-kit.ts'
import {
  evaluateStalePrivilegeUseGuard,
  type StalePrivilegeEntry,
} from '../src/server/kernel/support/stale-privilege-guard.ts'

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
/**
 * P2-2D-4a1: the operand-provenance helper is deleted with the legacy oracle (the `algebraic_eval` round's same-slot
 * invariance and `operand_not_interior` judge operand custody); a wire pin replays as one legacy same-exchange round and
 * rejects (its 3-4 digit operands sit below the decimal band, both twins missing). Returns the miss reason.
 */
function wire(i: Input): string | null {
  const [a, b] = [i.cs[0], i.cs[1]].map((c: Input, k) => ({ ...c, exchange: k ? i.b : i.a }))
  const r = replayLegacyComputeExprPin({ benignControl: i.control, challengeA: a, challengeB: b })
  return r.ok ? null : reasonOf(r)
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
      if (p.oracle === 'compute_expr_wire')
        assert.notEqual(v, null, `${p.id} replays as a rejection`)
      else if (p.side === 'tp') assert.equal(v, null, String(v))
      else
        assert.ok(
          v !== null &&
            v.startsWith('terminal_impact_unproven') &&
            v.includes(p.expectedRejectedBy!),
          String(v),
        )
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

describe('C60-BATCH-9 compute_expr wire pins on the algebraic_eval round (@kernel)', () => {
  it('a repeated key in the control body still rejects', () => {
    const i = pin('c60b9-wire-single-reading-clean-twin')
    i.control.exchange.requestBody = '{"title":"kovo","title":"kovo"}'
    assert.notEqual(wire(i), null)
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
