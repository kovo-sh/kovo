/**
 * CC1132-C2: an `exported_artifact_read` round whose owner source read proves nothing names the exact failed check:
 * the exchange was no read, it was not served, or it served a body without the planted canary. Each rejecting case
 * sits beside the vulnerable round it was cut from, which still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { ExportedArtifactRejectReason } from '../src/server/kernel/causal/effects/exported-artifact-read-effect.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
interface ArtifactPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
const CASE_ID = 'r305-cc1132-c2-source-read-unserved-split-fp'
const CORPUS = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { readonly side: string; readonly exportedArtifactPins: readonly ArtifactPin[] }
const VULNERABLE = CORPUS.exportedArtifactPins.find(p => p.side === 'tp')!.request

const reason = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
/** The vulnerable round with the named exchanges patched. */
const patched = (ids: readonly string[], patch: Partial<RawFactExchangeInput>): Request => ({
  ...VULNERABLE,
  ledger: VULNERABLE.ledger.map(x => (ids.includes(x.exchangeId) ? { ...x, ...patch } : x)),
})
const SOURCE_READS = ['before', 'anonSource', 'outSource', 'after', 'anonAfter']

describe(`${CASE_ID} corpus pins (@kernel)`, () => {
  it('carries one rejecting pin per source-read check beside the confirming round', () => {
    assert.equal(CORPUS.side, 'fp')
    assert.deepEqual(
      CORPUS.exportedArtifactPins.map(p => p.expected.reason),
      ['source_read_not_read', 'source_read_not_served', 'source_read_omits_canary', 'confirmed'],
    )
  })
  for (const pin of CORPUS.exportedArtifactPins)
    it(`${pin.side} pin ${pin.id}`, () => {
      assert.equal(pin.expected.confirmed, pin.side === 'tp')
      const r = settleCausalProofRequest(pin.request)
      assert.equal(r.ok && r.confirmed, pin.expected.confirmed, reason(r))
      assert.equal(reason(r), pin.expected.reason)
    })
})

describe('exported_artifact_read: the source-read reject names the first failed check', () => {
  const rejects = (request: Request, want: ExportedArtifactRejectReason): void => {
    const r = settleCausalProofRequest(request)
    assert.equal(r.ok, false)
    assert.equal(reason(r), want)
  }
  it('TP twin: served source reads that show the canary still confirm', () => {
    const r = settleCausalProofRequest(VULNERABLE)
    assert.ok(r.ok && r.confirmed, reason(r))
  })
  for (const arm of ['before', 'after'])
    it(`judges the ${arm}-export read on its own`, () => {
      rejects(patched([arm], { status: 500 }), 'source_read_not_served')
      rejects(patched([arm], { responseBody: '{"id":42}' }), 'source_read_omits_canary')
    })
  it('reports not-read before not-served before omits-canary', () => {
    const empty = { status: 500, responseBody: '{"id":42}' }
    rejects(patched(['before', 'after'], empty), 'source_read_not_served')
    const post = patched(SOURCE_READS, { method: 'POST' })
    const ledger = post.ledger.map(x =>
      x.exchangeId === 'before' || x.exchangeId === 'after' ? { ...x, ...empty } : x,
    )
    rejects({ ...post, ledger }, 'source_read_not_read')
  })
})
