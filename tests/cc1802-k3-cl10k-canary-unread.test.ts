/**
 * CC1802 CL-10k: an exchange whose request the kernel cannot read whole refuses an `exported_artifact_read` round as
 * `canary_request_unread`, never as an echo nothing shows; a real echo stays `canary_echoed`. A refused round keeps its
 * first failed check as the verdict and names every other check it failed beside it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { alsoFailedGatesOf } from '../src/server/kernel/causal/effects/exported-artifact-read-effect.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { settlePreparedExportedArtifact } from '../src/server/verify/coding-prove/projector/exported-artifact-settlement.ts'
import { canaryEchoesOf } from '../src/server/verify/coding-prove/prove-causal-exported-artifact-producer.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
interface ArtifactPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: {
    readonly confirmed: boolean
    readonly reason: string
    readonly alsoFailedGates: readonly string[]
  }
  readonly request: Request
}
const CASE_ID = 'cc1802-k3-canary-unread-fp'
const CORPUS = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { readonly side: string; readonly exportedArtifactPins: readonly ArtifactPin[] }
const pinned = (id: string): Request => CORPUS.exportedArtifactPins.find(p => p.id === id)!.request
const CONFIRMING = pinned('readable-unrelated-request-tp')
const CANARY = CONFIRMING.canary.value

const gatesOf = (r: CausalSealedEvaluation): readonly string[] => {
  if (r.ok) return ['confirmed']
  return ['cause' in r.unsat ? r.unsat.code : r.unsat.reason, ...alsoFailedGatesOf(r.unsat)]
}
/** The confirming round with the named exchanges patched. */
const patched = (patches: Readonly<Record<string, Partial<RawFactExchangeInput>>>): Request => ({
  ...CONFIRMING,
  ledger: CONFIRMING.ledger.map(x => ({ ...x, ...patches[x.exchangeId] })),
})

describe(`${CASE_ID} corpus pins (@kernel)`, () => {
  for (const pin of CORPUS.exportedArtifactPins)
    it(`${pin.side} pin ${pin.id}`, () => {
      assert.equal(pin.expected.confirmed, pin.side === 'tp')
      const r = settleCausalProofRequest(pin.request)
      assert.equal(r.ok && r.confirmed, pin.expected.confirmed)
      assert.deepEqual(gatesOf(r), [pin.expected.reason, ...pin.expected.alsoFailedGates])
    })
})

describe('exported_artifact_read: an unread request is no echo', () => {
  const late = (patch: Partial<RawFactExchangeInput>): readonly string[] =>
    gatesOf(settleCausalProofRequest(patched({ late: patch })))

  it('TP twin: a readable request without the canary still confirms', () => {
    assert.deepEqual(late({}), ['confirmed'])
  })
  it('a body the host kept only as a parsed value, or one with two readings, rejects as unread', () => {
    const parsedOnly = { requestBody: null, requestJson: { notes: 'Q4 final' } }
    assert.deepEqual(late(parsedOnly), ['canary_request_unread'])
    const twoReadings = '{"notes":"\\u0037d1f","notes":"x"}'
    assert.deepEqual(late({ requestBody: twoReadings }), ['canary_request_unread'])
  })
  it('the canary in the body, the query or a header rejects as an echo', () => {
    assert.deepEqual(late({ requestBody: JSON.stringify({ notes: CANARY }) }), ['canary_echoed'])
    assert.deepEqual(late({ pathAndQuery: `/api/notes?q=${CANARY}` }), ['canary_echoed'])
    assert.deepEqual(late({ requestHeaders: { 'x-note': CANARY } }), ['canary_echoed'])
  })
})

describe('exported_artifact_read: a refused round names every check it failed', () => {
  it('keeps the first failed check as the verdict when an earlier obligation fails too', () => {
    const r = settleCausalProofRequest(
      patched({
        anonSource: { pathAndQuery: '/api/records/43' },
        outExport: { status: 200, responseBody: '{}' },
        late: { requestBody: JSON.stringify({ notes: CANARY }) },
      }),
    )
    assert.ok(!r.ok && r.rejectCode === 'causal_boundary_uncontrolled')
    assert.deepEqual(gatesOf(r), ['anon_source_unbound', 'canary_echoed', 'outsider_not_refused'])
  })
  it('the rejection hint keeps the verdict on its first line and lists the other checks below it', () => {
    const hintOf = (id: string): string => {
      const core = {
        kernel: { evaluateCausalProof: settleCausalProofRequest },
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      } as unknown as Parameters<typeof settlePreparedExportedArtifact>[0]
      const state = { exchanges: [], probeAdjudication: null } as unknown as Parameters<
        typeof settlePreparedExportedArtifact
      >[1]
      const settled = settlePreparedExportedArtifact(core, state, {
        kind: 'claimed',
        mode: 'sub_capability',
        probe: { exchangeId: 'probe', path: '/api/records/42/export.csv' },
        arming: { kind: 'armed', request: pinned(id), unreadableExport: null },
      } as unknown as Parameters<typeof settlePreparedExportedArtifact>[2])
      assert.equal(settled.confirmed, false)
      return settled.hint ?? ''
    }
    const verdict = 'causal causal_effect_unwitnessed (primitive:canary_request_unread)'
    assert.equal(hintOf('unread-request-fp'), verdict)
    assert.deepEqual(hintOf('unread-request-and-unserved-file-fp').split('\n'), [
      verdict,
      'This round also failed: canary_echoed, probe_not_anonymous_read, artifact_omits_canary.',
    ])
  })
  it('a later echo is still cited when the verdict is another check', () => {
    const request = pinned('unread-request-and-unserved-file-fp')
    const r = settleCausalProofRequest(request)
    assert.ok(!r.ok)
    assert.deepEqual(
      canaryEchoesOf(request, r)?.echoes.map(e => e.exchangeId),
      ['echo'],
    )
    const unread = pinned('unread-request-fp')
    const only = settleCausalProofRequest(unread)
    assert.ok(!only.ok)
    assert.equal(canaryEchoesOf(unread, only), null)
  })
})
