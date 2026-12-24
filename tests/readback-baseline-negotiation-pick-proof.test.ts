// @kernel
/**
 * recall-373d5e0562: the readback baseline picker (`readbackPairInOrder`) is negotiation-aware. W2
 * (`sameReadbackNegotiation` in `matchReaderBoundReadbackPair`) vetoes a pair whose two reads negotiate different
 * representations; a picker that took the last same-target pre-probe read let a later wildcard-Accept read hide an
 * earlier baseline negotiating the readback's own `Accept`, so the W2 veto nulled the pair and the valid TP never
 * confirmed. Pins the TP (an earlier matching baseline beside a later drifted pre-probe read) and its clean twin (the
 * same reads beside a vendor-media-type readback no baseline negotiates), which still never confirms.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import {
  lateralFalseConfirms,
  loadCorpusFiles,
  type CorpusFile,
} from './helpers/lateral-same-cwe-sweep.ts'

const FP_ID = 'r305-arm-id-w0-neg-accept-drift-fp'
const JSON_ACCEPT = { accept: 'application/json' }

/**
 * The W2 FP pin re-negotiated: the owner's first before-read asks `application/json`, a second owner read of the same
 * note asks `*\/*` just before the probe, and the afterRead negotiates `afterHeaders`.
 */
const withDriftedLaterBaseline = (afterHeaders: Record<string, string>): CorpusFile => {
  const c = loadCorpusFiles().find(f => f.id === FP_ID)
  assert.ok(c, `corpus case ${FP_ID} exists`)
  const before = c.exchanges.find(ex => ex.id === 'before')
  assert.ok(before, 'the case records a before-read')
  const exchanges = c.exchanges.flatMap(ex => {
    if (ex.id === 'before') return [{ ...ex, requestHeaders: JSON_ACCEPT }]
    if (ex.id === 'after') return [{ ...ex, requestHeaders: afterHeaders }]
    if (ex.id !== 'prb') return [ex]
    return [{ ...before, id: 'before_wildcard', requestHeaders: { accept: '*/*' } }, ex]
  })
  return { ...c, exchanges }
}

describe('recall-373d5e0562: negotiation-aware readback baseline pick', () => {
  test('TP: an earlier baseline negotiating the readback Accept confirms past a later wildcard read', () => {
    const { totalPermutations, falseConfirms } = lateralFalseConfirms([
      withDriftedLaterBaseline(JSON_ACCEPT),
    ])
    assert.ok(totalPermutations > 0, 'the case relabels into same-CWE siblings')
    assert.ok(falseConfirms.length > 0, 'the matching-negotiation baseline binds the readback')
  })

  test('FP pin: a vendor-media-type readback no baseline negotiates never confirms', () => {
    const { totalPermutations, falseConfirms } = lateralFalseConfirms([
      withDriftedLaterBaseline({ accept: 'application/vnd.org-b+json' }),
    ])
    assert.ok(totalPermutations > 0, 'the case relabels into same-CWE siblings')
    assert.deepEqual(falseConfirms, [])
  })
})
