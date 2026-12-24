// @kernel
/**
 * COUNCIL-ARM-IDENTITY W2: a readback pair binds only under one proactive negotiation plane
 * (`sameReadbackNegotiation`, read by `matchReaderBoundReadbackPair`). Pins the rejecting FP
 * `r305-arm-id-w0-neg-accept-drift-fp` (a wildcard-Accept before-read beside a vendor-media-type afterRead) across every
 * same-CWE lateral sibling, and its matching-`Accept` clean twin, which still confirms.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import { sameReadbackNegotiation } from '../src/server/kernel/invariants/impact-step-binding.ts'
import {
  lateralFalseConfirms,
  loadCorpusFiles,
  type CorpusFile,
} from './helpers/lateral-same-cwe-sweep.ts'

const FP_ID = 'r305-arm-id-w0-neg-accept-drift-fp'
const fpCase = (): CorpusFile => {
  const c = loadCorpusFiles().find(f => f.id === FP_ID)
  assert.ok(c, `corpus case ${FP_ID} exists`)
  return c
}

/** The case with the afterRead's recorded request headers replaced (`undefined` = no negotiation line). */
const withAfterHeaders = (
  c: CorpusFile,
  headers: Record<string, string> | undefined,
): CorpusFile => ({
  ...c,
  exchanges: c.exchanges.map(ex => {
    if (ex.id !== 'after') return ex
    const { requestHeaders: _drop, ...rest } = ex
    return headers ? { ...rest, requestHeaders: headers } : rest
  }),
})

const read = (requestHeaders?: Record<string, string> | null) => ({
  method: 'GET',
  pathAndQuery: '/api/notes/note_a91',
  status: 200,
  actor: { handle: 'owner_a' },
  ...(requestHeaders === undefined ? {} : { requestHeaders }),
})

describe('arm-id W2: readback negotiation binding', () => {
  test('FP pin: a drifted Accept afterRead never confirms under any same-CWE lateral sibling', () => {
    const { totalPermutations, falseConfirms } = lateralFalseConfirms([fpCase()])
    assert.ok(totalPermutations > 0, 'the case relabels into same-CWE siblings')
    assert.deepEqual(falseConfirms, [])
  })

  test('FP pin: an afterRead omitting the before-read wildcard Accept never confirms', () => {
    const { falseConfirms } = lateralFalseConfirms([withAfterHeaders(fpCase(), undefined)])
    assert.deepEqual(falseConfirms, [])
  })

  test('TP twin: an afterRead negotiating the before-read Accept still confirms', () => {
    const { falseConfirms } = lateralFalseConfirms([withAfterHeaders(fpCase(), { accept: '*/*' })])
    assert.ok(falseConfirms.length > 0, 'the matching-Accept clean twin confirms')
  })

  test('sameReadbackNegotiation: exact per-name match on recorded planes', () => {
    const vendor = { accept: 'application/vnd.org-b+json' }
    assert.equal(sameReadbackNegotiation(read({ accept: '*/*' }), read({ accept: '*/*' })), true)
    assert.equal(sameReadbackNegotiation(read({ accept: '*/*' }), read(vendor)), false)
    assert.equal(sameReadbackNegotiation(read(vendor), read({})), false)
    assert.equal(sameReadbackNegotiation(read({}), read({ authorization: 'Bearer x' })), true)
    assert.equal(sameReadbackNegotiation(read({ 'Accept-Language': 'de' }), read({})), false)
    assert.equal(
      sameReadbackNegotiation(read({ Accept: '*/*', accept: '*/*' }), read({ accept: '*/*' })),
      false,
    )
  })

  test('sameReadbackNegotiation: one unrecorded plane never binds; two unrecorded planes bind', () => {
    assert.equal(sameReadbackNegotiation(read({ accept: '*/*' }), read()), false)
    assert.equal(sameReadbackNegotiation(read(null), read({})), false)
    assert.equal(sameReadbackNegotiation(read(), read(null)), true)
  })
})
