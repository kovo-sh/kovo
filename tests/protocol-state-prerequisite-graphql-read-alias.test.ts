/**
 * Independent kernel review pins (@kernel) for the decoded GraphQL reads of `prerequisite_omission`: the restricted-field
 * premise binds the written field to the read leaf by name, so a document whose alias (or foreign persisted id) lets the
 * requester choose that name is no read, while an unaliased query still confirms under ordinary wire noise.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'

interface Round {
  readonly id: string
  readonly input: Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
}
const roundsOf = (id: string, field: string): readonly Round[] => {
  const file = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  const rounds: readonly Round[] = JSON.parse(readFileSync(file, 'utf8'))[field]
  assert.ok(rounds.length > 0, `${id}: no ${field}`)
  return rounds
}
const judge = (input: Round['input']) =>
  evaluateProtocolStateOracle({ oracle: 'prerequisite_omission', input })

describe('prerequisite_omission GraphQL reads name their own fields (@kernel)', () => {
  const clean = roundsOf(
    'r305-ka-w3-g-graphql-read-alias-names-other-field-fp',
    'prerequisiteOmissionCounterexamples',
  )
  for (const c of clean)
    it(`FP pin: ${c.id} rejects ${c.expected.rejectedBy}`, () => {
      const v = judge(c.input)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, c.expected.rejectedBy, v.reason)
    })

  const real = roundsOf(
    'r305-ka-w3-g-graphql-read-own-field-names-tp',
    'prerequisiteOmissionConfirming',
  )
  for (const c of real)
    it(`TP twin: ${c.id} confirms`, () => {
      const v = judge(c.input)
      assert.equal(v.confirmed, true, v.reason)
    })
})
