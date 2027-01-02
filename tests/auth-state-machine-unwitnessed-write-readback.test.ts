// @kernel
/**
 * P0 pmr-3d6f0833c666: a state-changing readback answered with a redirect or a page never confirms, because a form that
 * saved nothing is answered the same way. The loopback twin is `a1830-s3-6-state-machine-prg-loopback.test.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  R305_DX_FACTORIES,
  R305_DX_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dx-unwitnessed-write-readback-3d6f0833c666.mts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
} from '../src/server/kernel/oracles/auth-state-machine.ts'

interface Round {
  readonly claim: AuthStateMachineClaim
  readonly exchanges: readonly RawFactExchangeInput[]
}
interface Case extends Round {
  readonly id: string
}
const PIN = './parity/corpus/r305-a1830-k2-write-readback-hidden-token-tp.json'
const { authStateMachine } = JSON.parse(readFileSync(new URL(PIN, import.meta.url), 'utf8')) as {
  authStateMachine: { cases: readonly Case[] }
}
const judge = ({ claim, exchanges }: Round): string => {
  const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries: [] })
  const v = evaluateAuthStateMachineOracle({ graph, claim })
  return v.confirmed ? 'confirmed' : String(v.rejectedBy)
}

assert.ok(authStateMachine.cases.length > 0)
for (const { id, claim, exchanges } of authStateMachine.cases) {
  const input = { claim, exchanges }
  test(`TP twin: ${id} confirms on its 2xx JSON or empty answer`, () => {
    assert.equal(judge(input), 'confirmed')
  })
  for (const variant of R305_DX_VARIANTS.answerWriteReadbackAsRejectedForm)
    test(`FP: ${id} answered as ${variant} never confirms`, () => {
      const twin = R305_DX_FACTORIES.answerWriteReadbackAsRejectedForm(variant)({
        kind: 'oracle_input',
        oracle: 'auth_state_machine',
        input,
      })
      assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
      assert.equal(judge(twin.mutated.input as Round), 'readback_persistence_unwitnessed')
    })
}

test('a readback that is a read is left alone', () => {
  const [first] = authStateMachine.cases
  assert.ok(first)
  const exchanges = first.exchanges.map(x =>
    x.exchangeId === first.claim.readbackExchangeId ? { ...x, method: 'GET' } : x,
  )
  const input = { claim: first.claim, exchanges }
  const subject = { kind: 'oracle_input', oracle: 'auth_state_machine', input } as const
  const r = R305_DX_FACTORIES.answerWriteReadbackAsRejectedForm('redirect_303')(subject)
  assert.equal(r.applied, false)
})
