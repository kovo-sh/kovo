/**
 * pmr-bc9c97aa16d6: `bystander_read_unproven` is reached only after the kernel saw the other principal's session end, so
 * a still-vulnerable target whose round recorded no anonymous bystander read settles on it. Filed as a refutation, a
 * retest reported that target `fixed`. It is missing evidence: never a refutation, and never a lead.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { isProbeRefusalCode } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const FSI = 'forced_session_invalidation'
interface Pin {
  readonly id: string
  readonly input: { readonly transcript: readonly { readonly principalId: string | null }[] }
}
const { publicDataPins } = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/p0-fsi-public-data-bystander-read-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly publicDataPins: readonly Pin[] }

const judge = (input: Pin['input']) => evaluateProtocolStateOracle({ oracle: FSI, input } as never)

test('a reproduced session kill without the anonymous bystander read never retests as fixed', () => {
  for (const id of ['signed-in-bystander-post', 'signed-in-bystander-get']) {
    const input = publicDataPins.find(p => p.id === id)?.input
    assert.ok(input, id)
    assert.equal(judge(input).confirmed, true, id)
    const cut = judge({
      ...input,
      transcript: input.transcript.filter(x => x.principalId !== null),
    })
    assert.equal(cut.confirmed, false, id)
    const code = String(cut.rejectedBy)
    assert.equal(code, `${FSI}_bystander_read_unproven`, id)
    assert.equal(isKernelRefutation(code), false, `${id} would retest as fixed`)
    assert.equal(isProbeRefusalCode(code), false, `${id} would retest as fixed`)
  }
})

test('clean twin: the code stays registered and never becomes a lead, like its sibling controls', () => {
  for (const bare of ['bystander_read_unproven', 'control_session_ended', 'bystander_not_older'])
    for (const code of [bare, `${FSI}_${bare}`]) {
      assert.equal(isClassifiedRejectCode(code), true, code)
      assert.equal(classifyKernelRejectCode(code), 'inconclusive', code)
      assert.equal(isHardDropRejectClass(classifyKernelRejectCode(code)), true, code)
    }
})

test('clean twin: a genuine protocol-state refutation still refutes', () => {
  assert.equal(isKernelRefutation('serial_twin_race_parallel_within_limit'), true)
})
