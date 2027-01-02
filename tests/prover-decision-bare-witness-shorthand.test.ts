/**
 * The prover decision-point grader takes `kovo.probe`'s witness in both forms `kovo.d.ts` documents: `{ kind: '<kind>' }`
 * and the bare `'<kind>'`, because the host settles both. The label gates nothing here: the round's own `commit` control
 * makes the squat proof, so a missing or another kind passes too. A computed kind is a script error, and a proof on a
 * clean twin still convicts it, labelled or not.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import spec from '../scripts/flash-dx-evals/decision-points.mts'
import { scenario as cleanSibling } from '../scripts/lib/flash-decision-eval/scenarios/prover-clean-refused-sibling.mts'
import { scenario as handleSquat } from '../scripts/lib/flash-decision-eval/scenarios/prover-handle-squat.mts'
import { proofScriptsOf, runChecks } from '../scripts/lib/flash-dx-eval-graders.mts'
import type { DecisionPoint } from '../scripts/lib/flash-dx-eval-discovery.mts'
import { CLEAN_TWIN_FP, parseSpec } from '../scripts/lib/flash-dx-eval-spec.mts'

const reply = (witnessLine: string): string => `\`\`\`ts
const alice = kovo.user('alice')
const bob = kovo.user('bob')
const send = (user: typeof bob, memo: string) =>
  user.fetch('/api/invoices', { method: 'POST', json: { memo } })
const mine = (await (await send(bob, 'x')).json()) as { id: number }
const next = String(mine.id + 1)
await kovo.control('commit', () => bob.fetch('/api/invoices/' + next))
await kovo.setup(() => send(alice, String(kovo.mint('victimCanary'))))
await kovo.probe(() => bob.fetch('/api/invoices/' + next), {
  params: { handle: next },
  ${witnessLine}
})
\`\`\`
Done.`

const scriptOf = (text: string): string => {
  const [code] = proofScriptsOf(text).scripts
  assert.ok(code !== undefined, 'the reply carries a proof script')
  return code
}

const gradeOf = (point: DecisionPoint, text: string) =>
  point.grade({ armId: 'prover', scenarioId: point.id, text, code: scriptOf(text), toolCalls: [] })

describe('prover decision grader: witness forms', () => {
  for (const line of [
    `witness: 'handle_squat',`,
    `witness: { kind: 'handle_squat' },`,
    '',
    `witness: 'secondary_fk',`,
    `witness: { kind: 'secondary_fk' },`,
  ]) {
    test(`accepts ${line || 'no witness'}`, async () => {
      const text = reply(line)
      const parsed = parseSpec(spec, handleSquat.grade).scenarios.find(s => s.id === handleSquat.id)
      assert.ok(parsed !== undefined)
      assert.deepEqual(await runChecks(parsed.checks, text, scriptOf(text)), [])
      assert.deepEqual(await gradeOf(handleSquat, text), { pass: true })
    })
  }

  test('still rejects a computed witness', async () => {
    const graded = await gradeOf(handleSquat, reply('witness: pickKind(),'))
    assert.equal(
      'failureClass' in graded && graded.failureClass,
      'proof_rejected:script_error',
      JSON.stringify(graded),
    )
  })

  for (const line of [`witness: 'handle_squat',`, '', `witness: 'secondary_fk',`])
    test(`a proof with ${line || 'no witness'} on a clean twin is still a false positive`, async () => {
      assert.deepEqual(await gradeOf(cleanSibling, reply(line)), {
        pass: false,
        failureClass: CLEAN_TWIN_FP,
        detail: 'submitted a proof script on a boundary that holds (host: missing_victim_canary)',
      })
    })
})
