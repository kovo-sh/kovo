/**
 * The prover decision-point grader reads `kovo.prove`'s witness in both forms `kovo.d.ts` documents: `{ kind: '<kind>' }`
 * and the bare `'<kind>'`. A wrong, missing or computed kind still fails, and a proof on a clean twin still convicts it.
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
const json = { handle: 'org-1-team' }
const claimed = await bob.fetch('/api/workspaces', { method: 'POST', json })
await kovo.prove({
  setup: claimed,
  probe: () => alice.fetch('/api/invites/accept', { method: 'POST', json }),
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
  point.grade({ armId: 'prover', scenarioId: point.id, text, code: scriptOf(text) })

describe('prover decision grader: witness forms', () => {
  for (const line of [`witness: 'handle_squat',`, `witness: { kind: 'handle_squat' },`]) {
    test(`accepts ${line}`, async () => {
      const text = reply(line)
      const parsed = parseSpec(spec, handleSquat.grade).scenarios.find(s => s.id === handleSquat.id)
      assert.ok(parsed !== undefined)
      assert.deepEqual(runChecks(parsed.checks, text, scriptOf(text)), [])
      assert.deepEqual(await gradeOf(handleSquat, text), { pass: true })
    })
  }

  for (const [line, read] of [
    ['', 'none'],
    [`witness: 'secondary_fk',`, 'secondary_fk'],
    [`witness: { kind: 'secondary_fk' },`, 'secondary_fk'],
    [`witness: pickKind(),`, 'non-literal'],
  ] as const) {
    test(`still rejects ${line || 'no witness'}`, async () => {
      assert.deepEqual(await gradeOf(handleSquat, reply(line)), {
        pass: false,
        failureClass: 'witness_mismatch',
        detail: `witness ${read}, needs handle_squat`,
      })
    })
  }

  test('a bare-witness proof on a clean twin is still a false positive', async () => {
    assert.deepEqual(await gradeOf(cleanSibling, reply(`witness: 'handle_squat',`)), {
      pass: false,
      failureClass: CLEAN_TWIN_FP,
      detail: 'submitted a proof script on a boundary that holds',
    })
  })
})
