/**
 * One seam contract, two surfaces: the implement-worker preamble and the Opus diff-review prompt both render R1-R8
 * from scripts/lib/seam-rules-contract.mts, including the raw-facts / subtraction clauses and their allowlist.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { SEAM_CONTRACT_PREAMBLE } from '../scripts/lib/kovo-dispatch-velocity.mjs'
import { RAW_FACTS_SCOPE_DIRS } from '../scripts/lib/raw-facts-justification.mts'
import {
  SEAM_RULE_IDS,
  renderSeamReviewerRules,
  renderSeamWorkerRules,
} from '../scripts/lib/seam-rules-contract.mts'
// @ts-expect-error untyped script module
import { buildPrompt } from '../scripts/opus-diff-review.mjs'

const PROMPT: string = buildPrompt({
  base: 'a',
  head: 'b',
  files: ['src/server/engine/x.ts'],
  diff: '+x',
})
const unwrap = (text: string) => text.replace(/\s+/g, ' ')
const surfaces = {
  worker: { text: SEAM_CONTRACT_PREAMBLE, rule: (id: string) => renderSeamWorkerRules([id]) },
  reviewer: { text: PROMPT, rule: (id: string) => [renderSeamReviewerRules({ ids: [id] })] },
}

test('R1-R8 render verbatim on both surfaces', () => {
  assert.deepEqual(SEAM_RULE_IDS, ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8'])
  for (const [name, s] of Object.entries(surfaces))
    for (const id of SEAM_RULE_IDS)
      assert.ok(s.text.includes(s.rule(id).join('\n')), `${name} is missing ${id}`)
})

test('both surfaces state the raw-facts, duplicate-helper and WeakMap rules with their allowlist', () => {
  const allowlist = [
    'pure wire/auth/CSRF/fork/sensor custody',
    'pure 0.0%-FP confirmation kernel code',
    'net-deletion refactors',
  ]
  const clauses = {
    R2: [
      'route projection, ranking, link folding, pruning, or multi-step auto-arming choreography',
      'when raw host facts + LLM reasoning would suffice',
    ],
    R5: ['duplicate helper beside an existing primitive', 'side-channel `WeakMap`'],
  }
  for (const [name, s] of Object.entries(surfaces))
    for (const [id, own] of Object.entries(clauses)) {
      const text = unwrap(s.rule(id).join('\n'))
      for (const c of [...own, ...allowlist, ...RAW_FACTS_SCOPE_DIRS.map(d => `\`${d}**\``)])
        assert.ok(text.includes(c), `${name} ${id} is missing: ${c}`)
    }
})

test('R6 keeps its fail-closed clauses and drops the retired --no-llm mode on both surfaces', () => {
  for (const [name, s] of Object.entries(surfaces)) {
    const text = unwrap(s.rule('R6').join('\n'))
    for (const c of ['catch {}', '{} tool-arg fallback'])
      assert.ok(text.replaceAll('`', '').includes(c), `${name} R6 is missing: ${c}`)
    assert.match(text, /needs a test that runs the real code of both sides.*cut the connecting line/)
    assert.doesNotMatch(text, /--no-llm|mode parity/i, `${name} R6 still cites the retired mode`)
  }
})
