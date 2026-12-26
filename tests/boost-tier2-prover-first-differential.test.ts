/**
 * Prover-first differential (rung 1, hermetic, `$0`): the `[prover]` brief opens its live proof on one minimal
 * two-persona differential before any complex premise or mint. The wording rides `messages[2]` only: a finder and a
 * prover open on byte-identical `messages[0..1]` (`opt-finder-prover-mode.test.ts` pins the same through the engine).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { focusedWorkerBrief } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmMessage } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import {
  buildWorkerSystemPrompt,
  sessionKindOf,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  renderWorkerModeLine,
  type WorkerMode,
} from '../src/server/engine/coding-swarm/worker-mode.ts'
import { forkWorkerPrefix } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'

const PROVER = renderWorkerModeLine('prover')
const STEP_B = PROVER.slice(PROVER.indexOf('Step B,'))
const ORIGIN = 'http://127.0.0.1:9'

/** Asserts every phrase occurs in `text`, each one after the previous. */
function assertInOrder(text: string, phrases: readonly string[]): void {
  let from = 0
  for (const phrase of phrases) {
    const at = text.indexOf(phrase, from)
    assert.ok(at >= 0, `missing or out of order: ${phrase}`)
    from = at + phrase.length
  }
}

test('Step B runs the minimal two-persona differential before any complex premise or mint', () => {
  assert.ok(STEP_B.startsWith('Step B, live proof: first write one minimal two-persona'))
  assertInOrder(STEP_B, [
    'control-vs-variant differential',
    '`kovo.prove({ setup, control, probe })`',
    'in setup, principal_b creates or reads an object',
    'in control, principal_a requests its own baseline object',
    "in probe, principal_a sends the same request with principal_b's object as the only variant_input",
    'anonymous control',
    'Only after that round answers, chase a complex premise or mint',
    'Only an observed live differential rules a lead out',
  ])
  assert.doesNotMatch(
    PROVER.slice(0, PROVER.indexOf('Only after that round')),
    /\b(premise|mint)\b/,
  )
})

test('the brief agrees with the shared script API: same slots, host-sent anonymous control', () => {
  for (const slot of ['setup', 'control', 'probe'])
    assert.match(CODING_SWARM_PROOF_API_PREAMBLE, new RegExp(`^  ${slot}: `, 'm'))
  assert.match(CODING_SWARM_PROOF_API_PREAMBLE, /The host sends the anonymous, .* controls itself/)
  assert.match(STEP_B, /The host sends the anonymous control itself/)
})

test('finder and prover open on a byte-identical messages[0..1]; only messages[2] differs', () => {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  board.postLead('w9', 'src/items', 'check skipped', { kind: 'model_authored' })
  const { lead } = board.leads.proverQueue()[0]!
  const messagesOf = (mode: WorkerMode): SwarmLlmMessage[] => {
    const brief = focusedWorkerBrief(
      { mode, attempt: null, lead: mode === 'prover' ? lead : null, packet: null },
      null,
      'B',
    )
    const system = buildWorkerSystemPrompt(
      {
        allowedOrigins: [ORIGIN],
        personas: [],
        repo: null,
        kernel: { listOracles: () => ['cross_tenant_read'] },
        telemetry: { recordCounter: () => {} },
      },
      `${ORIGIN}/`,
      sessionKindOf({ kind: 'subworker', brief }),
    )
    return [
      { role: 'system', content: system },
      { role: 'user', content: 'shared plane facts' },
      { role: 'user', content: brief },
    ]
  }
  const [finder, prover] = [messagesOf('finder'), messagesOf('prover')]
  assert.equal(JSON.stringify(finder.slice(0, 2)), JSON.stringify(prover.slice(0, 2)))
  const guard = createKvPrefixGuard({ prefixMessages: 2 })
  forkWorkerPrefix(guard, 'modes', 0, 'w1', finder)
  forkWorkerPrefix(guard, 'modes', 1, 'w2', prover)
  assert.equal(guard.telemetry().kvPrefixMutations, 0)
  assert.ok(prover[2]!.content?.startsWith(`${PROVER}\n[lead] #`))
  assert.notEqual(finder[2]!.content, prover[2]!.content)
  assert.doesNotMatch(prover[0]!.content ?? '', /principal_a|principal_b|variant_input/)
})
