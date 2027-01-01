/**
 * Minimal differential first (rung 1, hermetic, `$0`): the area worker brief opens its live proof on one minimal
 * two-persona differential before any complex premise or mint. The wording rides `messages[2]` only: a plain spawn and a
 * spawn on a lead open on byte-identical `messages[0..1]` (`opt-finder-prover-mode.test.ts` pins it through the engine).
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
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { forkWorkerPrefix } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'

const PROVER_LINE = workerDutyLine('prover', 'black_box')

const STEP_B = PROVER_LINE.slice(PROVER_LINE.indexOf('Step B,'))
const ORIGIN = 'http://127.0.0.1:9'
const POST_READBACK =
  'For the readback of a mutation (a GET, or a REST POST with a body such as a search or query), send that exact request ' +
  'as the same actor twice before the write, one after the other, and once after it, with no other write in between, so ' +
  'the host sees a delta the request itself neither caused nor sent, even when the write sends no value the readback shows. '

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
    '`await kovo.setup(fn)`, `await kovo.control(fn)` and `await kovo.probe(fn)`',
    'in setup, principal_b creates or reads an object',
    'in control, principal_a requests its own baseline object',
    "in probe, principal_a sends the same request with principal_b's object as the only variant_input",
    'anonymous control',
    'Only after that round answers, chase a complex premise or mint',
    'Only an observed live differential rules a lead out',
  ])
  assert.doesNotMatch(
    PROVER_LINE.slice(0, PROVER_LINE.indexOf('Only after that round')),
    /\b(premise|mint)\b/,
  )
})

test('the brief agrees with the shared script API: same slots, host-sent anonymous control', () => {
  for (const slot of ['setup', 'control', 'probe'])
    assert.match(CODING_SWARM_PROOF_API_PREAMBLE, new RegExp(`^  ${slot}: `, 'm'))
  assert.match(CODING_SWARM_PROOF_API_PREAMBLE, /The host sends the anonymous, .* controls itself/)
  assert.match(STEP_B, /The host sends the anonymous control itself/)
})

test('Step B asks for two ordered baselines and one repeat for every mutation readback, a REST POST included', () => {
  // The kernel refuses a single before/after pair (`composite-post-body-owner-read-readback.test.ts`).
  assert.ok(STEP_B.includes(POST_READBACK))
  assert.equal(PROVER_LINE.split(POST_READBACK).length, 2)
})

test('a plain spawn and one on a lead open on a byte-identical messages[0..1]; only messages[2] differs', () => {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  board.postLead('w9', 'src/items', 'check skipped', { kind: 'model_authored' })
  const { lead: posted } = board.leads.openRows()[0]!
  const messagesOf = (lead: typeof posted | null): SwarmLlmMessage[] => {
    const brief = focusedWorkerBrief(
      { duty: 'prover', source: 'black_box', attempt: null, forkFrom: null, lead, packet: null },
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
      sessionKindOf({ kind: 'subworker', duty: 'prover', brief }),
    )
    return [
      { role: 'system', content: system },
      { role: 'user', content: 'shared plane facts' },
      { role: 'user', content: brief },
    ]
  }
  const [plain, onLead] = [messagesOf(null), messagesOf(posted)]
  assert.equal(JSON.stringify(plain.slice(0, 2)), JSON.stringify(onLead.slice(0, 2)))
  const guard = createKvPrefixGuard({ prefixMessages: 2 })
  forkWorkerPrefix(guard, 'spawns', 0, 'w1', plain)
  forkWorkerPrefix(guard, 'spawns', 1, 'w2', onLead)
  assert.equal(guard.telemetry().kvPrefixMutations, 0)
  assert.ok(onLead[2]!.content?.startsWith(`${PROVER_LINE}\n[lead] #`))
  assert.notEqual(plain[2]!.content, onLead[2]!.content)
  for (const messages of [plain, onLead])
    assert.deepEqual(
      messages.map(m => m.content?.includes(POST_READBACK)),
      [false, false, true],
    )
  assert.doesNotMatch(onLead[0]!.content ?? '', /principal_a|principal_b|variant_input/)
})
