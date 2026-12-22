/**
 * Whole-conversation KvPrefixGuard reuse telemetry.
 *
 * Fixtures are benign QA traffic; no probe strings.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import type { ContextMessage } from '../src/server/engine/engine-contracts.ts'

test('KvPrefixGuard catches a messages[2] mutation as a whole-conversation prefix invalidation', () => {
  const guard = createKvPrefixGuard()
  const sys: ContextMessage = { role: 'system', content: 'system rules' }
  const dossier: ContextMessage = { role: 'user', content: 'dossier' }
  const a: ContextMessage = { role: 'assistant', content: 'turn one' }
  const b: ContextMessage = { role: 'user', content: 'turn one result' }
  guard.apply('k', 1, [sys, dossier, a, b])
  guard.apply('k', 2, [sys, dossier, a, b, { role: 'assistant', content: 'turn two' }])
  let t = guard.telemetry()
  assert.equal(t.conversationPrefixInvalidations, 0)
  assert.ok(t.conversationPrefixReuseBytes > 0)
  const out = guard.apply('k', 3, [
    sys,
    dossier,
    { role: 'assistant', content: 'rewritten digest' },
    b,
  ])
  t = guard.telemetry()
  assert.equal(t.conversationPrefixInvalidations, 1, 'messages[2] thrash is visible')
  assert.equal(out.conversationPrefixMessages, 2)
  assert.equal(t.kvPrefixMutations, 0, 'the frozen head itself stayed byte-identical')
})

test('KvPrefixGuard prefixMessages parameter freezes a wider head', () => {
  const guard = createKvPrefixGuard({ prefixMessages: 3 })
  const head: ContextMessage[] = [
    { role: 'system', content: 's' },
    { role: 'user', content: 'd' },
    { role: 'user', content: 'rules v1' },
  ]
  guard.apply('k', 1, [...head, { role: 'assistant', content: 'x' }])
  const out = guard.apply('k', 2, [
    head[0]!,
    head[1]!,
    { role: 'user', content: 'rules v2' },
    { role: 'assistant', content: 'x' },
  ])
  assert.deepEqual(out.driftedIndexes, [2])
  assert.equal(out.messages[2]!.content, 'rules v1', 'frozen head re-sent byte-for-byte')
  assert.ok(out.messages.at(-1)!.content.includes('rules v2'), 'drift moved to the tail delta')
  assert.equal(guard.telemetry().kvPrefixMutations, 0)
})
