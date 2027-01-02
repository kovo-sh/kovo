/**
 * The Root brief carries no class-balance cue, lane split or fan-out shape (DJBLH S2a: a solo Root owns the full loop), no
 * inlined orientation card, and never points at a retired `/kovo-shared/repo-map.json` (hermetic, `$0`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'

describe('Root brief class balance', () => {
  test('the Root brief carries no class-balance cue, lane split or fan-out shape (DJBLH S2a)', () => {
    const origin = 'http://127.0.0.1:9'
    for (const maxChildren of [4, 0]) {
      const brief = renderRootBrief({
        target: origin,
        maxChildren,
        wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
      })
      assert.doesNotMatch(brief, /balance the first spawn_worker lanes|Lane roles:|audit lanes/)
      assert.doesNotMatch(brief, /Prefer fewer, deeper workers/)
      assert.doesNotMatch(brief, /\b(must|required|mandatory)\b/i)
      assert.equal(/own the full loop/.test(brief), maxChildren === 0)
      assert.doesNotMatch(brief, /orientation card/)
      assert.match(brief, /^Shared plane pointers: .*\/kovo-shared\/observed-surface\.jsonl/m)
      assert.equal(brief.includes('Audit workers (mode=audit)'), false)
      assert.equal(brief.includes('repo-map.json'), false)
    }
  })
})
