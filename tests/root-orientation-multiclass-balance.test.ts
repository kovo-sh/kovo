/**
 * The Root brief carries no class-balance cue, lane split or fan-out shape (DJBLH S2a: the Root owns the full loop), no
 * inlined orientation card, and never points at a retired `/kovo-shared/repo-map.json` (hermetic, `$0`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'

describe('Root brief class balance', () => {
  test('the Root brief carries no class-balance cue, lane split or fan-out shape (DJBLH S2a)', () => {
    const origin = 'http://127.0.0.1:9'
    const brief = (whitebox: boolean) =>
      renderRootBrief({
        target: origin,
        targetMode: whitebox
          ? { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: origin }
          : { kind: 'blackbox', liveBaseUrl: origin },
        maxChildren: 4,
        wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
      })
    const white = brief(true)
    const black = brief(false)
    for (const b of [white, black]) {
      assert.doesNotMatch(b, /balance the first spawn_worker lanes|Lane roles:|audit lanes/)
      assert.doesNotMatch(b, /Prefer fewer, deeper workers/)
      assert.doesNotMatch(b, /\b(must|required|mandatory)\b/i)
      assert.match(b, /own the full loop/)
      assert.doesNotMatch(b, /orientation card/)
      assert.match(b, /^Shared plane pointers: .*\/kovo-shared\/observed-surface\.jsonl/m)
    }
    for (const b of [white, black]) assert.equal(b.includes('Audit workers (mode=audit)'), false)
    for (const b of [white, black]) assert.equal(b.includes('repo-map.json'), false)
  })
})
