/**
 * Root orientation card class balance (hermetic, `$0`):
 * - the Root starts directly on warm host facts: the card carries no Turn-0 sub-agent (`repo-map.json`) line in either
 *   mode;
 * - the retired `$0` lead-doc pointers (`ast-guard-asymmetry.txt`, `entrypoint-sink-index.jsonl`) never render;
 * - the card stays within `resolveSwarmSessionBriefMaxBytes`;
 * - the Root brief carries one non-mandatory class-balance cue (audit clause only when source is mounted) and never
 *   points at a retired `/kovo-shared/repo-map.json`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { resolveSwarmSessionBriefMaxBytes } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { buildRootOrientationCard } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const plane = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-orient-balance-'))
  dirs.push(d)
  return d
}

const maxBytes = resolveSwarmSessionBriefMaxBytes(128_000)
const card = (planeHostDir: string, repoTree: string | null) =>
  buildRootOrientationCard({
    repoTree,
    planeHostDir,
    observed: [],
    authPaths: [],
    floorSummary: 'floor ok',
    maxBytes,
  })

describe('Root orientation card class balance', () => {
  test('white- and black-box cards carry no Turn-0 sub-agent line and no retired lead-doc pointer', () => {
    const dir = plane()
    for (const c of [card(dir, '# Repository topology\nsrc/'), card(dir, null)]) {
      for (const retired of [
        'repo map',
        'repo-map.json',
        'ast-guard-asymmetry.txt',
        'entrypoint-sink-index.jsonl',
        'entrypoint_rows',
      ])
        assert.equal(c.text.includes(retired), false, retired)
      assert.ok(c.text.includes('Host deterministic floor (already ran): floor ok'), c.text)
      assert.ok(c.bytes > 0 && c.bytes <= maxBytes, `${c.bytes} > ${maxBytes}`)
    }
  })

  test('the Root brief carries one non-mandatory class-balance cue', () => {
    const origin = 'http://127.0.0.1:9'
    const brief = (whitebox: boolean) =>
      renderRootBrief({
        target: origin,
        targetMode: whitebox
          ? { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: origin }
          : { kind: 'blackbox', liveBaseUrl: origin },
        orientationCard: 'Host deterministic floor (already ran): floor ok',
        maxChildren: 4,
        wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
      })
    const white = brief(true)
    const black = brief(false)
    for (const b of [white, black]) {
      assert.match(
        b,
        /Optional: balance the first spawn_worker lanes across distinct verification classes/,
      )
      for (const cls of [
        'access control',
        'browser_exec',
        'blind_exec',
        'oob_custody',
        'open_redirect',
      ])
        assert.ok(b.includes(cls), cls)
      assert.doesNotMatch(b, /\b(must|required|mandatory)\b/i)
    }
    for (const b of [white, black]) assert.equal(b.includes('Audit workers (mode=audit)'), false)
    assert.match(white, /pair 1-2 deep audit lanes alongside the verify lanes/)
    assert.doesNotMatch(black, /audit lanes/)
    for (const b of [white, black]) assert.match(b, /Prefer fewer, deeper workers/)
    for (const b of [white, black]) assert.equal(b.includes('repo-map.json'), false)
  })
})
