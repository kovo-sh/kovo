/**
 * Explore output carries only concrete facts (`<1s`, `$0`, pure renderers):
 *
 *   1. neither the text nor the `--json` explore output contains `matrix_cells=`, `<oracle>` or `<mode>`, and neither
 *      suggests a proof command or a host reading of the round (`diff_settle` / `diffSettle`): the agent decides;
 *   2. the round footer note (`[r<N> facts]`) is personas + role tags only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderRoundRawFacts } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-explore-no-placeholders-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }

const PLACEHOLDERS = ['matrix_cells', '<oracle>', '<mode>'] as const

const OUTCOME: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [
    {
      label: 'host.round_facts',
      detail: renderRoundRawFacts({
        roundId: 'r3',
        personas: ['bob'],
        roleTags: [],
        universes: [],
      }),
    },
  ],
  exchanges: [
    {
      exchangeId: 'gx-1',
      persona: 'bob',
      method: 'GET',
      path: '/items/7',
      status: 200,
      bytes: 12,
      preview: '{"id":7}',
      bodyDigest: 'sha256:0',
      universe: { kind: 'canonical' as const },
      foreignCanaryHits: [],
    },
  ],
  browserExchanges: 0,
}

const assertNoPlaceholder = (s: string): void => {
  for (const p of PLACEHOLDERS) assert.equal(s.includes(p), false, `${p} in:\n${s}`)
}

describe('explore output: no matrix_cells / <oracle> / <mode> placeholders', () => {
  it('a plain round renders no proof command, no placeholder and no host settle reading', () => {
    const text = renderExploreOutput('r3', OUTCOME, plane, false)
    const json = renderExploreOutput('r3', OUTCOME, plane, true)
    for (const s of [text, json]) {
      assertNoPlaceholder(s)
      assert.equal(s.includes('kovo-run --prove'), false, s)
      assert.equal(s.includes('diff_settle'), false, s)
    }
    assert.ok(text.includes('[r3 facts] personas=bob · role_tags=none'), text)
    const doc = JSON.parse(json) as object
    assert.equal('prove' in doc, false)
    assert.equal('diffSettle' in doc, false)
  })
})
