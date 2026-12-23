/**
 * Explore output carries only concrete facts and commands (`<1s`, `$0`, pure renderers):
 *
 *   1. neither the text nor the `--json` explore output (a plain round, a 0-candidate `ambiguous` reading, a
 *      `diffCalls > 1` reading) contains `matrix_cells=`, `<oracle>` or `<mode>`: with no registry fit there is no
 *      proof command at all, never a placeholder one; a concrete candidate still renders its copy-paste command;
 *   2. the round footer note (`[r<N> facts]`) is personas + role tags only;
 *   3. a single-fit `promote` reading cites its exact `kovo-run --prove ... --from r<N>` command as a raw fact (the
 *      host never replays the round itself: the agent decides whether to prove).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  NO_AUTO_SETTLE,
  type ExploreAutoSettle,
} from '../src/server/core/ports/explore-auto-settle.ts'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderRoundRawFacts } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-explore-no-placeholders-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }

const PLACEHOLDERS = ['matrix_cells', '<oracle>', '<mode>'] as const

const match = { op: 'GET /items/:id', control: 'alice', probe: 'bob' }
const ambiguous = (
  diffCalls: number,
  candidates: Extract<ExploreAutoSettle, { kind: 'ambiguous' }>['candidates'],
): ExploreAutoSettle => ({ kind: 'ambiguous', diffCalls, matches: [match], candidates })

const outcomeOf = (autoSettle: ExploreAutoSettle): ExploreScriptOutcome => ({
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
        seenBefore: [],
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
      foreignCanaryHits: [],
    },
  ],
  browserExchanges: 0,
  autoSettle,
})

/** Text and `--json` renderings of round `r3` with `settle` as its auto-settle reading. */
function render(settle: ExploreAutoSettle): { text: string; json: string } {
  const out = outcomeOf(settle)
  return {
    text: renderExploreOutput('r3', out, plane, false),
    json: renderExploreOutput('r3', out, plane, true),
  }
}

const assertNoPlaceholder = (s: string): void => {
  for (const p of PLACEHOLDERS) assert.equal(s.includes(p), false, `${p} in:\n${s}`)
}

describe('explore output: no matrix_cells / <oracle> / <mode> placeholders', () => {
  it('a plain round (no kovo.diff reading) renders no placeholder proof command', () => {
    const { text, json } = render(NO_AUTO_SETTLE)
    assertNoPlaceholder(text)
    assertNoPlaceholder(json)
    assert.ok(text.includes('[r3 facts] personas=bob · role_tags=none'), text)
    assert.equal('prove' in (JSON.parse(json) as object), false)
  })

  it('a 0-candidate ambiguous reading names no proof command (text and --json)', () => {
    for (const diffCalls of [1, 2]) {
      const { text, json } = render(ambiguous(diffCalls, []))
      assertNoPlaceholder(text)
      assertNoPlaceholder(json)
      assert.ok(text.includes('diff_settle: ambiguous GET /items/:id'), text)
      assert.equal(text.includes('kovo-run --prove'), false, text)
      const doc = JSON.parse(json) as { diffSettle: { reading: string; prove: string[] } }
      assert.equal(doc.diffSettle.reading, 'ambiguous')
      assert.deepEqual(doc.diffSettle.prove, [])
    }
  })

  it('a concrete candidate still renders its copy-paste proof command', () => {
    const c = { oracle: 'cross_tenant_read', mode: 'read', op: 'GET /items/:id' }
    const { text, json } = render(ambiguous(1, [c, { ...c, oracle: 'intra_tenant_rbac' }]))
    assertNoPlaceholder(text)
    assertNoPlaceholder(json)
    const cmd = "kovo-run --prove cross_tenant_read --mode read --op 'GET /items/:id' --from r3"
    assert.ok(text.includes(`pass one explicitly:\n  ${cmd}`), text)
    const doc = JSON.parse(json) as { diffSettle: { prove: string[] } }
    assert.equal(doc.diffSettle.prove[0], cmd)
  })
})

describe('promote reading: a raw fact + copy-paste command, never a host-run proof', () => {
  it('cites the one registry fit as an explicit --prove command (text and --json)', () => {
    const { text, json } = render({
      kind: 'promote',
      oracle: 'cross_tenant_read',
      mode: 'read',
      op: 'GET /items/:id',
      match,
    })
    const cmd = "kovo-run --prove cross_tenant_read --mode read --op 'GET /items/:id' --from r3"
    assert.ok(
      text.includes(
        `diff_settle: GET /items/:id control=alice probe=bob 2xx; one registry fit, prove it: ${cmd}`,
      ),
      text,
    )
    const doc = JSON.parse(json) as { diffSettle: { reading: string; prove: string[] } }
    assert.deepEqual([doc.diffSettle.reading, doc.diffSettle.prove], ['promote', [cmd]])
  })
})
