/**
 * Root Turn-0 orientation card class balance (hermetic, `$0`):
 * - the card never inlines `ast-guard-asymmetry.txt` rows (a single verification class must not anchor the Root's
 *   first fan-out); it points at the doc with structural counts only;
 * - it points at `entrypoint-sink-index.jsonl` with its row histogram over the index's own `kind` / `sinkKind`
 *   fields (no wordlist, no derived class);
 * - absent docs render `absent`; black-box cards carry neither pointer;
 * - the card stays within `resolveSwarmSessionBriefMaxBytes`;
 * - the Root brief carries one non-mandatory class-balance cue (audit clause only when source is mounted).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { resolveSwarmSessionBriefMaxBytes } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { AST_GUARD_ASYMMETRY_DOC } from '../src/server/discovery/audit/cam-guard-asymmetry-map.ts'
import { ENTRYPOINT_SINK_INDEX_DOC } from '../src/server/discovery/surface-entrypoint-sink-index.ts'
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

const ASYM_ROW =
  '  unguarded delete /x9q7z  handler src/routes.ts:5  chain=-  sibling --guard-anchor src/routes.ts:3'
const asymmetryDoc = [
  `# ${AST_GUARD_ASYMMETRY_DOC}: $0 structural sibling-guard asymmetry (advisory leads, never evidence)`,
  '# controllers=1 unguarded_siblings=1',
  '## src/routes.ts (2 guarded / 1 unguarded)',
  '  guarded   get /a  handler src/routes.ts:3  roles=admin via role  --guard-anchor src/routes.ts:3',
  '  guarded   put /a  handler src/routes.ts:4  roles=admin via role  --guard-anchor src/routes.ts:3',
  ASYM_ROW,
  '',
].join('\n')
const indexDoc = [
  { kind: 'entrypoint', at: 'src/routes.ts:3', symbol: 'a' },
  { kind: 'entrypoint', at: 'src/routes.ts:5', symbol: 'b' },
  { kind: 'guard', at: 'src/routes.ts:3', symbol: 'a' },
  { kind: 'sink', at: 'src/db.ts:9', symbol: 'q', sinkKind: 'external_import', callee: 'pg.query' },
  { kind: 'sink', at: 'src/r.ts:2', symbol: 'r', sinkKind: 'external_global', callee: 'fetch' },
  {
    kind: 'sink',
    at: 'src/u.ts:4',
    symbol: 'u',
    sinkKind: 'external_import',
    callee: 'fs.readFile',
  },
]
  .map(r => JSON.stringify(r))
  .join('\n')

const maxBytes = resolveSwarmSessionBriefMaxBytes(128_000)
const card = (planeHostDir: string, repoTree: string | null) =>
  buildRootOrientationCard({
    repoTree,
    planeHostDir,
    observed: [],
    floorSummary: 'floor ok',
    maxBytes,
  })

describe('Root orientation card class balance', () => {
  test('both lead docs render as counts-only pointers; asymmetry rows never inline', () => {
    const dir = plane()
    writeFileSync(join(dir, AST_GUARD_ASYMMETRY_DOC), asymmetryDoc)
    writeFileSync(join(dir, ENTRYPOINT_SINK_INDEX_DOC), `${indexDoc}\n`)
    const c = card(dir, '# Repository topology\nsrc/')
    assert.ok(
      c.text.includes(
        `/kovo-shared/${AST_GUARD_ASYMMETRY_DOC} (access-control sibling-guard asymmetry): ` +
          'controllers=1 handler_rows=3 unguarded_rows=1',
      ),
      c.text,
    )
    assert.ok(
      c.text.includes(
        `/kovo-shared/${ENTRYPOINT_SINK_INDEX_DOC} (entrypoint -> guard -> sink, every class): rows=6 ` +
          'kinds: entrypoint=2 guard=1 sink=3; sink rows by sinkKind: external_global=1 external_import=2',
      ),
      c.text,
    )
    for (const raw of asymmetryDoc.split('\n').filter(l => l.trim() !== ''))
      assert.equal(c.text.includes(raw), false, `inlined asymmetry line: ${raw}`)
    assert.equal(c.text.includes('--guard-anchor'), false)
    assert.ok(c.bytes > 0 && c.bytes <= maxBytes, `${c.bytes} > ${maxBytes}`)
  })

  test('absent docs render absent; black-box cards carry neither pointer', () => {
    const dir = plane()
    const white = card(dir, '# Repository topology')
    assert.ok(
      white.text.includes(
        `${AST_GUARD_ASYMMETRY_DOC} (access-control sibling-guard asymmetry): absent`,
      ),
    )
    assert.ok(
      white.text.includes(
        `${ENTRYPOINT_SINK_INDEX_DOC} (entrypoint -> guard -> sink, every class): absent`,
      ),
    )
    writeFileSync(join(dir, AST_GUARD_ASYMMETRY_DOC), asymmetryDoc)
    const black = card(dir, null)
    assert.equal(black.text.includes(AST_GUARD_ASYMMETRY_DOC), false)
    assert.equal(black.text.includes(ENTRYPOINT_SINK_INDEX_DOC), false)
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
  })
})
