/**
 * Flash discovery scaling wave 1 (`$0`, hermetic, < 5s):
 *   - `repo-tree.md` folds single-child directory chains into one path line with raw whole-subtree file counts (no
 *     framework / language knowledge); the plane tree carries the walk's own bytes and the card points at it (the Turn-0 repo
 *     map is the run's ONE route map: no second entrypoint producer re-renders the tree);
 *   - the byte budget admits the shallowest rows first, so a late top-level subtree is never hidden behind one deep one;
 *   - the Root brief keeps the audit-worker host mechanics out of the optional class-balance cue.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { REPO_TOPOLOGY_TREE_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import {
  renderRepoTree,
  REPO_FILES_DOC,
  REPO_TREE_DOC,
} from '../src/server/discovery/repo-topology.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  buildRootOrientationCard,
  publishRepoTree,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'

const DEEP = 'core/src/main/java/org/acme/'
const FILES = [
  'README.md',
  `${DEEP}api/AccountController.java`,
  `${DEEP}api/LoanController.java`,
  `${DEEP}service/LoanService.java`,
  'web/app/page.tsx',
]
const TELEMETRY = { files: FILES.length, truncated: 2 }

const dirRows = (tree: string): string[] => tree.split('\n').filter(l => l.startsWith('- `'))

describe('folded repo-tree.md', () => {
  test('single-child chains fold into one path line with raw subtree file counts', () => {
    const tree = renderRepoTree(FILES, TELEMETRY, [])
    assert.deepEqual(dirRows(tree), [
      '- `./` files=5 · .md×1',
      `- \`${DEEP}\` files=3`,
      `- \`${DEEP}api/\` files=2 · .java×2`,
      `- \`${DEEP}service/\` files=1 · .java×1`,
      '- `web/app/` files=1 · .tsx×1',
    ])
    for (const folded of ['`core/`', '`core/src/`', '`core/src/main/java/`', '`web/`'])
      assert.equal(tree.includes(folded), false, folded)
    assert.match(tree, /files: 5 · truncated: 2/)
    assert.match(tree, /directories: 5 · full path list: repo-files\.txt/)
    assert.equal(tree.includes('entrypoints'), false)
  })

  test('the byte budget keeps every shallow row before any deep one and counts the omissions', () => {
    const deep = Array.from({ length: 4000 }, (_, n) => `a/deep/d${n}/x/F${n}.java`)
    const files = [...deep, 'z-late/app.ts']
    const tree = renderRepoTree(files, { files: files.length, truncated: 0 }, [])
    assert.ok(Buffer.byteLength(tree) <= REPO_TOPOLOGY_TREE_MAX_BYTES)
    assert.ok(tree.includes('- `a/deep/` files=4000'))
    assert.ok(
      tree.includes('- `z-late/` files=1 · .ts×1'),
      'a late top-level dir survives the budget',
    )
    const shown = dirRows(tree).length
    assert.match(tree, new RegExp(`_${4003 - shown} deeper directory row\\(s\\) omitted`))
  })

  test('the plane tree carries the walk digest and the Root card points at it, even beside a legacy entrypoint index doc', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-flash-tree-'))
    try {
      const walkTree = renderRepoTree(FILES, TELEMETRY, [])
      const plane = { hostDir: dir, mountedAt: '/kovo-shared' }
      writeFileSync(join(dir, REPO_FILES_DOC), FILES.map(f => `${f}\n`).join(''))
      const row = `${JSON.stringify({ kind: 'entrypoint', at: `${DEEP}api/LoanController.java:4` })}\n`
      writeFileSync(join(dir, 'entrypoint-sink-index.jsonl'), row)
      publishRepoTree(plane, walkTree)
      const published = readFileSync(join(dir, REPO_TREE_DOC), 'utf8')
      assert.equal(published, walkTree, 'no entrypoint re-render from a second route producer')
      const card = buildRootOrientationCard({
        whitebox: true,
        planeHostDir: dir,
        observed: [],
        bootEvidence: [],
        authPaths: [],
        floorSummary: 'floor ok',
        personas: [],
        maxBytes: 64 * 1024,
      })
      assert.equal(card.text.includes(DEEP), false, 'the tree is never inlined')
      assert.match(
        card.text,
        /Source topology on disk \(rg \/ sed it\): repo-tree\.md \(\d+ line\(s\)\)/,
      )
      assert.equal(card.text.includes('entrypoints='), false, card.text)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('Root brief audit lanes', () => {
  test('the Root brief carries no separate audit-worker host facts line (stated once, on spawn_worker)', () => {
    const origin = 'http://127.0.0.1:9'
    const brief = renderRootBrief({
      target: origin,
      targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: origin },
      orientationCard: 'card',
      maxChildren: 4,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    const lines = brief.split('\n')
    assert.equal(
      lines.some(l => l.startsWith('Audit workers (mode=audit)')),
      false,
    )
    const optional = lines.find(l => l.startsWith('Optional:')) ?? ''
    assert.equal(optional.includes('Audit workers'), false)
  })
})
