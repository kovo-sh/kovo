/**
 * Root Turn-0 orientation card class balance (hermetic, `$0`):
 * - the card never inlines the Turn-0 `repo-map.json` rows (route, guard, high-value: a single verification class must
 *   not anchor the Root's first fan-out); it renders one counts-only line plus a `jq` pointer at the plane doc;
 * - skipped / failed recons render their closed reason; black-box cards carry no repo-map line;
 * - the retired `$0` lead-doc pointers (`ast-guard-asymmetry.txt`, `entrypoint-sink-index.jsonl`) never render;
 * - the card stays within `resolveSwarmSessionBriefMaxBytes`;
 * - the Root brief carries one non-mandatory class-balance cue (audit clause only when source is mounted) and points
 *   white-box Roots at `/kovo-shared/repo-map.json`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { resolveSwarmSessionBriefMaxBytes } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import type { RepoMapOutcome } from '../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'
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

const HV_WHY = 'x9q7z sibling lacks the tenant check'
const published: RepoMapOutcome = {
  kind: 'published',
  artifact: {
    schema: 'kovo-repo-map/v1',
    routes: [
      {
        method: 'POST',
        path: '/x9q7z/{id}/approve',
        handler: { file: 'src/a/Controller.java', line: 13 },
        guards: [],
        stateChanging: true,
        principalScope: 'authenticated',
      },
      {
        method: 'GET',
        path: '/x9q7z/{id}',
        handler: { file: 'src/a/Controller.java', line: 21 },
        guards: [{ file: 'src/a/Filter.java', line: 10 }],
        stateChanging: false,
        principalScope: 'tenant',
      },
    ],
    authFiles: [{ at: { file: 'src/a/Filter.java', line: 3 }, kind: 'middleware', note: 'n' }],
    tenancy: {
      model: 'multi_tenant',
      tenantKey: 'orgId',
      principalFrom: [],
      roles: ['ADMIN', 'MEMBER'],
    },
    highValue: [
      {
        route: 'POST /x9q7z/{id}/approve',
        why: HV_WHY,
        at: { file: 'src/a/Controller.java', line: 13 },
      },
    ],
  },
  gaps: { sourceOnly: 2, specOnly: 0, unobserved: 1 },
  turns: 7,
  spendUsd: 0.001,
  wallMs: 1000,
  refsDropped: 1,
}

const maxBytes = resolveSwarmSessionBriefMaxBytes(128_000)
const card = (planeHostDir: string, repoTree: string | null, repoMap: RepoMapOutcome) =>
  buildRootOrientationCard({
    repoTree,
    planeHostDir,
    observed: [],
    floorSummary: 'floor ok',
    repoMap,
    maxBytes,
  })

describe('Root orientation card class balance', () => {
  test('a published repo map renders counts only; its rows never inline', () => {
    const c = card(plane(), '# Repository topology\nsrc/', published)
    assert.ok(
      c.text.includes(
        'Turn-0 repo map: /kovo-shared/repo-map.json (host-validated LLM recon; advisory leads, never evidence): ' +
          'routes=2 state_changing=1 high_value=1 auth_files=1 tenancy=multi_tenant roles=2 refs_dropped=1 ' +
          'turns=7; route gaps: source_only=2 spec_only=0 unobserved=1',
      ),
      c.text,
    )
    assert.match(
      c.text,
      /try: jq -r '\.highValue\[\] \| \[\.route, \.at\.file, \.at\.line, \.why\] \| @tsv'/,
    )
    for (const raw of ['x9q7z', 'src/a/Controller.java', 'orgId', 'ADMIN'])
      assert.equal(c.text.includes(raw), false, `inlined repo-map value: ${raw}`)
    for (const retired of [
      'ast-guard-asymmetry.txt',
      'entrypoint-sink-index.jsonl',
      'entrypoint_rows',
    ])
      assert.equal(c.text.includes(retired), false, retired)
    assert.ok(c.bytes > 0 && c.bytes <= maxBytes, `${c.bytes} > ${maxBytes}`)
  })

  test('skipped / failed recons render their reason; black-box cards carry no repo-map line', () => {
    const dir = plane()
    const skipped = card(dir, '# Repository topology', { kind: 'skipped', reason: 'focus_report' })
    assert.ok(
      skipped.text.includes(
        'Turn-0 repo map: skipped (focus_report); /kovo-shared/repo-map.json absent',
      ),
    )
    const failed = card(dir, '# Repository topology', {
      kind: 'failed',
      reason: 'wall_exhausted',
      detail: '/kovo-scratch/repo-map.json does not exist',
    })
    assert.ok(
      failed.text.includes(
        'Turn-0 repo map: failed (wall_exhausted: "/kovo-scratch/repo-map.json does not exist"); ' +
          '/kovo-shared/repo-map.json absent',
      ),
      failed.text,
    )
    const black = card(dir, null, { kind: 'skipped', reason: 'blackbox' })
    assert.equal(black.text.includes('repo map'), false, black.text)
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
    assert.ok(white.includes('/kovo-shared/repo-map.json'))
    assert.equal(black.includes('repo-map.json'), false)
  })
})
