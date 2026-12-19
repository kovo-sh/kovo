/**
 * C98 W0E (M6a, rung 1, hermetic, `$0`, well under 5s): the opening doctrine no longer forbids reading the run-shared
 * plane (the old "no plane or doc read first" gag contradicted the plane seed note) and points at the host-generated
 * `/kovo-shared/README.md`; the Root orientation card counts DISTINCT routes per API namespace, so a broker wire template
 * and a projected `/surface/` template naming the same route never double a namespace total, while the plane doc keeps
 * every line with its own `wire` / `surface` provenance.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import {
  buildRootOrientationCard,
  OBSERVED_SURFACE_FILE,
  publishObservedSurface,
  type ObservedSurfaceLine,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import {
  OBSERVED_SURFACE_SEED_NOTE,
  SESSION_OPENING_TAIL,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'

test('the opening doctrine drops the anti-plane gag and cites /kovo-shared/README.md', () => {
  for (const tail of Object.values(SESSION_OPENING_TAIL))
    assert.ok(!tail.includes('no plane or doc read first'), tail)
  assert.ok(OBSERVED_SURFACE_SEED_NOTE.includes('/kovo-shared/README.md'))
  assert.ok(SESSION_OPENING_TAIL.child_verify.includes('/kovo-shared/README.md'))
  assert.ok(SESSION_OPENING_TAIL.child_verify.includes('kovo-run --prove'))
  assert.ok(SESSION_OPENING_TAIL.child_verify.includes('kovo.diff'))
  assert.ok(SESSION_OPENING_TAIL.child_verify.includes('user.loginAs'))
  assert.ok(SESSION_OPENING_TAIL.child_verify.includes('kovo-board'))
  assert.ok(!/\bTurn\s*\d/.test(SESSION_OPENING_TAIL.child_verify), 'no turn-indexed coaching')
})

const line = (
  source: 'wire' | 'surface',
  method: string,
  pathTemplate: string,
  opId?: string,
): ObservedSurfaceLine =>
  source === 'wire'
    ? {
        protocol: 'rest',
        record:
          opId === undefined
            ? { source, method, pathTemplate }
            : { source, method, pathTemplate, opId },
      }
    : {
        protocol: 'rest',
        record:
          opId === undefined
            ? { source, method, pathTemplate, sources: ['captured'] }
            : { source, method, pathTemplate, opId, sources: ['captured'] },
      }

test('namespace counts deduplicate overlapping wire + static templates; plane lines keep provenance', () => {
  const observed = [
    line('wire', 'GET', '/api/users/:id'),
    line('surface', 'GET', '/api/users/:id'),
    line('wire', 'POST', '/api/users/:id'),
    line('surface', 'get', '/api/teams'),
    line('wire', 'GET', '/api/teams'),
    line('surface', 'GET', '/api/projects'),
    line('wire', 'GET', '/admin/stats'),
  ]
  const card = buildRootOrientationCard({
    repoTree: null,
    planeHostDir: tmpdir(),
    observed,
    floorSummary: 'floor ok',
    maxBytes: 8_000,
  })
  const rows = card.text.split('Observed surface by API namespace (7 line(s)):\n')[1]?.split('\n')
  // 6 raw `/api` lines name 4 distinct routes (method differs → distinct; method case folds).
  assert.deepEqual(rows, ['/api 4', '/admin 1'])

  const hostDir = mkdtempSync(join(tmpdir(), 'c98-w0e-plane-'))
  try {
    publishObservedSurface({ hostDir, mountedAt: '/kovo-shared' }, observed)
    const sources = readFileSync(join(hostDir, OBSERVED_SURFACE_FILE), 'utf8')
      .trim()
      .split('\n')
      .map(l => (JSON.parse(l) as { source: string }).source)
    assert.deepEqual(sources, ['wire', 'surface', 'wire', 'surface', 'wire', 'surface', 'wire'])
  } finally {
    rmSync(hostDir, { recursive: true, force: true })
  }
})

test('distinct opIds on one multiplexed path stay distinct routes', () => {
  const observed = [
    line('wire', 'POST', '/graphql#getUser', 'getUser'),
    line('surface', 'POST', '/graphql#getUser', 'getUser'),
    line('wire', 'POST', '/graphql#listTeams', 'listTeams'),
  ]
  const card = buildRootOrientationCard({
    repoTree: null,
    planeHostDir: tmpdir(),
    observed,
    floorSummary: 'floor ok',
    maxBytes: 8_000,
  })
  const rows = card.text.split('Observed surface by API namespace (3 line(s)):\n')[1]?.split('\n')
  assert.equal(rows?.length, 1)
  assert.match(rows?.[0] ?? '', / 2$/)
})
