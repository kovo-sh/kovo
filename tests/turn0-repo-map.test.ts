/**
 * Turn-0 repo-map recon budget + surface pins: `resolveRepoMapWallMs` never hands the recon more than 20% of the
 * remaining run wall (the Root keeps >= 80%), stays monotonic non-decreasing, and the Phase-0 SDL scan admits
 * `.graphqls` documents (parity with `stage1-structural-index.ts`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { renderRepoMapSystemPrompt } from '../src/server/engine/coding-swarm/repo-map/repo-map-prompt.ts'
import {
  extractStaticSdlRoutes,
  isSdlSourcePath,
} from '../src/server/discovery/providers/phase0/static-routes.ts'
import { resolveRepoMapWallMs } from '../src/server/run-safety-budgets.ts'

describe('resolveRepoMapWallMs', () => {
  test('never exceeds 20% of the remaining run wall on 60s/72s/120s/900s scans', () => {
    const cases: Array<[number, number]> = [
      [60_000, 12_000],
      [72_800, 12_000],
      [120_000, 18_000],
      [900_000, 135_000],
      [1_200_000, 180_000],
    ]
    for (const [run, expected] of cases) {
      const { wallMs, wrapUpWindowMs } = resolveRepoMapWallMs(run)
      assert.equal(wallMs, expected, `run=${run}`)
      assert.ok(wallMs <= run * 0.2, `run=${run} share=${wallMs / run}`)
      assert.equal(wrapUpWindowMs, Math.floor(wallMs * 0.45))
    }
    assert.equal(resolveRepoMapWallMs(72_000).wallMs, 12_000)
  })

  test('is monotonic non-decreasing and fails closed on degenerate input', () => {
    let prev = -1
    for (let run = 0; run <= 10_000_000; run += 7_919) {
      const { wallMs } = resolveRepoMapWallMs(run)
      assert.ok(wallMs >= prev, `run=${run}`)
      assert.ok(wallMs <= run * 0.2)
      prev = wallMs
    }
    assert.equal(resolveRepoMapWallMs(Number.NaN).wallMs, 0)
    assert.equal(resolveRepoMapWallMs(-5).wallMs, 0)
    assert.equal(resolveRepoMapWallMs(Number.POSITIVE_INFINITY).wallMs, 600_000)
  })
})

describe('Turn-0 recon prompt', () => {
  test('asks for a batched source scan and an immediate high-signal document', () => {
    const prompt = renderRepoMapSystemPrompt()
    assert.match(prompt, /batch the source scan into 1-2 commands/)
    assert.match(prompt, /authFiles, tenancy, highValue/)
    assert.match(prompt, /several bash calls in one turn/)
    assert.match(prompt, /write a first valid document early, then overwrite it/)
  })
})

describe('Phase-0 SDL scan', () => {
  test('admits .graphqls documents', () => {
    assert.equal(isSdlSourcePath('app-a/schema/api.graphqls'), true)
    assert.equal(isSdlSourcePath('app-a/schema/api.GRAPHQLS'), true)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-graphqls-'))
    try {
      mkdirSync(join(dir, 'app-a', 'schema'), { recursive: true })
      writeFileSync(
        join(dir, 'app-a', 'schema', 'api.graphqls'),
        'type Query {\n  me: User\n}\ntype Mutation {\n  deleteItem(id: ID!): Boolean\n}\n',
      )
      const { routes, frameworks } = extractStaticSdlRoutes(dir)
      assert.deepEqual(frameworks, ['graphql'])
      const paths = routes.map(r => r.pathTemplate).sort()
      assert.ok(paths.includes('/graphql#gql:mutation:deleteItem'), JSON.stringify(paths))
      assert.ok(paths.includes('/graphql#gql:query:me'), JSON.stringify(paths))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
