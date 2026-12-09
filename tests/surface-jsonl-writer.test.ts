import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { CoverageObligation } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  collectSurfaceJsonlOps,
  writeSurfaceJsonl,
} from '../src/server/core/coverage/surface-jsonl-writer.ts'
import {
  buildAdvisorySurfaceMap,
  renderAdvisorySurfaceMap,
} from '../src/server/engine/coding-swarm/advisory-surface-map.ts'

const obligation = (method: string, pathTemplate: string): CoverageObligation =>
  ({ method, pathTemplate, attempts: 0 }) as unknown as CoverageObligation

describe('surface.jsonl writer', () => {
  it('keeps raw path params, merges exact duplicates, and carries the LLM rank without risk sorting', () => {
    const listFamily = collectSurfaceJsonlOps({
      wireTemplates: [{ method: 'GET', pathTemplate: '/a/list' }],
    })[0]!.family
    const ops = collectSurfaceJsonlOps({
      frontier: { pending: [obligation('delete', '/orgs/{orgId}/items/:itemId')], blocked: [] },
      wireTemplates: [
        { method: 'DELETE', pathTemplate: '/orgs/{orgId}/items/:itemId' },
        { method: 'GET', pathTemplate: '/a/list' },
      ],
      surfaceTemplates: [
        {
          method: 'POST',
          pathTemplate: '/settings',
          opId: 'POST /settings#next-action:abc',
          sources: ['captured'],
        },
      ],
      familyPriorityRanks: new Map([[listFamily, 0]]),
    })
    assert.deepEqual(
      ops.map(o => `${o.method} ${o.pathTemplate}`),
      ['GET /a/list', 'DELETE /orgs/{orgId}/items/:itemId', 'POST /settings'],
      'stable lexical order only',
    )
    const del = ops[1]!
    assert.equal(del.pathTemplate, '/orgs/{orgId}/items/:itemId')
    assert.deepEqual(del.sources, ['obligation', 'wire'])
    assert.equal(del.openObligations, 1)
    const action = ops[2]!
    assert.deepEqual(action.sources, ['surface:captured'])
    assert.equal(action.opId, 'POST /settings#next-action:abc')
    assert.equal(ops[0]!.rank, 0, 'LLM triage rank is carried as a raw field')
    assert.equal(del.rank, null)
  })

  it('writes one untruncated JSON object per line and the map points at it', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'surface-jsonl-'))
    try {
      const input = {
        wireTemplates: [
          { method: 'GET', pathTemplate: '/x/{xId}' },
          { method: 'PUT', pathTemplate: '/y' },
        ],
      }
      const ops = collectSurfaceJsonlOps(input)
      const written = await writeSurfaceJsonl(dir, ops)
      assert.equal(written.opsWritten, 2)
      const lines = (await readFile(written.path, 'utf8')).trimEnd().split('\n')
      assert.deepEqual(
        lines.map(l => (JSON.parse(l) as { pathTemplate: string }).pathTemplate),
        ['/x/{xId}', '/y'],
      )
      const rendered = renderAdvisorySurfaceMap(buildAdvisorySurfaceMap(input), {
        surfaceJsonlPath: '/kovo-scratch/surface.jsonl',
      })
      assert.match(rendered.text, /jq -c \. \/kovo-scratch\/surface\.jsonl/)
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('advisory families order by LLM rank / open obligations / name, not by a structural risk tiebreak', () => {
    const map = buildAdvisorySurfaceMap({
      wireTemplates: [
        { method: 'GET', pathTemplate: '/alpha' },
        { method: 'DELETE', pathTemplate: '/zeta/{id}' },
      ],
    })
    assert.deepEqual(
      map.families.map(f => f.family),
      ['/alpha', '/zeta'],
    )
  })
})
