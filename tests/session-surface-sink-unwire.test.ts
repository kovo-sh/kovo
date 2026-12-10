/**
 * Session static surface without the sink-hypothesis compiler (hermetic, <5s):
 * - OpenAPI-less Python / Java repos still count as indexed: `reposIndexed` comes from the walked repo topology
 *   (route IR + the policy / obligation walks), not from declared-spec route IR alone.
 * - The session surface, run session, obligation / policy extractors and protocol surface import none of the
 *   sink-hypothesis compiler modules (`sink-digest.ts` route hashing is the only `sink-*` edge kept), and the
 *   retired `SECONDARY_FK_STEMS` table is gone from the obligation module.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import * as obligations from '../src/server/discovery/audit/data-access-obligations.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import type { Run } from '../src/server/store.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function fixture(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-surface-unwire-'))
  roots.push(root)
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const PYTHON_REPO: Record<string, string> = {
  'requirements.txt': 'flask==3.0.0\n',
  'app.py':
    'from flask import Flask, jsonify\napp = Flask(__name__)\n\n' +
    "@app.route('/api/items/<item_id>', methods=['GET'])\ndef get_item(item_id):\n    return jsonify({'id': item_id})\n",
}

const JAVA_REPO: Record<string, string> = {
  'pom.xml': '<project><modelVersion>4.0.0</modelVersion><artifactId>fx</artifactId></project>\n',
  'src/main/java/fx/ItemController.java':
    'package fx;\n\n@RestController\npublic class ItemController {\n' +
    '  @GetMapping("/api/items/{id}")\n  public String getItem(@PathVariable String id) {\n    return id;\n  }\n}\n',
}

function prefixed(prefix: string, files: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(files).map(([rel, text]) => [`${prefix}/${rel}`, text]))
}

function builtDetail(repoDir: string): Record<string, unknown> {
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => {
      events.push({ kind, detail })
    },
  }
  const graph = { signal: new AbortController().signal, storage } as unknown as LiveRunGraph
  const surface = buildSessionStaticSurface({
    graph,
    run: { id: 'run_surface_unwire' } as Run,
    assignmentId: 'asg_unwire',
    repoDir,
    runtimeServerActions: [],
  })
  surface.release()
  const kinds = events.map(e => e.kind)
  assert.equal(kinds.includes('session.advisory_stage.degraded'), false)
  assert.equal(
    kinds.some(k => k.startsWith('session.sink_compiler.hypotheses')),
    false,
    'no sink-hypothesis compiler walk',
  )
  assert.equal(surface.routeIr.length, 0, 'fixture declares no OpenAPI document')
  const built = events.find(e => e.kind === 'session.static_surface.built')
  assert.ok(built, 'static surface telemetry emitted')
  assert.equal(Object.hasOwn(built.detail, 'sinkHypotheses'), false)
  return built.detail
}

describe('session static surface without the sink compiler', () => {
  it('counts an OpenAPI-less Python repo as indexed from its walked sources', () => {
    const built = builtDetail(fixture(PYTHON_REPO))
    assert.equal(built.reposDetected, 1)
    assert.equal(built.reposIndexed, 1)
  })

  it('counts an OpenAPI-less Java repo as indexed from its walked sources', () => {
    const built = builtDetail(fixture(JAVA_REPO))
    assert.equal(built.reposDetected, 1)
    assert.equal(built.reposIndexed, 1)
  })

  it('attributes walked files to each mounted repo of a multi-repo workspace', () => {
    const built = builtDetail(
      fixture({ ...prefixed('svc-py', PYTHON_REPO), ...prefixed('svc-java', JAVA_REPO) }),
    )
    assert.equal(built.reposDetected, 2)
    assert.equal(built.reposIndexed, 2)
  })

  it('reports zero indexed repos for a repo with no walkable source', () => {
    const built = builtDetail(fixture({ 'README.md': '# empty\n' }))
    assert.equal(built.reposIndexed, 0)
  })

  it('imports no sink-hypothesis compiler module and drops SECONDARY_FK_STEMS', () => {
    const root = process.cwd()
    const config = loadResolverConfig(root)
    const owned = [
      'src/server/orchestration/session-static-surface.ts',
      'src/server/orchestration/run-session.ts',
      'src/server/discovery/audit/data-access-obligations.ts',
      'src/server/discovery/audit/policy-model-extractor.ts',
      'src/server/engine/app-knowledge-index.ts',
    ]
    for (const file of owned) {
      const sinkEdges = extractResolvedImports(file, config)
        .map(e => e.resolved ?? '')
        .filter(p => p.startsWith('src/server/discovery/audit/sink-'))
        .filter(p => p !== 'src/server/discovery/audit/sink-digest.ts')
      assert.deepEqual(sinkEdges, [], `${file} imports a sink compiler module`)
    }
    assert.equal(Object.hasOwn(obligations, 'SECONDARY_FK_STEMS'), false)
  })
})
