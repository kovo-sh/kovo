/**
 * DJ-2 S4 (< 5s, hermetic):
 *   (a) the route-IR `source` walk is language-agnostic: Java / PHP / Python / Ruby / C# / Go handlers are walked
 *       through the shared polyglot set exactly like JS/TS (TS declarations and non-source files stay ineligible);
 *   (b) a designed role-partitioned `status_split` (each attested role one answer, denials 401 / 403) posts no board
 *       lead, while a same-role cross-tenant split, an anonymous 2xx, and a 404 split still do;
 *   (c) the live doctrine reads every stratum through the v2 `kovo.users.all` idiom (never the purged v1
 *       `kovo.matrix`), cues signed-in personas on redirect sinks, and (source-mounted runs only) the unscoped-twin grep.
 *
 * Not here by design: a `kovo.matrix` SDK member (purged v1 teaching, `kovo-sdk-oracle-docs.test.ts`) and a one-shot
 * `finish_scan` reflection hold (deleted cage, `root-universal-reflection.test.ts`; re-adding it needs human sign-off).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  SESSION_OPENING_TAIL,
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { walkRouteIRFiles } from '../src/server/discovery/route-ir/walker.ts'
import {
  SwarmRouteLedger,
  type LedgerPersona,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-dj2-s4-'))
  roots.push(d)
  return d
}

describe('(a) language-agnostic route-IR source walk', () => {
  it('walks Java / PHP / Python / Ruby / C# / Go handlers like JS/TS', () => {
    const root = tempDir()
    const files: Record<string, string> = {
      'src/main/java/app/ItemController.java': 'class ItemController {}\n',
      'app/Http/Controllers/ItemController.php': '<?php class ItemController {}\n',
      'app/views.py': 'def item(request): pass\n',
      'app/controllers/items_controller.rb': 'class ItemsController; end\n',
      'Controllers/ItemsController.cs': 'class ItemsController {}\n',
      'cmd/server/main.go': 'package main\n',
      'web/server.ts': 'export const h = () => 1\n',
      'web/types.d.ts': 'export type T = 1\n',
      'README.md': '# app\n',
      'node_modules/dep/index.js': 'module.exports = {}\n',
    }
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), body)
    }
    const walk = walkRouteIRFiles(root, 'source')
    assert.deepEqual(
      walk.files.map(f => f.path),
      [
        'Controllers/ItemsController.cs',
        'app/Http/Controllers/ItemController.php',
        'app/controllers/items_controller.rb',
        'app/views.py',
        'cmd/server/main.go',
        'src/main/java/app/ItemController.java',
        'web/server.ts',
      ],
    )
    assert.deepEqual(walk.coverage, { eligibleFiles: 7, ineligibleFiles: 2, emptyReason: null })
  })
})

const TARGET = 'http://127.0.0.1:9'
const ROSTER: readonly LedgerPersona[] = [
  { id: 'adminA', authenticated: true, tenant: 'a', role: 'admin' },
  { id: 'memberA', authenticated: true, tenant: 'a', role: 'member' },
  { id: 'memberB', authenticated: true, tenant: 'b', role: 'member' },
  { id: 'anonymous', authenticated: false, tenant: null, role: null },
]
let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  foreignCanaryHits: [],
})

function ledger() {
  const counters: Record<string, number> = {}
  const leads: WireAnomaly[] = []
  const l = new SwarmRouteLedger({
    target: TARGET,
    counter: (name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
    personas: ROSTER,
    onAnomaly: a => void leads.push(a),
  })
  const plane = tempDir()
  const fold = (exchanges: ExploreScriptExchange[]) =>
    l.foldExplore({ workerId: 'w1', roundId: 'r1', exchanges, personaCount: ROSTER.length, plane })
  return { counters, leads, fold }
}

describe('(b) role-partitioned status_split demotion', () => {
  it('a designed admin-2xx / member-403 split stays a raw delta fact and posts no lead', () => {
    const h = ledger()
    const delta = h.fold([
      ex('adminA', 'GET', '/api/admin/users', 200),
      ex('memberA', 'GET', '/api/admin/users', 403),
      ex('memberB', 'GET', '/api/admin/users', 403),
    ])
    assert.deepEqual(
      delta.facts.map(f => f.kind),
      ['status_split'],
    )
    assert.deepEqual(h.leads, [])
    assert.equal(h.counters['route_ledger.status_split_role_partitioned'], 1)
  })

  it('a same-role cross-tenant split, an anonymous 2xx, and a 404 split still post leads', () => {
    const h = ledger()
    h.fold([ex('memberA', 'GET', '/api/items/1', 200), ex('memberB', 'GET', '/api/items/1', 403)])
    h.fold([ex('adminA', 'GET', '/api/report', 200), ex('anonymous', 'GET', '/api/report', 401)])
    h.fold([ex('adminA', 'GET', '/api/files/1', 200), ex('memberA', 'GET', '/api/files/1', 404)])
    assert.deepEqual(
      h.leads.map(l => `${l.kind} ${l.method} ${l.pathTemplate}`),
      [
        'status_split GET /api/items/:id',
        'status_split GET /api/report',
        'status_split GET /api/files/:id',
      ],
    )
    assert.equal(h.counters['route_ledger.status_split_role_partitioned'], undefined)
  })

  it('a later same-role sighting that breaks a held role partition posts the lead in any arrival order', () => {
    const path = '/api/projects/1'
    const orders = [
      [
        [ex('adminA', 'GET', path, 200), ex('memberA', 'GET', path, 403)],
        [ex('memberB', 'GET', path, 200)],
      ],
      [
        [ex('memberB', 'GET', path, 200), ex('memberA', 'GET', path, 403)],
        [ex('adminA', 'GET', path, 200)],
      ],
      [
        [
          ex('adminA', 'GET', path, 200),
          ex('memberA', 'GET', path, 403),
          ex('memberB', 'GET', path, 200),
        ],
      ],
    ]
    for (const folds of orders) {
      const h = ledger()
      for (const exchanges of folds) h.fold(exchanges)
      assert.deepEqual(
        h.leads.map(l => `${l.kind} ${l.method} ${l.pathTemplate}`),
        ['status_split GET /api/projects/:id'],
      )
    }
  })
})

describe('(c) live doctrine cues', () => {
  const runtime = (repo: boolean): WorkerPromptRuntime => ({
    allowedOrigins: [TARGET],
    personas: [],
    repo: (repo ? {} : undefined) as WorkerPromptRuntime['repo'],
    kernel: { listOracles: () => [] },
    telemetry: { recordCounter: () => {} },
  })

  it('no opening tail or static head carries a strata / redirect-sink hunting hint (DJ-BL5 prompt diet)', () => {
    for (const kind of ['root', 'child_audit', 'child_verify'] as const) {
      for (const text of [
        SESSION_OPENING_TAIL[kind],
        buildWorkerSystemPrompt(runtime(true), TARGET, kind),
      ]) {
        assert.ok(!text.includes('kovo.users.all.map(u => u.fetch(url))'), kind)
        assert.doesNotMatch(text, /redirect \/ returnTo \/ next sinks/, kind)
        assert.ok(!text.includes('kovo.matrix'), kind)
      }
    }
  })

  it('cues the unscoped-twin grep only when a source checkout is mounted', () => {
    const twin = /rg \/repos for its unscoped twins/
    assert.match(buildWorkerSystemPrompt(runtime(true), TARGET, 'root'), twin)
    assert.doesNotMatch(buildWorkerSystemPrompt(runtime(false), TARGET, 'root'), twin)
  })
})
