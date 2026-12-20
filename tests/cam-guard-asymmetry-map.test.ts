/**
 * Turn-0 `$0` sibling-guard asymmetry map (`/kovo-shared/ast-guard-asymmetry.txt`), hermetic (<5s), driven end to end
 * through the REAL producer (`buildEntrypointSinkIndex` over a TS Express router and a Python module lowered by the
 * real polyglot grammar worker) and the real plane publication (`createSeamSandbox` -> `publishGuardAsymmetryMap`):
 * - a router / module with 2 policy-guarded handlers and 1 unguarded sibling emits the sibling paired with the guarded
 *   sibling's `--guard-anchor file:line` (TS and Python);
 * - uniformly guarded / uniformly unguarded controllers and a degraded policy model produce no doc (zero noise);
 * - an unguarded sibling whose chain carries an entry no guarded sibling has (possible unresolved guard) is withheld;
 * - purely structural: renaming the unguarded route to an opaque `/x9q7z` changes nothing but that route text;
 * - the Root orientation card points at the doc with counts only (never its rows).
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  AST_GUARD_ASYMMETRY_MAX_BYTES,
  ENTRYPOINT_SINK_INDEX_MAX_BYTES,
} from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import {
  AST_GUARD_ASYMMETRY_DOC,
  publishGuardAsymmetryMap,
} from '../src/server/discovery/audit/cam-guard-asymmetry-map.ts'
import type { PolicyModel } from '../src/server/discovery/audit/policy-model-types.ts'
import {
  buildEntrypointSinkIndex,
  ENTRYPOINT_SINK_INDEX_DOC,
  type EntrypointSinkIndexInput,
  writeEntrypointSinkIndex,
} from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import { createPolyglotSyntaxIndex } from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { buildRootOrientationCard } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'

const dirs: string[] = []
const tempDir = (): string => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-asym-')))
  dirs.push(d)
  return d
}
after(async () => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  await closePolyglotParseClient()
})

const purgeRoute = '/api/projects/:projectId/purge'
const expressRouter = (route: string): string =>
  [
    "import express from 'express'",
    'const router = express.Router()',
    "router.get('/api/projects/:projectId/settings', requireRole, readSettings)",
    "router.put('/api/projects/:projectId/settings', requireRole, writeSettings)",
    `router.delete('${route}', purgeProject)`,
    'function readSettings(req, res) { res.json({}) }',
    'function writeSettings(req, res) { res.json({}) }',
    'function purgeProject(req, res) { res.end() }',
    '',
  ].join('\n')

const FLASK = [
  'from flask import Flask',
  'app = Flask(__name__)',
  '',
  "@app.route('/api/orgs/<org_id>/billing', methods=['GET'])",
  '@role_required',
  'def read_billing(org_id):',
  "    return ''",
  '',
  "@app.route('/api/orgs/<org_id>/billing', methods=['POST'])",
  '@role_required',
  'def write_billing(org_id):',
  "    return ''",
  '',
  "@app.route('/api/orgs/<org_id>/transfer', methods=['POST'])",
  'def transfer_org(org_id):',
  "    return ''",
  '',
].join('\n')

type Rule = PolicyModel['rules'][number]
const rule = (file: string, line: number, enclosingSymbol: string, role: string): Rule => ({
  role,
  action: 'update',
  objectType: 'project',
  scope: 'tenant',
  guardKind: 'middleware',
  file,
  line,
  enclosingSymbol,
  language: file.endsWith('.py') ? 'python' : 'typescript',
})
const policyOf = (rules: Rule[]): EntrypointSinkIndexInput['policy'] => ({
  rules,
  missingGuardLeads: [],
})

function indexText(over: Partial<EntrypointSinkIndexInput>): string {
  return buildEntrypointSinkIndex({
    files: [],
    syntaxFiles: [],
    policy: null,
    maxBytes: ENTRYPOINT_SINK_INDEX_MAX_BYTES,
    shouldStop: () => false,
    ...over,
  }).text
}

/** Publish `text` as the plane's entrypoint index and project it; the doc is `null` when none was written. */
function publish(text: string) {
  const plane = tempDir()
  writeFileSync(join(plane, ENTRYPOINT_SINK_INDEX_DOC), text)
  const out = publishGuardAsymmetryMap(plane)
  const doc = join(plane, AST_GUARD_ASYMMETRY_DOC)
  return { out, doc: existsSync(doc) ? readFileSync(doc, 'utf8') : null, plane }
}

const expressIndex = (route = purgeRoute, rules?: Rule[]): string =>
  indexText({
    files: [{ rel: 'src/routes.ts', ext: '.ts', text: expressRouter(route) }],
    policy: policyOf(
      rules ?? [
        rule('src/routes.ts', 3, 'readSettings', 'maintainer'),
        rule('src/routes.ts', 4, 'writeSettings', 'maintainer'),
      ],
    ),
  })

describe('cam guard asymmetry map', () => {
  test('TS Express: the unguarded sibling is paired with the guarded sibling anchor', () => {
    const { out, doc } = publish(expressIndex())
    assert.deepEqual(out, {
      kind: 'published',
      controllers: 1,
      unguardedSiblings: 1,
      omittedControllers: 0,
    })
    assert.ok(doc !== null, 'doc published')
    assert.ok(doc.includes('## src/routes.ts (2 guarded / 1 unguarded)'), doc ?? '')
    assert.ok(doc.includes('--guard-anchor src/routes.ts:3'), doc)
    assert.ok(doc.includes('--guard-anchor src/routes.ts:4'), doc)
    const unguarded = doc.split('\n').filter(l => l.trimStart().startsWith('unguarded'))
    assert.deepEqual(unguarded, [
      `  unguarded delete ${purgeRoute}  handler src/routes.ts:5  chain=-` +
        '  sibling --guard-anchor src/routes.ts:3 --guard-scope sibling',
    ])
  })

  test('polyglot (Python via the real grammar worker): unguarded sibling + guard anchor', () => {
    const host = createPolyglotSyntaxIndex(
      createPolyglotLowerFn({ deadlineAtMs: Date.now() + 4_000 }),
    )
    let syntaxFiles: EntrypointSinkIndexInput['syntaxFiles']
    try {
      host.syntaxOf({ rel: 'app/views.py', realpath: '/r/app/views.py', text: FLASK })
      syntaxFiles = host.parsedFiles()
    } finally {
      host.dispose()
    }
    assert.equal(syntaxFiles.length, 1, 'the fixture lowered through the grammar worker')
    const { out, doc } = publish(
      indexText({
        syntaxFiles,
        policy: policyOf([
          rule('app/views.py', 5, 'read_billing', 'owner'),
          rule('app/views.py', 10, 'write_billing', 'owner'),
        ]),
      }),
    )
    assert.equal(out.kind, 'published', JSON.stringify(out))
    assert.ok(doc !== null, 'doc published')
    assert.ok(doc.includes('## app/views.py (2 guarded / 1 unguarded)'), doc ?? '')
    const unguarded = doc.split('\n').filter(l => l.trimStart().startsWith('unguarded'))
    assert.equal(unguarded.length, 1, doc)
    assert.ok(unguarded[0]!.includes('/api/orgs/<org_id>/transfer'), doc)
    assert.ok(unguarded[0]!.includes('sibling --guard-anchor app/views.py:5'), doc)
    assert.ok(doc.includes('roles=owner'), doc)
  })

  test('uniform controllers and a degraded policy model produce no doc (zero noise)', () => {
    const allGuarded = expressIndex(purgeRoute, [
      rule('src/routes.ts', 3, 'readSettings', 'maintainer'),
      rule('src/routes.ts', 4, 'writeSettings', 'maintainer'),
      rule('src/routes.ts', 5, 'purgeProject', 'maintainer'),
    ])
    const guarded = publish(allGuarded)
    assert.deepEqual([guarded.out, guarded.doc], [{ kind: 'no_asymmetry' }, null])
    const unguarded = publish(expressIndex(purgeRoute, []))
    assert.deepEqual([unguarded.out, unguarded.doc], [{ kind: 'no_asymmetry' }, null])
    const files = [{ rel: 'src/routes.ts', ext: '.ts', text: expressRouter(purgeRoute) }]
    const degraded = publish(indexText({ files, policy: null }))
    assert.deepEqual([degraded.out, degraded.doc], [{ kind: 'policy_degraded' }, null])
    const none = publishGuardAsymmetryMap(tempDir())
    assert.deepEqual(none, { kind: 'no_index' })
  })

  test('a sibling whose chain adds an entry no guarded sibling carries is withheld (fail closed)', () => {
    const route = "router.delete('/api/projects/:projectId/purge', purgeProject)"
    const text = expressRouter(purgeRoute).replace(
      route,
      "router.delete('/api/projects/:projectId/purge', ownGate, purgeProject)",
    )
    const index = indexText({
      files: [{ rel: 'src/routes.ts', ext: '.ts', text }],
      policy: policyOf([
        rule('src/routes.ts', 3, 'readSettings', 'maintainer'),
        rule('src/routes.ts', 4, 'writeSettings', 'maintainer'),
      ]),
    })
    assert.deepEqual(publish(index).out, { kind: 'no_asymmetry' })
  })

  test('purely structural: an opaque route name changes nothing but the route text', () => {
    const named = publish(expressIndex()).doc
    const opaque = publish(expressIndex('/x9q7z')).doc
    assert.ok(named !== null && opaque !== null)
    assert.equal(opaque, named.replace(purgeRoute, '/x9q7z'))
    assert.ok(opaque.includes('unguarded delete /x9q7z  handler src/routes.ts:5'), opaque)
  })

  test('the registered byte ceiling keeps whole groups and counts the omitted ones', () => {
    const files = Array.from({ length: 120 }, (_, n) => ({
      rel: `src/r${String(n).padStart(3, '0')}.ts`,
      ext: '.ts',
      text: expressRouter(purgeRoute),
    }))
    const rules = files.flatMap(f => [
      rule(f.rel, 3, 'readSettings', 'maintainer'),
      rule(f.rel, 4, 'writeSettings', 'maintainer'),
    ])
    const { out, doc } = publish(indexText({ files, policy: policyOf(rules) }))
    assert.equal(out.kind, 'published')
    assert.ok(out.kind === 'published' && out.controllers === 120 && out.omittedControllers > 0)
    assert.ok(doc !== null && Buffer.byteLength(doc, 'utf8') <= AST_GUARD_ASYMMETRY_MAX_BYTES)
    const kept = doc.split('\n').filter(l => l.startsWith('## ')).length
    assert.equal(kept + out.omittedControllers, 120)
    assert.ok(doc.trimEnd().endsWith(`rows: jq on ${ENTRYPOINT_SINK_INDEX_DOC}`), doc.slice(-200))
  })

  test('plane wiring: the sandbox publishes the map beside the staged index; card + README point at repo-map.json', async () => {
    const base = tempDir()
    const runScratchDir = resolveRunScratchRoot(join(base, 'data'), 'run_asym_0001', {})
    assert.ok(runScratchDir !== null)
    mkdirSync(runScratchDir, { recursive: true })
    writeEntrypointSinkIndex({ text: expressIndex(), counts: {} }, runScratchDir)
    const counts: Record<string, number> = {}
    const sandbox = createSeamSandbox({
      pool: { acquire: async () => ({ session: {}, release: async () => undefined }) as never },
      bump: (name, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta),
      seedSharedPlane: () => undefined,
      runScratchDir,
    })
    try {
      const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
      assert.equal(counts['workspace.ast_guard_asymmetry.published'], 1, JSON.stringify(counts))
      const doc = readFileSync(join(ws.shared.hostDir, AST_GUARD_ASYMMETRY_DOC), 'utf8')
      assert.ok(doc.includes('sibling --guard-anchor src/routes.ts:3'), doc)
      const card = buildRootOrientationCard({
        repoTree: '# Repository topology',
        planeHostDir: ws.shared.hostDir,
        observed: [],
        floorSummary: 'floor ok',
        repoMap: { kind: 'skipped', reason: 'no_workspace' },
        maxBytes: 8_000,
      })
      // The Root card and README point at the Turn-0 repo-map.json instead (the asymmetry doc stays disk-only).
      assert.equal(card.text.includes(AST_GUARD_ASYMMETRY_DOC), false, card.text)
      assert.equal(card.text.includes('## src/routes.ts'), false, 'rows stay on disk')
      assert.equal(renderSharedPlaneReadme().includes(AST_GUARD_ASYMMETRY_DOC), false)
      const black = buildRootOrientationCard({
        repoTree: null,
        planeHostDir: ws.shared.hostDir,
        observed: [],
        floorSummary: 'floor ok',
        repoMap: { kind: 'skipped', reason: 'no_workspace' },
        maxBytes: 8_000,
      })
      assert.ok(!black.text.includes(AST_GUARD_ASYMMETRY_DOC), 'black-box cards never render it')
    } finally {
      await sandbox.dispose()
    }
  })
})
