/**
 * Track d advisory entrypoint -> guard -> handler input key -> sink index (hermetic, <5s):
 * - TS / JS (Express middleware chains, GraphQL resolver maps) through the TS parser, and Python / Go / PHP through the
 *   run's real polyglot IR (`createPolyglotSyntaxIndex` + the grammar worker), emit `file:line` entrypoint, id and
 *   import-resolved sink rows;
 * - an entrypoint missing a chain entry its same-file siblings carry is flagged `unguardedAmongGuarded`;
 * - policy-model guards / unguarded-sibling leads project into `guard` / `unguarded_sibling` rows (+ `role_write`), and
 *   their `(file, enclosingSymbol)` handlers no syntax row names are promoted into the reach walk (`policy_handler`);
 * - top-level exports named exactly by an RFC 9110 method are `rfc9110_export` entrypoints; other exports are not;
 * - output is deterministic and clipped at the registered byte ceiling with a `truncated` trailer row;
 * - sinks are structurally external calls (`external_import` / `external_global`), never an API wordlist;
 * - transitive cross-file reachability lands on the entrypoint row (`reachableSinks`: `hops`, `via`, target
 *   `sinkKind` / `file` / `line`): controller -> service -> sink (TS imports, Python IR imports), a 3-hop chain through
 *   a cyclic helper pair terminating once, and a 5-hop chain (no hop cap; bytes + deadline bound the walk);
 * - the staged doc publishes onto the run-shared plane (and reports `false` when nothing was staged), and every
 *   published plane file is named in the host-written `/kovo-shared/README.md` workers read.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import * as whiteboxBudgets from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import type { PolicyModel } from '../src/server/discovery/audit/policy-model-types.ts'
import {
  buildEntrypointSinkIndex,
  ENTRYPOINT_SINK_INDEX_DOC,
  publishStagedEntrypointSinkIndex,
  writeEntrypointSinkIndex,
  type EntrypointSinkIndexInput,
} from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import * as sinkIndexModule from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import { createPolyglotSyntaxIndex } from '../src/server/discovery/syntax/index.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'

const dirs: string[] = []
after(async () => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  await closePolyglotParseClient()
})

const EXPRESS = [
  "import express from 'express'",
  "import { exec } from 'node:child_process'",
  "import jwt from 'jsonwebtoken'",
  'const router = express.Router()',
  "router.get('/api/projects/:projectId', requireAuth, getProject)",
  "router.delete('/api/projects/:projectId/members/:memberId', removeMember)",
  'function getProject(req, res) {',
  '  const { projectId } = req.params',
  '  res.json({ projectId })',
  '}',
  'function removeMember(req, res) {',
  '  const { projectId, memberId } = req.params',
  '  exec(`echo ${memberId}`)',
  '  res.end(projectId)',
  '}',
  "export const check = (token: string) => jwt.verify(token, 'k')",
  '',
].join('\n')

const GRAPHQL = [
  'export const resolvers = {',
  '  Mutation: {',
  '    updateProject: async (_parent, { projectId, input }) =>',
  '      fetch(`https://example.test/${projectId}`, { body: input }),',
  '  },',
  '}',
  '',
].join('\n')

const FLASK = [
  'from flask import Flask, request',
  'import subprocess',
  'app = Flask(__name__)',
  '',
  "@app.route('/api/orgs/<org_id>/export', methods=['POST'])",
  '@login_required',
  'def export_org(org_id):',
  "    project_id = request.json['project_id']",
  "    subprocess.run(['tar', project_id])",
  "    return ''",
  '',
  "@app.route('/api/orgs/<org_id>/export-public', methods=['POST'])",
  'def export_public(org_id):',
  "    subprocess.run(['tar', org_id])",
  "    return ''",
  '',
].join('\n')

const GIN = [
  'package handlers',
  '',
  'import (',
  '\t"net/http"',
  '\t"os/exec"',
  '',
  '\t"github.com/gin-gonic/gin"',
  ')',
  '',
  'func Register(r *gin.Engine) {',
  '\tr.GET("/api/projects/:projectId", AuthRequired(), GetProject)',
  '\tr.POST("/api/projects/:projectId/run", RunJob)',
  '}',
  '',
  'func RunJob(c *gin.Context) {',
  '\tid := c.Param("projectId")',
  '\texec.Command("sh", "-c", id).Run()',
  '\thttp.Get("http://example.test/" + id)',
  '}',
  '',
].join('\n')

const LARAVEL = [
  '<?php',
  'namespace App\\Http\\Controllers;',
  '',
  'class TeamController extends Controller',
  '{',
  '    public function hook(Request $request, $teamId)',
  '    {',
  "        $memberId = $request->input('member_id');",
  "        shell_exec('ping ' . $memberId);",
  "        return file_get_contents($request->input('callback_url'));",
  '    }',
  '}',
  '',
].join('\n')

type Row = Record<string, unknown> & { kind: string; at: string; symbol: string }

function lowered(files: Record<string, string>): EntrypointSinkIndexInput['syntaxFiles'] {
  const host = createPolyglotSyntaxIndex(
    createPolyglotLowerFn({ deadlineAtMs: Date.now() + 4_000 }),
  )
  try {
    for (const [rel, text] of Object.entries(files))
      host.syntaxOf({ rel, realpath: `/r/${rel}`, text })
    return host.parsedFiles()
  } finally {
    host.dispose()
  }
}

function build(over: Partial<EntrypointSinkIndexInput> = {}): { rows: Row[]; text: string } {
  const index = buildEntrypointSinkIndex({
    files: [
      { rel: 'src/routes.ts', ext: '.ts', text: EXPRESS },
      { rel: 'src/graphql/resolvers.ts', ext: '.ts', text: GRAPHQL },
      { rel: 'README.md', ext: '.md', text: '# not source' },
    ],
    syntaxFiles: [],
    policy: null,
    maxBytes: whiteboxBudgets.ENTRYPOINT_SINK_INDEX_MAX_BYTES,
    shouldStop: () => false,
    ...over,
  })
  const rows = index.text
    .trim()
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as Row)
  return { rows, text: index.text }
}
const find = (rows: Row[], kind: string, symbol: string): Row | undefined =>
  rows.find(r => r.kind === kind && r.symbol === symbol)

describe('surface entrypoint sink index', () => {
  test('Express: entrypoint chain, unguarded sibling, handler input keys and import-resolved sinks', () => {
    const { rows } = build()
    const guarded = find(rows, 'entrypoint', 'getProject')
    assert.deepEqual(guarded?.at, 'src/routes.ts:5')
    assert.deepEqual(guarded?.chain, ['requireAuth'])
    assert.equal(guarded?.unguardedAmongGuarded, false)
    const bare = find(rows, 'entrypoint', 'removeMember')
    assert.equal(bare?.at, 'src/routes.ts:6')
    assert.equal(bare?.hint, 'delete /api/projects/:projectId/members/:memberId')
    assert.deepEqual(bare?.siblingOnlyChain, ['requireAuth'])
    assert.equal(bare?.unguardedAmongGuarded, true, 'unguarded handler beside a guarded sibling')
    assert.deepEqual(bare?.inputKeys, ['memberId', 'projectId'])
    assert.equal(bare?.handlerAt, 'src/routes.ts:11')
    const exec = find(rows, 'sink', 'removeMember')
    assert.deepEqual(
      [exec?.at, exec?.sinkKind, exec?.callee],
      ['src/routes.ts:13', 'external_import', 'child_process.exec'],
    )
    const jwt = find(rows, 'sink', 'check')
    assert.deepEqual([jwt?.sinkKind, jwt?.callee], ['external_import', 'jsonwebtoken.verify'])
  })

  test('GraphQL resolver map: root-type member entrypoint with destructured formal keys + fetch sink', () => {
    const { rows } = build()
    const ep = find(rows, 'entrypoint', 'Mutation.updateProject')
    assert.equal(ep?.at, 'src/graphql/resolvers.ts:3')
    assert.equal(ep?.hint, 'graphql Mutation.updateProject')
    assert.deepEqual(ep?.inputKeys, ['input', 'projectId'], 'destructured formal keys')
    assert.equal(find(rows, 'sink', 'Mutation.updateProject')?.sinkKind, 'external_global')
  })

  test('polyglot IR (Python / Go / PHP): entrypoints, input keys and sinks from the run index', () => {
    const syntaxFiles = lowered({
      'app/views.py': FLASK,
      'handlers/routes.go': GIN,
      'app/Http/Controllers/TeamController.php': LARAVEL,
    })
    assert.equal(syntaxFiles.length, 3, 'every fixture lowered through the grammar worker')
    const { rows } = build({ files: [], syntaxFiles })
    const flask = find(rows, 'entrypoint', 'export_org')
    assert.equal(flask?.at, 'app/views.py:5')
    assert.equal(flask?.hint, 'app.route /api/orgs/<org_id>/export')
    const bare = find(rows, 'entrypoint', 'export_public')
    assert.deepEqual(bare?.siblingOnlyChain, ['login_required'])
    assert.equal(bare?.unguardedAmongGuarded, true)
    assert.deepEqual(
      flask?.inputKeys,
      [],
      'a module global (`request`) is never a formal parameter',
    )
    assert.equal(flask?.handlerAt, 'app/views.py:7')
    assert.equal(find(rows, 'sink', 'export_org')?.callee, 'subprocess.run')
    const gin = find(rows, 'entrypoint', 'RunJob')
    assert.equal(gin?.at, 'handlers/routes.go:12')
    assert.deepEqual(gin?.siblingOnlyChain, ['AuthRequired'])
    assert.equal(gin?.unguardedAmongGuarded, true)
    assert.deepEqual(find(rows, 'entrypoint', 'GetProject')?.chain, ['AuthRequired'])
    assert.deepEqual(gin?.inputKeys, ['projectId'])
    const goSinks = rows.filter(r => r.kind === 'sink' && r.symbol === 'RunJob')
    assert.deepEqual(goSinks.map(r => r.callee).sort(), [
      'exec.Command',
      'exec.Command.Run',
      'http.Get',
    ])
    assert.ok(goSinks.every(r => r.sinkKind === 'external_import'))
    const php = rows.filter(r => r.kind === 'sink' && r.symbol === 'TeamController.hook')
    assert.deepEqual(php.map(r => r.callee).sort(), ['file_get_contents', 'shell_exec'])
  })

  test('policy-model guards and unguarded-sibling leads project into rows', () => {
    const lead = {
      id: 'l1',
      language: 'typescript',
      resource: 'members',
      file: 'src/routes.ts',
      line: 11,
    }
    const policy = {
      rules: [
        {
          ...{ role: 'maintainer', action: 'read', objectType: 'project', scope: 'tenant' },
          ...{
            guardKind: 'middleware',
            file: 'src/routes.ts',
            line: 7,
            enclosingSymbol: 'getProject',
          },
          language: 'typescript',
        },
      ],
      missingGuardLeads: [
        {
          ...lead,
          ...{
            enclosingSymbol: 'removeMember',
            operationHint: 'DELETE members',
            requiredRoles: [],
          },
          ...{
            guardedSiblings: ['getProject'],
            confidence: 'high',
            reason: 'role_defining_mutation',
          },
          rolePremise: {} as never,
        },
      ],
    } as Pick<PolicyModel, 'rules' | 'missingGuardLeads'>
    const { rows } = build({ policy })
    assert.deepEqual(find(rows, 'entrypoint', 'getProject')?.policyGuards, ['middleware'])
    assert.equal(find(rows, 'guard', 'getProject')?.at, 'src/routes.ts:7')
    const unguarded = find(rows, 'unguarded_sibling', 'removeMember')
    assert.deepEqual(unguarded?.guardedSiblings, ['getProject'])
    const role = rows.find(r => r.kind === 'sink' && r.sinkKind === 'role_write')
    assert.equal(role?.at, 'src/routes.ts:11')
  })

  test('policy handlers no syntax row names are promoted into the reach walk (counted)', () => {
    const controller = [
      "import { exec } from 'node:child_process'",
      'export class ReportController {',
      '  run(req) {',
      '    assertMember(req.user)',
      '    return spawnJob(req.params.reportId)',
      '  }',
      '  purge(req) {',
      '    return spawnJob(req.params.reportId)',
      '  }',
      '}',
      'function spawnJob(id) { return exec(`job ${id}`) }',
      '',
    ].join('\n')
    const anchor = { file: 'src/reports.ts', language: 'typescript' } as const
    const policy = {
      rules: [
        {
          ...{ role: 'member', action: 'read', objectType: 'report', scope: 'tenant' },
          ...{
            ...anchor,
            guardKind: 'inline_check',
            line: 4,
            enclosingSymbol: 'ReportController.run',
          },
        },
        // The extractor's module-level fallback names no handler: never promoted.
        {
          ...{ role: 'member', action: 'read', objectType: 'report', scope: 'tenant' },
          ...{ ...anchor, guardKind: 'middleware', line: 1, enclosingSymbol: '(module)' },
        },
      ],
      missingGuardLeads: [
        {
          ...{ ...anchor, id: 'l1', resource: 'reports', line: 8, enclosingSymbol: 'purge' },
          ...{ operationHint: 'DELETE reports', requiredRoles: [], guardedSiblings: ['run'] },
          ...{ confidence: 'high', reason: 'sibling_guard_divergence', rolePremise: {} as never },
        },
      ],
    } as unknown as Pick<PolicyModel, 'rules' | 'missingGuardLeads'>
    const files = [{ rel: 'src/reports.ts', ext: '.ts', text: controller }]
    const index = buildEntrypointSinkIndex({
      files,
      syntaxFiles: [],
      policy,
      maxBytes: whiteboxBudgets.ENTRYPOINT_SINK_INDEX_MAX_BYTES,
      shouldStop: () => false,
    })
    assert.equal(index.counts['surface.entrypoint_sink_index.policy_promoted'], 2)
    const rows = index.text
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as Row)
    const entries = rows.filter(r => r.kind === 'entrypoint')
    assert.deepEqual(
      entries.map(r => [r.symbol, r.origin, r.at, r.hint]),
      [
        [
          'ReportController.run',
          'policy_handler',
          'src/reports.ts:4',
          'policy ReportController.run',
        ],
        ['purge', 'policy_handler', 'src/reports.ts:8', 'policy purge'],
      ],
    )
    const exec = {
      sinkKind: 'external_import',
      callee: 'child_process.exec',
      file: 'src/reports.ts',
      line: 11,
    }
    for (const symbol of ['ReportController.run', 'purge'])
      assert.deepEqual(reachOf(rows, symbol), [
        { hops: 2, via: ['src/reports.ts#spawnJob'], ...exec },
      ])
    const run = find(rows, 'entrypoint', 'ReportController.run')
    assert.deepEqual([run?.policyGuards, run?.authGuardObserved], [['inline_check'], 'guarded'])
    const purge = find(rows, 'entrypoint', 'purge')
    assert.equal(
      purge?.authGuardObserved,
      'unknown',
      'an unobserved registration is never unguarded',
    )
    assert.equal(index.counts.unguardedInScope, 0)
    // A degraded policy model promotes nothing.
    const degraded = buildEntrypointSinkIndex({
      files,
      syntaxFiles: [],
      policy: null,
      maxBytes: whiteboxBudgets.ENTRYPOINT_SINK_INDEX_MAX_BYTES,
      shouldStop: () => false,
    })
    assert.equal(degraded.counts['surface.entrypoint_sink_index.policy_promoted'], 0)
    assert.equal(degraded.counts.entrypoint, 0)
    // Handlers a registration already names are not promoted twice (the Express fixture's leads).
    assert.equal(build().rows.filter(r => r.origin === 'policy_handler').length, 0)
  })

  test('RFC 9110 verb exports are entrypoints; other exported helpers are not', () => {
    const route = [
      "import { exec } from 'node:child_process'",
      'export async function GET(req: Request) {',
      '  return Response.json(await load(new URL(req.url).searchParams.get("projectId")))',
      '}',
      'export const POST = async (req: Request) => exec(String(await req.text()))',
      'export function formatUser(u) { return String(u) }',
      'export const helper = () => 1',
      'export const Get = () => 1',
      'export function DELETE(): Response',
      'function PUT() { return 1 }',
      'export const PATCH = makeHandler()',
      'export default function HEAD() { return 1 }',
      'async function load(id) { return exec(`load ${id}`) }',
      '',
    ].join('\n')
    const { rows } = build({
      files: [{ rel: 'app/api/projects/route.ts', ext: '.ts', text: route }],
    })
    const entries = rows.filter(r => r.kind === 'entrypoint')
    assert.deepEqual(
      entries.map(r => [r.symbol, r.origin, r.at, r.hint, r.chain]),
      [
        ['GET', 'rfc9110_export', 'app/api/projects/route.ts:2', 'export GET', []],
        ['POST', 'rfc9110_export', 'app/api/projects/route.ts:5', 'export POST', []],
      ],
      'only exact RFC 9110 verbs with a body; no generic exported-callable sniffing',
    )
    const reach = reachOf(rows, 'GET').map(r => [r.hops, r.via, r.callee, r.line])
    assert.deepEqual(reach, [[2, ['app/api/projects/route.ts#load'], 'child_process.exec', 13]])
    const own = rows.filter(r => r.kind === 'sink' && r.symbol === 'POST').map(r => r.callee)
    assert.ok(own.includes('child_process.exec'), 'own-call sinks stay hop-1 sink rows')
  })

  test('deterministic order, byte-ceiling truncation trailer and deadline skips are counted', () => {
    const a = build().text
    assert.equal(build().text, a, 'byte-identical across builds')
    const clipped = buildEntrypointSinkIndex({
      files: [{ rel: 'src/routes.ts', ext: '.ts', text: EXPRESS }],
      syntaxFiles: [],
      policy: null,
      maxBytes: 300,
      shouldStop: () => false,
    })
    const last = JSON.parse(clipped.text.trim().split('\n').at(-1) ?? '{}') as Row
    assert.equal(last.kind, 'truncated')
    assert.equal(last.budgetId, 'ENTRYPOINT_SINK_INDEX_MAX_BYTES')
    // R3: the trailer's budgetId resolves to a registered `core/budgets/` ceiling, not a module-local constant.
    const registered = (whiteboxBudgets as Record<string, unknown>)[String(last.budgetId)]
    assert.equal(registered, 4 * 1024 * 1024, 'budgetId names a registered core/budgets ceiling')
    assert.equal(
      String(last.budgetId) in sinkIndexModule,
      false,
      'no module-local duplicate of the ceiling',
    )
    assert.ok(Number(clipped.counts.droppedRows) > 0)
    const stopped = build({ shouldStop: () => true })
    assert.equal(stopped.rows.length, 0)
    const counts = buildEntrypointSinkIndex({
      files: [{ rel: 'a.ts', ext: '.ts', text: EXPRESS }],
      syntaxFiles: [],
      policy: null,
      maxBytes: whiteboxBudgets.ENTRYPOINT_SINK_INDEX_MAX_BYTES,
      shouldStop: () => true,
    }).counts
    assert.equal(counts.filesSkipped, 1)
  })

  test('the staged doc publishes onto the run-shared plane; nothing staged reports false', () => {
    const runDir = mkdtempSync(join(tmpdir(), 'kovo-esi-run-'))
    const planeDir = mkdtempSync(join(tmpdir(), 'kovo-esi-plane-'))
    dirs.push(runDir, planeDir)
    assert.equal(publishStagedEntrypointSinkIndex(runDir, planeDir), false)
    const index = buildEntrypointSinkIndex({
      files: [{ rel: 'src/routes.ts', ext: '.ts', text: EXPRESS }],
      syntaxFiles: [],
      policy: null,
      maxBytes: whiteboxBudgets.ENTRYPOINT_SINK_INDEX_MAX_BYTES,
      shouldStop: () => false,
    })
    writeEntrypointSinkIndex(index, runDir)
    assert.equal(publishStagedEntrypointSinkIndex(runDir, planeDir), true)
    assert.equal(readFileSync(join(planeDir, ENTRYPOINT_SINK_INDEX_DOC), 'utf8'), index.text)
    // The README points at the Turn-0 repo-map.json; the staged index stays a disk-only plane file.
    assert.deepEqual(readdirSync(planeDir), [ENTRYPOINT_SINK_INDEX_DOC])
    assert.equal(renderSharedPlaneReadme().includes(ENTRYPOINT_SINK_INDEX_DOC), false)
  })
})

const ROUTES_MULTIHOP = [
  "import express from 'express'",
  "import userService from './services/user-service'",
  "import { syncAll } from './services/sync'",
  "import { deep1 } from './services/deep'",
  'const router = express.Router()',
  "router.post('/api/reports/:reportId/export', exportHandler)",
  "router.post('/api/sync', (req, res) => syncAll(req.body.orgId))",
  "router.post('/api/deep', deepHandler)",
  'function exportHandler(req, res) {',
  '  res.json(userService.exportReport(req.params.reportId))',
  '}',
  'function deepHandler(req, res) {',
  '  deep1(req.body)',
  '}',
  '',
].join('\n')
const USER_SERVICE = [
  "import { exec } from 'node:child_process'",
  'export function exportReport(id: string) {',
  '  return exec(`report ${id}`)',
  '}',
  'export default { exportReport }',
  '',
].join('\n')
const SYNC = [
  'export function syncAll(orgId: string) {',
  '  pageB(orgId)',
  '  return pageA(orgId)',
  '}',
  'function pageA(orgId: string) {',
  '  pageB(orgId)',
  '  return fetch(`https://example.test/${orgId}`)',
  '}',
  'function pageB(orgId: string) {',
  '  return pageA(orgId)',
  '}',
  '',
].join('\n')
const DEEP = [
  "import fs from 'node:fs'",
  'export function deep1(b) { return deep2(b) }',
  'function deep2(b) { return deep3(b) }',
  'function deep3(b) { return deep4(b) }',
  "function deep4(b) { fs.writeFileSync('/tmp/x', b) }",
  '',
].join('\n')
const multihopFiles = [
  { rel: 'src/routes.ts', ext: '.ts', text: ROUTES_MULTIHOP },
  { rel: 'src/services/user-service.ts', ext: '.ts', text: USER_SERVICE },
  { rel: 'src/services/sync.ts', ext: '.ts', text: SYNC },
  { rel: 'src/services/deep.ts', ext: '.ts', text: DEEP },
]
type Reach = {
  hops: number
  via: string[]
  sinkKind: string
  callee: string
  file: string
  line: number
}
const reachOf = (rows: Row[], symbol: string): Reach[] =>
  (find(rows, 'entrypoint', symbol)?.reachableSinks as Reach[] | undefined) ?? []

describe('surface entrypoint sink index: transitive cross-file reachability', () => {
  test('controller -> imported service -> exec surfaces with hops 2 and the via chain', () => {
    const { rows } = build({ files: multihopFiles })
    assert.deepEqual(reachOf(rows, 'exportHandler'), [
      {
        hops: 2,
        via: ['src/services/user-service.ts#exportReport'],
        sinkKind: 'external_import',
        callee: 'child_process.exec',
        file: 'src/services/user-service.ts',
        line: 3,
      },
    ])
    // The single-hop sink row of the service itself stays intact.
    const exec = find(rows, 'sink', 'exportReport')
    assert.deepEqual(
      [exec?.at, exec?.sinkKind],
      ['src/services/user-service.ts:3', 'external_import'],
    )
  })

  test('a 3-hop chain through a cyclic helper pair surfaces once and terminates', () => {
    const { rows } = build({ files: multihopFiles })
    const reach = reachOf(rows, 'post /api/sync')
    assert.deepEqual(reach, [
      {
        hops: 3,
        via: ['src/services/sync.ts#syncAll', 'src/services/sync.ts#pageA'],
        sinkKind: 'external_global',
        callee: 'fetch',
        file: 'src/services/sync.ts',
        line: 7,
      },
    ])
    // pageA -> pageB -> pageA is a cycle: still exactly one row, no duplicates.
    assert.equal(
      rows.filter(r => r.kind === 'entrypoint' && r.symbol === 'post /api/sync').length,
      1,
    )
  })

  test('a 5-hop chain surfaces (no hop cap); single-hop rows and counts stay intact', () => {
    const index = buildEntrypointSinkIndex({
      files: multihopFiles,
      syntaxFiles: [],
      policy: null,
      maxBytes: whiteboxBudgets.ENTRYPOINT_SINK_INDEX_MAX_BYTES,
      shouldStop: () => false,
    })
    const rows = index.text
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as Row)
    const deep = reachOf(rows, 'deepHandler') // deepHandler -> deep1 -> deep2 -> deep3 -> deep4 -> sink
    assert.deepEqual(
      deep.map(r => [r.hops, r.via.length, r.callee, `${r.file}:${r.line}`]),
      [[5, 4, 'fs.writeFileSync', 'src/services/deep.ts:5']],
    )
    assert.equal(find(rows, 'sink', 'deep4')?.at, 'src/services/deep.ts:5')
    assert.equal(index.counts.reachableSinks, 3)
    assert.equal(index.counts.reachEntriesClipped, 0)
    assert.equal(index.counts.reachEntriesSkipped, 0)
    // Pre-existing fixtures: every entrypoint keeps its single-hop contract and gains an empty reach list.
    const legacy = build().rows.filter(r => r.kind === 'entrypoint')
    assert.ok(legacy.length > 0)
    for (const r of legacy) {
      assert.deepEqual(r.reachableSinks, [])
      assert.deepEqual(
        Object.keys(r).sort(),
        [
          'at',
          'authGuardObserved',
          'chain',
          'handlerAt',
          'hint',
          'inputKeys',
          'kind',
          'origin',
          'policyGuards',
          'reachableSinks',
          'siblingOnlyChain',
          'symbol',
        ]
          .concat('unguardedAmongGuarded')
          .sort(),
      )
    }
  })

  test('polyglot IR: a Flask view reaching subprocess through an imported module is 2 hops', () => {
    const syntaxFiles = lowered({
      'app/views.py': [
        'from flask import Flask',
        'from app import services',
        'app = Flask(__name__)',
        '',
        "@app.route('/api/orgs/<org_id>/export', methods=['POST'])",
        'def export_org(org_id):',
        '    return services.export_org_data(org_id)',
        '',
      ].join('\n'),
      'app/services.py': [
        'import subprocess',
        '',
        'def export_org_data(org_id):',
        "    subprocess.run(['tar', org_id])",
        '',
      ].join('\n'),
    })
    const { rows } = build({ files: [], syntaxFiles })
    const reach = reachOf(rows, 'export_org')
    assert.deepEqual(
      reach.map(r => [r.hops, r.via, r.sinkKind, `${r.file}:${r.line}`]),
      [[2, ['app/services.py#export_org_data'], 'external_import', 'app/services.py:4']],
    )
  })
})
