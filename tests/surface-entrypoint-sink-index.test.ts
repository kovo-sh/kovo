/**
 * Track d advisory entrypoint -> guard -> id-reference -> sink index (hermetic, <5s):
 * - TS / JS (Express middleware chains, GraphQL resolver maps) through the TS parser, and Python / Go / PHP through the
 *   run's real polyglot IR (`createPolyglotSyntaxIndex` + the grammar worker), emit `file:line` entrypoint, id and
 *   import-resolved sink rows;
 * - an entrypoint missing a chain entry its same-file siblings carry is flagged `unguardedAmongGuarded`;
 * - policy-model guards / unguarded-sibling leads project into `guard` / `unguarded_sibling` rows (+ `role_write`);
 * - output is deterministic and clipped at the registered byte ceiling with a `truncated` trailer row;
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
  test('Express: entrypoint chain, unguarded sibling, multi-id refs and import-resolved sinks', () => {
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
    assert.deepEqual(find(rows, 'id_refs', 'removeMember')?.names, ['memberId', 'projectId'])
    const exec = find(rows, 'sink', 'removeMember')
    assert.deepEqual(
      [exec?.at, exec?.sinkKind, exec?.callee],
      ['src/routes.ts:13', 'process_exec', 'child_process.exec'],
    )
    const jwt = find(rows, 'sink', 'check')
    assert.deepEqual([jwt?.sinkKind, jwt?.callee], ['auth_verify', 'jsonwebtoken.verify'])
  })

  test('GraphQL resolver map: root-type member entrypoint with destructured id args + fetch sink', () => {
    const { rows } = build()
    const ep = find(rows, 'entrypoint', 'Mutation.updateProject')
    assert.equal(ep?.at, 'src/graphql/resolvers.ts:3')
    assert.equal(ep?.hint, 'graphql Mutation.updateProject')
    assert.deepEqual(find(rows, 'id_refs', 'Mutation.updateProject')?.names, ['projectId'])
    assert.equal(find(rows, 'sink', 'Mutation.updateProject')?.sinkKind, 'outbound_fetch')
  })

  test('polyglot IR (Python / Go / PHP): entrypoints, id refs and sinks from the run index', () => {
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
    assert.deepEqual(find(rows, 'id_refs', 'export_org')?.names, ['org_id', 'project_id'])
    assert.equal(find(rows, 'sink', 'export_org')?.callee, 'subprocess.run')
    const gin = find(rows, 'entrypoint', 'RunJob')
    assert.equal(gin?.at, 'handlers/routes.go:12')
    assert.deepEqual(gin?.siblingOnlyChain, ['AuthRequired'])
    assert.equal(gin?.unguardedAmongGuarded, true)
    assert.deepEqual(find(rows, 'entrypoint', 'GetProject')?.chain, ['AuthRequired'])
    assert.deepEqual(find(rows, 'id_refs', 'RunJob')?.names, ['projectId'])
    const goSinks = rows.filter(r => r.kind === 'sink' && r.symbol === 'RunJob')
    assert.deepEqual(goSinks.map(r => r.sinkKind).sort(), ['outbound_fetch', 'process_exec'])
    const php = rows.filter(r => r.kind === 'sink' && r.symbol === 'TeamController.hook')
    assert.deepEqual(php.map(r => r.callee).sort(), ['file_get_contents', 'shell_exec'])
    const phpIds = find(rows, 'id_refs', 'TeamController.hook')?.names as string[]
    assert.ok(phpIds.includes('member_id'), JSON.stringify(phpIds))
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
    const readme = renderSharedPlaneReadme()
    for (const file of readdirSync(planeDir))
      assert.ok(readme.includes(`## ${file}`), `${file} not in README`)
  })
})
