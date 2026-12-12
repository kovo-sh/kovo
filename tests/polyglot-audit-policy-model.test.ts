/**
 * C61 Wave 2d (hermetic, <5s): the policy model reads non-TS structure from the run-scoped, content-keyed polyglot IR
 * index. Pins: one lowering per file per run (a second extraction over the same index is all cache hits), `.kt`
 * sources count as `unparsed.unsupported_language` and yield nothing, a Laravel `Gate::define` callback past 600 chars
 * still resolves its ability's role, Python / Ruby docstring text never becomes a handler unit or a guard, and the IR
 * path reproduces the line grammar's rules on mainstream Go / Python / Ruby / Java / PHP handlers.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'

import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { createPolyglotSyntaxIndex } from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'

type Files = Readonly<Record<string, readonly string[]>>

const roots: string[] = []
const index = createPolyglotSyntaxIndex(
  createPolyglotLowerFn({ deadlineAtMs: Date.now() + 30_000 }),
)
after(async () => {
  index.dispose()
  await closePolyglotParseClient()
  await closeSharedUntrustedComputePool()
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c61-w2d-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

const viaIr = (root: string): PolicyModel =>
  extractPolicyModel({
    repoRoot: root,
    env: {},
    syntax: { kind: 'syntax_index', host: index, repoRoot: root },
  })
const ruleRows = (m: PolicyModel): string[] =>
  m.rules
    .map(
      r =>
        `${r.file}:${r.line} ${r.enclosingSymbol} ${r.role} ${r.action} ${r.guardKind} ${r.routeHint ?? '-'}`,
    )
    .sort()

const PARITY: Files = {
  'app/views/projects.py': [
    'from rest_framework.decorators import api_view',
    '',
    'class ProjectViewSet(ModelViewSet):',
    '    permission_classes = [IsOrgAdmin]',
    '',
    '    def destroy(self, request, pk=None):',
    '        if not request.user.is_superuser:',
    '            raise PermissionDenied()',
    '        return Response(status=204)',
    '',
    '    def list(self, request):',
    '        return Response([])',
  ],
  'app/controllers/teams_controller.rb': [
    'class TeamsController < ApplicationController',
    '  before_action :require_admin!, only: [:destroy]',
    '',
    '  def destroy',
    '    head :forbidden unless current_user.has_role?(:owner)',
    '    @team.destroy',
    '  end',
    '',
    '  def show',
    '    render json: @team',
    '  end',
    'end',
  ],
  'internal/handlers/plugins.go': [
    'package handlers',
    '',
    'func (h *PluginHandler) Delete(c *Context) response.Response {',
    '\tif !c.HasRole(models.ROLE_ADMIN) {',
    '\t\treturn response.Error(403, "Forbidden", nil)',
    '\t}',
    '\treturn response.Success("ok")',
    '}',
  ],
  'src/main/java/com/acme/web/ProjectController.java': [
    'package com.acme.web;',
    '@RestController',
    '@RequestMapping("/api/projects")',
    'public class ProjectController {',
    '    @DeleteMapping("/{id}")',
    '    @PreAuthorize("hasRole(\'ADMIN\')")',
    '    public void delete(@PathVariable Long id) {',
    '        service.delete(id);',
    '    }',
    '}',
  ],
  'app/Http/Controllers/WorkspaceController.php': [
    '<?php',
    'namespace App\\Http\\Controllers;',
    'class WorkspaceController extends Controller',
    '{',
    '    public function destroy(Request $request, Workspace $workspace)',
    '    {',
    "        $this->authorize('delete', $workspace);",
    '        return $workspace;',
    '    }',
    '}',
  ],
}

/** The retired line-grammar source's rules on `PARITY`, pinned when the `line_grammar` variant was deleted. */
const LINE_GRAMMAR_ROWS = [
  'app/Http/Controllers/WorkspaceController.php:7 destroy policy delete policy_authorize -',
  'app/controllers/teams_controller.rb:2 destroy admin manage role_call -',
  'app/controllers/teams_controller.rb:2 destroy admin require_admin! before_action -',
  'app/controllers/teams_controller.rb:5 destroy owner manage role_call -',
  'app/views/projects.py:4 destroy admin IsOrgAdmin permission_class -',
  'app/views/projects.py:4 destroy admin manage role_flag -',
  'app/views/projects.py:4 list admin IsOrgAdmin permission_class -',
  'app/views/projects.py:4 list admin manage role_flag -',
  'app/views/projects.py:7 destroy superadmin manage role_flag -',
  'internal/handlers/plugins.go:4 Delete admin manage role_call -',
  'src/main/java/com/acme/web/ProjectController.java:6 delete admin delete role_decorator DELETE /api/projects/{id}',
]

test('IR path reproduces the line grammar rules on mainstream polyglot handlers', () => {
  const root = repoOf(PARITY)
  const ir = viaIr(root)
  // Java stays on the line grammar until its JAX-RS body-guard contract is settled (policy-unit-parse.ts).
  assert.equal(ir.syntaxCoverage.parsed, 4, JSON.stringify(ir.syntaxCoverage))
  assert.equal(ir.syntaxCoverage.lineGrammar, 1)
  assert.deepEqual(ruleRows(ir), LINE_GRAMMAR_ROWS)
})

test('run-scoped IR index: each polyglot file lowers once per run, a second extraction is all cache hits', () => {
  const root = repoOf(PARITY)
  const before = index.stats()
  viaIr(root)
  const first = index.stats()
  assert.equal(
    first.misses - before.misses,
    4,
    'one lowering per IR-read polyglot file (helper expansion re-reads the memo)',
  )
  viaIr(root)
  const second = index.stats()
  assert.equal(second.misses, first.misses, 'no re-lowering of unchanged content')
  assert.equal(second.hits - first.hits, 4)
})

test('`.kt` sources are counted as unparsed.unsupported_language and never parsed with the Java grammar', () => {
  const KT = 'src/main/kotlin/com/acme/web/AdminController.kt'
  const root = repoOf({
    [KT]: [
      'package com.acme.web',
      '@RestController',
      '@RequestMapping("/api/admin")',
      'class AdminController(private val service: AdminService) {',
      '    @PreAuthorize("hasRole(\'ADMIN\')")',
      '    @DeleteMapping("/{id}")',
      '    fun delete(@PathVariable id: Long) = service.delete(id)',
      '}',
    ],
  })
  for (const m of [viaIr(root)]) {
    assert.equal(m.syntaxCoverage['unparsed.unsupported_language'], 1)
    assert.deepEqual(
      [...m.rules, ...m.rolePremises, ...m.missingGuardLeads, ...m.guardLevelLeads].map(
        x => x.file,
      ),
      [],
    )
  }
})

test('Laravel Gate::define callback longer than 600 chars still resolves the ability role', () => {
  const filler = Array.from(
    { length: 12 },
    (_, k) => `            $audit->note('gate step ${k} records context for review');`,
  )
  const root = repoOf({
    'app/Providers/AuthServiceProvider.php': [
      '<?php',
      'class AuthServiceProvider extends ServiceProvider',
      '{',
      '    public function boot(): void',
      '    {',
      "        Gate::define('purge-workspace', function (User $user) {",
      ...filler,
      "            return $user->membership->role === 'owner';",
      '        });',
      '    }',
      '}',
    ],
    'app/Http/Controllers/WorkspaceController.php': [
      '<?php',
      'class WorkspaceController extends Controller',
      '{',
      '    public function purge(Request $request, Workspace $workspace)',
      '    {',
      "        Gate::authorize('purge-workspace', $workspace);",
      '        return $workspace;',
      '    }',
      '}',
    ],
  })
  assert.ok(filler.join('\n').length > 600)
  for (const m of [viaIr(root)]) {
    const rule = m.rules.find(
      r => r.enclosingSymbol === 'purge' && r.guardKind === 'policy_authorize',
    )
    assert.equal(rule?.role, 'owner', JSON.stringify(ruleRows(m)))
  }
})

test('Python / Ruby docstrings never yield handler units or guards on the IR path', () => {
  const root = repoOf({
    'app/views/orgs.py': [
      'class OrgViewSet(ModelViewSet):',
      '    """Org endpoints.',
      '',
      '    def delete_org(self, request):',
      '        require_admin(request.user)',
      '    """',
      '',
      '    def retrieve(self, request, pk=None):',
      '        """Read one org.',
      '        require_owner(request.user)',
      '        """',
      '        return Response({})',
    ],
    'app/controllers/orgs_controller.rb': [
      'class OrgsController < ApplicationController',
      '  NOTES = """',
      '  def purge_everything',
      '    require_admin!',
      '  end',
      '  """',
      '',
      '  def show',
      '    render json: @org',
      '  end',
      'end',
    ],
  })
  const m = viaIr(root)
  assert.equal(m.syntaxCoverage.parsed, 2)
  assert.deepEqual(ruleRows(m), [])
  const symbols = [...m.guardLevelLeads, ...m.missingGuardLeads].map(x => x.enclosingSymbol)
  assert.ok(
    !symbols.includes('delete_org') && !symbols.includes('purge_everything'),
    JSON.stringify(symbols),
  )
})
