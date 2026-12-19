/**
 * C61 audit fix 2 (hermetic, <5s): IR / policy-caller soundness pins plus the bounded syntax phase.
 *
 *   - P1-1: an `if` inside a PHP closure guards the closure, never the handler enclosing it.
 *   - P1-2: a Python inline `if <cond>: <arm>` read without IR (budget-bounded file) fails closed: a non-denying arm
 *     yields no role guard, a raising arm still does.
 *   - P1-3: hoisted top-level PHP `class` declarations after an always-exiting top-level statement stay live.
 *   - P1-4: a PHP deny / redirect callee holds only when every path reaches its exit (`if ($soft) return; exit;` never).
 *   - P1-5: a JAX-RS binding attaches to its own overload, never a same-named sibling method.
 *   - Deadlines: a policy syntax phase refuses a non-finite deadline, and the guard-anchor port retires its grammar
 *     worker when each call returns.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import {
  camGuardAnchorPortOf,
  verifyCamGuardAnchor,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  syntaxFileOf,
  withPolicySyntaxPhase,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import {
  closePolyglotParseClient,
  polyglotParseClientStats,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import type { PolicyUnitSyntaxHost } from '../src/server/discovery/syntax/polyglot-ir.ts'

type Files = Readonly<Record<string, readonly string[]>>
const roots: string[] = []
after(async () => {
  await closePolyglotParseClient()
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c61-seam-fixes-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

const rulesOf = (m: PolicyModel, file: string): string[] =>
  m.rules
    .filter(r => r.file === file)
    .map(r => `${r.line} ${r.enclosingSymbol} ${r.role} ${r.guardKind} ${r.routeHint ?? '-'}`)
    .sort()

describe('policy model extractor IR soundness', () => {
  it('P1-1: a PHP closure `if` never guards the handler enclosing it', () => {
    const body = (guarded: readonly string[]): string[] => [
      '<?php',
      'class ReportController extends Controller',
      '{',
      '    public function destroy(Request $request)',
      '    {',
      ...guarded,
      '        return $request;',
      '    }',
      '}',
    ]
    const closure = 'app/Http/Controllers/ReportController.php'
    const direct = 'app/Http/Controllers/AuditController.php'
    const root = repoOf({
      [closure]: body([
        '        $rows = array_map(function ($r) {',
        '            if (!$r->isAdministrator()) {',
        '                return null;',
        '            }',
        '            return $r;',
        '        }, $request->rows);',
      ]),
      [direct]: body([
        '        $user = $request->user();',
        '        if (!$user->isAdministrator()) {',
        '            abort(403);',
        '        }',
      ]).map(l => l.replace('ReportController', 'AuditController')),
    })
    const m = extractPolicyModel({ repoRoot: root, env: {} })
    assert.deepEqual(rulesOf(m, closure), [], JSON.stringify(m.rules))
    assert.ok(
      rulesOf(m, direct).some(r => r.startsWith('7 destroy admin')),
      `control: the handler's own guard binds (${JSON.stringify(rulesOf(m, direct))})`,
    )
  })

  it('P1-2: a Python inline `if` read without IR fails closed unless its arm raises', () => {
    const rel = 'app/views/orgs.py'
    const root = repoOf({
      [rel]: [
        'class OrgViewSet(ModelViewSet):',
        '    def destroy(self, request, pk=None):',
        "        if request.user.role != 'admin': log_attempt(request)",
        '        return Response(status=204)',
        '',
        '    def purge(self, request, pk=None):',
        "        if request.user.role != 'admin': raise PermissionDenied()",
        '        return Response(status=204)',
      ],
    })
    const budgetBounded: PolicyUnitSyntaxHost = {
      syntaxOf: s => ({
        kind: 'unparsed',
        reason: 'budget_exceeded',
        rel: s.rel,
        lang: 'python',
        budgetId: 'POLYGLOT_PARSE_BUDGETS.maxFileBytes',
        limit: 1,
        observed: s.text.length,
      }),
    }
    const m = extractPolicyModel({
      repoRoot: root,
      env: {},
      syntax: { kind: 'syntax_index', host: budgetBounded, repoRoot: root },
    })
    assert.equal(m.syntaxCoverage['unparsed.budget_exceeded'], 1)
    const rows = rulesOf(m, rel)
    assert.ok(!rows.some(r => r.includes(' destroy ')), JSON.stringify(rows))
    assert.ok(
      rows.some(r => r.startsWith('7 purge admin')),
      `control: a raising arm still guards (${JSON.stringify(rows)})`,
    )
  })

  it('P1-3: a hoisted PHP class after an always-exiting top-level statement stays live', () => {
    const rel = 'app/Http/Controllers/WorkspaceController.php'
    const root = repoOf({
      [rel]: [
        '<?php',
        'namespace App\\Http\\Controllers;',
        'return;',
        'class WorkspaceController extends Controller',
        '{',
        '    public function destroy(Request $request, Workspace $workspace)',
        '    {',
        "        $this->authorize('delete', $workspace);",
        '        return $workspace;',
        '    }',
        '}',
        'echo "unreachable";',
      ],
    })
    const m = extractPolicyModel({ repoRoot: root, env: {} })
    assert.deepEqual(rulesOf(m, rel), ['8 destroy policy policy_authorize -'])
  })

  it('P1-5: a JAX-RS route binds its own overload, never a same-named helper method', () => {
    const rel = 'src/main/java/com/acme/ItemsResource.java'
    const root = repoOf({
      [rel]: [
        'package com.acme;',
        '@Path("/items")',
        'public class ItemsResource {',
        '    public Response delete(String reason) {',
        '        return null;',
        '    }',
        '    @DELETE',
        '    @Path("/{id}")',
        '    @RolesAllowed("admin")',
        '    public Response delete(@PathParam("id") Long id) {',
        '        return delete("x");',
        '    }',
        '}',
      ],
    })
    const m = extractPolicyModel({ repoRoot: root, env: {} })
    const routed = m.rules.filter(r => r.file === rel && r.routeHint === 'DELETE /items/{id}')
    assert.deepEqual(
      routed.map(r => [r.role, r.line]),
      [['admin', 9]],
      JSON.stringify(m.rules),
    )
  })
})

const PHP_LIB: readonly string[] = [
  '<?php',
  "function isAdmin() { return !empty($_SESSION['admin']); }",
  'function denySoft($soft) {',
  '    if ($soft) return;',
  '    exit();',
  '}',
  'function denyHard() { exit(); }',
  'function toLoginSoft($soft) {',
  '    if ($soft) return;',
  "    header('Location: /login.php');",
  '}',
  "function toLogin() { header('Location: /login.php'); }",
]
const phpEntry = (guard: readonly string[]): readonly string[] => [
  '<?php',
  "require_once(__DIR__ . '/../lib/auth.php');",
  ...guard,
]

describe('PHP structural deny callees need path dominance (P1-4)', () => {
  const root = repoOf({
    'lib/auth.php': PHP_LIB,
    'web/soft.php': phpEntry(['if (!isAdmin()) {', '    denySoft(true);', '}', 'purgeAll();']),
    'web/hard.php': phpEntry(['if (!isAdmin()) {', '    denyHard();', '}', 'purgeAll();']),
    'web/else-soft.php': phpEntry([
      'if (!isAdmin()) {',
      '    toLoginSoft(true);',
      '} else {',
      '    purgeAll();',
      '}',
    ]),
    'web/else-hard.php': phpEntry([
      'if (!isAdmin()) {',
      '    toLogin();',
      '} else {',
      '    purgeAll();',
      '}',
    ]),
  })
  const verify = (page: string) =>
    verifyCamGuardAnchor(root, {
      anchor: `web/${page}.php:3`,
      operationKey: `POST /web/${page}.php`,
    })

  it('`if ($soft) return; exit;` never makes a deny callee always exit', () => {
    assert.deepEqual(verify('soft'), { verified: false, reason: 'vacuous_guard' })
    const hard = verify('hard')
    assert.ok(hard.verified, `control: an always-exiting callee denies (${JSON.stringify(hard)})`)
  })

  it('a redirect callee that may return first never confines the work to the else arm', () => {
    assert.deepEqual(verify('else-soft'), { verified: false, reason: 'vacuous_guard' })
    const hard = verify('else-hard')
    assert.ok(hard.verified, `control: an unconditional redirect callee (${JSON.stringify(hard)})`)
  })

  it('the guard-anchor port retires its grammar worker when each call returns', () => {
    const port = camGuardAnchorPortOf(root, () => undefined)
    assert.equal(port.kind, 'mounted')
    if (port.kind !== 'mounted') return
    const v = port.verify({
      anchor: 'web/hard.php:3',
      operationKey: 'POST /web/hard.php',
      scope: 'target',
    })
    assert.ok(v.verified, JSON.stringify(v))
    const before = polyglotParseClientStats().spawns
    withPolicySyntaxPhase(root, policySyntaxDeadlineAtMs(), s =>
      syntaxFileOf(s, 'web/fresh.php', '<?php echo 1;\n'),
    )
    assert.equal(
      polyglotParseClientStats().spawns - before,
      1,
      'a parse after the port call spawns a fresh worker (the port ended its phase)',
    )
  })
})

describe('bounded policy syntax phases', () => {
  it('refuses a non-finite deadline (no unbounded grammar wait can be constructed)', () => {
    for (const deadline of [Number.POSITIVE_INFINITY, Number.NaN]) {
      assert.throws(() => openPolicySyntaxPhase('/', deadline), /finite deadline/)
    }
    const deadline = policySyntaxDeadlineAtMs()
    assert.ok(Number.isFinite(deadline) && deadline > Date.now())
  })

  it('a closed phase index refuses later lookups', () => {
    const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
    phase.close()
    assert.throws(() => syntaxFileOf(phase.source, 'a.php', '<?php\n'), /after dispose/)
  })
})
