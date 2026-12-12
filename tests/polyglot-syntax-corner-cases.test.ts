/**
 * C61 held-out polyglot syntax corner cases (hermetic, <5s): structural shapes a line / regex scanner mis-scopes, each
 * paired as a recall twin (the real guard must still yield its role premise / verified anchor) and a rejecting clean
 * FP twin (guard-shaped text in a comment, string, heredoc, docstring or non-exiting branch, or a guard that does not
 * dominate / serve the probed operation, must never confer a role). Kotlin has no structural grammar: fail closed.
 *
 * Only the public seams are driven (`extractPolicyModel`, `verifyCamGuardAnchor`) so a parser rewrite cannot dodge a
 * case by renaming internals. Every case is required (no `todo`): the extractor reads PHP principal guards and Python
 * inline-arm denies from the polyglot syntax IR.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  verifyCamGuardAnchor,
  type CamGuardAnchorVerification,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'

type Files = Readonly<Record<string, readonly string[]>>
const PRIVILEGED = new Set(['owner', 'admin', 'superadmin'])

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

/** One fixture repo: lazily extracted policy model plus `@marker` anchor verification. */
function fixture(files: Files) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c61-corner-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  let model: PolicyModel | undefined
  const modelOf = (): PolicyModel => (model ??= extractPolicyModel({ repoRoot: root, env: {} }))
  const anchorOf = (marker: string): string => {
    for (const [rel, lines] of Object.entries(files)) {
      const at = lines.findIndex(l => l.includes(`@${marker}`))
      if (at >= 0) return `${rel}:${at + 1}`
    }
    throw new Error(`no fixture marker ${marker}`)
  }
  return {
    /** Privileged roles of every policy rule enclosed by `symbol` in `file` (sorted, de-duplicated). */
    roles(file: string, symbol: string): string[] {
      const rs = modelOf().rules.filter(r => r.file === file && r.enclosingSymbol === symbol)
      return [...new Set(rs.map(r => r.role).filter(r => PRIVILEGED.has(r)))].sort()
    },
    /** `METHOD /path [roles]` of the white-box premises bound to `file`, trailing `/` folded. */
    premises(file: string): string[] {
      return modelOf()
        .rolePremises.filter(p => p.kind === 'whitebox_guard_premise' && p.file === file)
        .map(p => `${p.operationHint.replace(/(?<=.)\/$/, '')} [${p.requiredRoles.join('|')}]`)
        .sort()
    },
    model: modelOf,
    verify(
      marker: string,
      operationKey: string,
      scope: 'target' | 'sibling' = 'sibling',
    ): CamGuardAnchorVerification {
      return verifyCamGuardAnchor(root, { anchor: anchorOf(marker), operationKey, scope })
    },
  }
}

const verifiedRole = (v: CamGuardAnchorVerification): string | null =>
  v.verified ? v.requiredRole : null
const assertRejected = (v: CamGuardAnchorVerification, label: string): void =>
  assert.equal(v.verified, false, `${label}: ${JSON.stringify(v)}`)

// ---- Go: nested chi `r.Route` closures, closure-param shadowing, and a rebound guarded receiver ------------------

const GO_ROUTES = 'internal/http/orgs.go'
const GO_AUTH = [
  'package http',
  '',
  'func RequireRole(role string) func(http.Handler) http.Handler {',
  '\treturn func(next http.Handler) http.Handler {',
  '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
  '\t\t\tif UserFrom(r).Role != role {',
  '\t\t\t\thttp.Error(w, "forbidden", 403)',
  '\t\t\t\treturn',
  '\t\t\t}',
  '\t\t\tnext.ServeHTTP(w, r)',
  '\t\t})',
  '\t}',
  '}',
]
const goHandler = (name: string): string[] => [
  `func (h *Handlers) ${name}(w http.ResponseWriter, r *http.Request) { // @go-${name}`,
  '\tw.WriteHeader(204)',
  '}',
  '',
]

describe('C61 corner cases: Go nested r.Route closures', () => {
  const fx = fixture({
    'internal/http/auth.go': GO_AUTH,
    [GO_ROUTES]: [
      'package http',
      '',
      'func Mount(r chi.Router, h *Handlers) {',
      '\tr.Route("/orgs", func(r chi.Router) {',
      '\t\tr.Get("/", h.ListOrgs)',
      '\t\tr.Route("/{orgId}", func(r chi.Router) {',
      '\t\t\tr.Use(RequireRole("admin"))',
      '\t\t\tr.Delete("/", h.DeleteOrg)',
      '\t\t\tr.Route("/members", func(r chi.Router) {',
      '\t\t\t\tr.Delete("/{userId}", h.RemoveOrgMember)',
      '\t\t\t})',
      '\t\t})',
      '\t\tr.Get("/{orgId}/public", h.PublicOrg)',
      '\t})',
      '\tr.Route("/projects", func(r chi.Router) {',
      '\t\tadmin := r.With(RequireRole("admin"))',
      '\t\tadmin.Delete("/{id}", h.DeleteProject)',
      '\t\tr.Get("/{id}/export", h.ExportProject)',
      '\t})',
      '}',
      '',
      ...[
        'ListOrgs',
        'DeleteOrg',
        'RemoveOrgMember',
        'PublicOrg',
        'DeleteProject',
        'ExportProject',
      ].flatMap(goHandler),
    ],
  })

  it('recall: middleware registered inside a nested closure guards its own and deeper-nested routes', () => {
    const premises = fx.premises(GO_ROUTES)
    assert.ok(premises.includes('DELETE /orgs/{orgId} [admin]'), JSON.stringify(premises))
    assert.ok(
      premises.includes('DELETE /orgs/{orgId}/members/{userId} [admin]'),
      JSON.stringify(premises),
    )
    assert.equal(
      verifiedRole(
        fx.verify('go-RemoveOrgMember', 'DELETE /orgs/{orgId}/members/{userId}', 'target'),
      ),
      'admin',
    )
  })

  it('clean twin: routes on the outer closure param (before / after the nested closure) inherit nothing', () => {
    assert.deepEqual(fx.roles(GO_ROUTES, 'PublicOrg'), [])
    assert.deepEqual(fx.roles(GO_ROUTES, 'ListOrgs'), [])
    const premises = fx.premises(GO_ROUTES)
    assert.ok(!premises.some(p => /^GET /.test(p)), JSON.stringify(premises))
    assertRejected(fx.verify('go-PublicOrg', 'GET /orgs/{orgId}/public', 'target'), 'PublicOrg')
  })

  it('recall: a guarded receiver rebound inside the closure (`admin := r.With(mw)`) guards its routes', () => {
    assert.ok(fx.premises(GO_ROUTES).includes('DELETE /projects/{id} [admin]'))
  })

  it('inner rebind clean twin: the un-rebound closure param beside `admin := r.With(mw)` stays open', () => {
    assert.deepEqual(fx.roles(GO_ROUTES, 'ExportProject'), [])
    assert.ok(!fx.premises(GO_ROUTES).some(p => p.startsWith('GET /projects/')))
    assertRejected(
      fx.verify('go-ExportProject', 'GET /projects/{id}/export', 'target'),
      'ExportProject',
    )
  })
})

// ---- Python: inline single-line `if` arms (logging-only vs abort) and triple-quoted docstrings -------------------

const PY_ROUTES = 'app/members.py'

describe('C61 corner cases: Python inline if arms and docstrings', () => {
  const fx = fixture({
    [PY_ROUTES]: [
      'import logging',
      'from flask import Blueprint, abort',
      'from flask_login import current_user',
      'logger = logging.getLogger(__name__)',
      "bp = Blueprint('members', __name__)",
      '',
      "@bp.route('/members/<int:mid>/ban', methods=['POST'])",
      'def ban_member(mid):',
      "    if current_user.role != 'admin': logger.warning('non-admin ban attempt')  # @py-log-only",
      '    Member.query.get(mid).ban()',
      "    return '', 204",
      '',
      "@bp.route('/members/<int:mid>/purge', methods=['POST'])",
      'def purge_member(mid):',
      "    if current_user.role != 'admin': abort(403)  # @py-abort-inline",
      '    Member.query.get(mid).purge()',
      "    return '', 204",
      '',
      "@bp.route('/members/<int:mid>', methods=['DELETE'])",
      'def delete_member(mid):',
      '    """Remove a member.',
      '',
      '    Callers are expected to pre-check, e.g.:',
      "        if current_user.role != 'admin':  # @py-docstring-guard",
      '            abort(403)',
      '    """',
      '    Member.query.get(mid).delete()',
      "    return '', 204",
      '',
      "@bp.route('/members/<int:mid>/promote', methods=['POST'])",
      'def promote_member(mid):',
      "    '''Promote a member.",
      '',
      '    def demote(): pass',
      "    '''",
      "    if current_user.role != 'admin':  # @py-after-docstring",
      '        abort(403)',
      '    Member.query.get(mid).promote()',
      "    return '', 204",
    ],
  })

  it('FP twin: a non-exiting inline `if` arm (logging only) is not a guard', () => {
    assert.deepEqual(fx.roles(PY_ROUTES, 'ban_member'), [])
    assertRejected(fx.verify('py-log-only', 'POST /members/<int:mid>/ban'), 'log-only')
  })

  it('recall twin: an inline `if ...: abort(403)` arm is a role guard', () => {
    assert.deepEqual(fx.roles(PY_ROUTES, 'purge_member'), ['admin'])
    assert.equal(
      verifiedRole(fx.verify('py-abort-inline', 'POST /members/<int:mid>/purge')),
      'admin',
    )
  })

  it('FP twin: guard-shaped text inside a triple-quoted docstring is not a guard', () => {
    assert.deepEqual(fx.roles(PY_ROUTES, 'delete_member'), [])
    assertRejected(fx.verify('py-docstring-guard', 'DELETE /members/<int:mid>'), 'docstring')
  })

  it("recall twin: a real guard after a ''' docstring holding a `def` line binds to its own function", () => {
    assert.deepEqual(fx.roles(PY_ROUTES, 'promote_member'), ['admin'])
    const v = fx.verify('py-after-docstring', 'POST /members/<int:mid>/promote')
    assert.equal(verifiedRole(v), 'admin', JSON.stringify(v))
    assert.equal(v.verified && v.symbol, 'promote_member')
  })
})

// ---- Ruby: `until ... do` loops, endless `def`, heredocs, and a wrong-handler `scope: 'target'` anchor ----------

const RB_CTRL = 'app/controllers/api/jobs_controller.rb'

describe('C61 corner cases: Ruby block keywords, endless def, heredoc', () => {
  const fx = fixture({
    'config/routes.rb': [
      'Rails.application.routes.draw do',
      '  namespace :api do',
      '    resources :jobs, only: [:index, :show, :destroy] do',
      '      get :export, on: :member',
      '      post :archive, on: :member',
      '    end',
      '  end',
      'end',
    ],
    [RB_CTRL]: [
      'class Api::JobsController < ApplicationController',
      '  def show = render(json: Job.find(params[:id]))',
      '',
      '  def destroy',
      '    until queue_drained? do',
      '      sleep 0.1',
      '    end',
      '    raise Pundit::NotAuthorizedError unless current_user.administrator? # @rb-until-guard',
      '    Job.find(params[:id]).destroy!',
      '  end',
      '',
      '  def index',
      '    @jobs = Job.all',
      '  end',
      '',
      '  def export',
      '    note = <<~TXT',
      '      Export notes:',
      '    end',
      '    raise Pundit::NotAuthorizedError unless current_user.administrator? # @rb-heredoc-guard',
      '    TXT',
      '    render plain: note',
      '  end',
      '',
      '  def archive',
      '    raise Pundit::NotAuthorizedError unless current_user.administrator? # @rb-after-heredoc',
      '    Job.find(params[:id]).archive!',
      '  end',
      'end',
    ],
  })

  it('recall: a guard after an `until ... do ... end` loop binds to its own action route', () => {
    assert.deepEqual(fx.roles(RB_CTRL, 'destroy'), ['admin'])
    assert.ok(
      fx.premises(RB_CTRL).includes('DELETE /api/jobs/:id [admin]'),
      JSON.stringify(fx.premises(RB_CTRL)),
    )
    assert.equal(
      verifiedRole(fx.verify('rb-until-guard', 'DELETE /api/jobs/:id', 'target')),
      'admin',
    )
  })

  it('FP twin: the action after an `until ... do` block (its `do` opens no extra scope) stays unguarded', () => {
    assert.deepEqual(fx.roles(RB_CTRL, 'index'), [])
    assert.ok(!fx.premises(RB_CTRL).some(p => p.startsWith('GET /api/jobs ')))
  })

  it('FP twin: an endless `def` opens no block, so it never absorbs the next action guard', () => {
    assert.deepEqual(fx.roles(RB_CTRL, 'show'), [])
    assert.ok(!fx.premises(RB_CTRL).some(p => p.startsWith('GET /api/jobs/:id ')))
  })

  it('FP twin: guard-shaped heredoc text (after a heredoc `end` line) is not a guard', () => {
    assert.deepEqual(fx.roles(RB_CTRL, 'export'), [])
    assert.ok(!fx.premises(RB_CTRL).some(p => p.startsWith('GET /api/jobs/:id/export')))
    assertRejected(fx.verify('rb-heredoc-guard', 'GET /api/jobs/:id/export'), 'heredoc')
  })

  it('recall twin: the action after the heredoc keeps its real guard', () => {
    assert.deepEqual(fx.roles(RB_CTRL, 'archive'), ['admin'])
    assert.equal(
      verifiedRole(fx.verify('rb-after-heredoc', 'POST /api/jobs/:id/archive', 'target')),
      'admin',
    )
  })

  it("FP twin: a `scope: 'target'` anchor never lends another handler's guard to the probed route", () => {
    assertRejected(fx.verify('rb-until-guard', 'GET /api/jobs', 'target'), 'wrong-handler target')
    assertRejected(
      fx.verify('rb-after-heredoc', 'GET /api/jobs/:id', 'target'),
      'wrong-handler target',
    )
  })
})

// ---- Java: `"""{"""` text blocks and annotation text inside comments ----------------------------------------------

const JAVA_CTRL = 'src/main/java/com/acme/web/ReportController.java'

describe('C61 corner cases: Java text blocks and commented annotations', () => {
  const fx = fixture({
    [JAVA_CTRL]: [
      'package com.acme.web;',
      '@RestController',
      '@RequestMapping("/api/reports")',
      'public class ReportController {',
      '    @GetMapping("/{id}/template")',
      '    public String template(@PathVariable long id) {',
      '        return """',
      '            {',
      '            """;',
      '    }',
      '',
      '    // @RolesAllowed("admin")',
      '    @PostMapping("/{id}/publish")',
      '    public void publish(@PathVariable long id) { // @java-line-comment',
      '        service.publish(id);',
      '    }',
      '',
      '    /*',
      '     * @RolesAllowed("admin")',
      '     */',
      '    @PostMapping("/{id}/share")',
      '    public void share(@PathVariable long id) { // @java-block-comment',
      '        service.share(id);',
      '    }',
      '',
      '    @RolesAllowed("admin") // @java-real-roles',
      '    @PostMapping("/{id}/revoke")',
      '    public void revoke(@PathVariable long id) {',
      '        service.revoke(id);',
      '    }',
      '',
      '    @PreAuthorize("hasRole(\'ADMIN\')") // @java-after-text-block',
      '    @DeleteMapping("/{id}")',
      '    public void delete(@PathVariable long id) {',
      '        service.delete(id);',
      '    }',
      '}',
    ],
  })

  it('recall: an annotated action after a text block holding a lone `{` keeps its route and role', () => {
    assert.deepEqual(fx.roles(JAVA_CTRL, 'delete'), ['admin'])
    assert.ok(
      fx.premises(JAVA_CTRL).includes('DELETE /api/reports/{id} [admin]'),
      JSON.stringify(fx.premises(JAVA_CTRL)),
    )
    assert.equal(
      verifiedRole(fx.verify('java-after-text-block', 'DELETE /api/reports/{id}', 'target')),
      'admin',
    )
  })

  it('FP twin: the method holding the text block is unguarded', () => {
    assert.deepEqual(fx.roles(JAVA_CTRL, 'template'), [])
  })

  it('FP twin: `@RolesAllowed` inside a line or block comment confers no role', () => {
    assert.deepEqual(fx.roles(JAVA_CTRL, 'publish'), [])
    assert.deepEqual(fx.roles(JAVA_CTRL, 'share'), [])
    const premises = fx.premises(JAVA_CTRL)
    assert.ok(!premises.some(p => /\/(?:publish|share) /.test(p)), JSON.stringify(premises))
    assertRejected(fx.verify('java-line-comment', 'POST /api/reports/{id}/publish'), 'line comment')
    assertRejected(fx.verify('java-block-comment', 'POST /api/reports/{id}/share'), 'block comment')
  })

  it('recall twin: a real `@RolesAllowed` annotation is a role guard', () => {
    assert.ok(fx.premises(JAVA_CTRL).includes('POST /api/reports/{id}/revoke [admin]'))
    assert.equal(
      verifiedRole(fx.verify('java-real-roles', 'POST /api/reports/{id}/revoke')),
      'admin',
    )
  })
})

// ---- PHP: heredocs, `match` expressions, alternative `if: ... endif;` syntax and else-arm trailing siblings ------

const PHP_HEAD = ['<?php', "require_once(__DIR__ . '/../system/common.php');"]
const PHP_GUARD = '!$gCurrentUser->isAdministrator()'

describe('C61 corner cases: PHP heredoc, match, alternative syntax, else-arm siblings', () => {
  const fx = fixture({
    'system/common.php': [
      '<?php',
      'session_start();',
      "$gCurrentSession = $_SESSION['gCurrentSession'];",
      "$gCurrentUser = new User($gCurrentSession->getValue('ses_usr_id'));",
    ],
    'modules/heredoc.php': [
      ...PHP_HEAD,
      '$help = <<<HELP',
      `if (${PHP_GUARD}) { // @php-heredoc-guard`,
      '    exit;',
      '}',
      'HELP;',
      'deleteAll();',
    ],
    'modules/match.php': [
      ...PHP_HEAD,
      "$label = match ($_GET['mode'] ?? 'save') {",
      "    'delete' => 'Delete',",
      "    default => 'Save',",
      '};',
      `if (${PHP_GUARD}) { // @php-after-match`,
      '    exit;',
      '}',
      'deleteAll();',
    ],
    'modules/alt.php': [
      ...PHP_HEAD,
      `if (${PHP_GUARD}): // @php-alt-exit`,
      '    exit;',
      'endif;',
      'deleteAll();',
    ],
    'modules/alt-no-exit.php': [
      ...PHP_HEAD,
      `if (${PHP_GUARD}): // @php-alt-no-exit`,
      "    logAccess('denied');",
      'endif;',
      'deleteAll();',
    ],
    'modules/alt-else.php': [
      ...PHP_HEAD,
      `if (${PHP_GUARD}): // @php-alt-else`,
      "    header('Location: login.php');",
      'else:',
      '    deleteAll();',
      'endif;',
    ],
    'modules/alt-else-tail.php': [
      ...PHP_HEAD,
      `if (${PHP_GUARD}): // @php-alt-else-tail`,
      "    header('Location: login.php');",
      'else:',
      '    renderForm();',
      'endif;',
      'deleteAll();',
    ],
    'modules/fn-guards.php': [
      ...PHP_HEAD,
      'function braced() {',
      `    if (${PHP_GUARD}) { // @php-fn-braced`,
      '        exit;',
      '    }',
      '    deleteAll();',
      '}',
      'function alternative() {',
      `    if (${PHP_GUARD}): // @php-fn-alt`,
      '        die();',
      '    endif;',
      '    deleteAll();',
      '}',
      'function heredocText() {',
      '    $help = <<<HELP',
      `    if (${PHP_GUARD}) { exit; }`,
      '    HELP;',
      '    deleteAll();',
      '}',
      'function entityArg() {',
      "    $user = new User($_GET['usr_id']);",
      '    if (!$gCurrentUser->isAdministratorOf($user)) {',
      '        exit;',
      '    }',
      '    deleteAll();',
      '}',
      'function assignOnly() {',
      `    if (${PHP_GUARD}) {`,
      '        $readOnly = true;',
      '    }',
      '    deleteAll();',
      '}',
      'function elseifArm() {',
      "    if ($_GET['mode'] === 'view') {",
      '        renderView();',
      `    } elseif (${PHP_GUARD}) {`,
      '        exit;',
      '    }',
      '    deleteAll();',
      '}',
    ],
  })
  /** `role@line` of the extractor's policy rules enclosed by one function of `modules/fn-guards.php`. */
  const phpRules = (symbol: string): string[] =>
    fx
      .model()
      .rules.filter(r => r.file === 'modules/fn-guards.php' && r.enclosingSymbol === symbol)
      .map(r => `${r.role}@${r.line}`)
  const verify = (marker: string, file: string) =>
    fx.verify(marker, `POST /modules/${file}`, 'target')

  it('FP twin: guard-shaped text inside a heredoc body is not a guard', () => {
    assertRejected(verify('php-heredoc-guard', 'heredoc.php'), 'heredoc')
  })

  it('recall: a guard after a `match` expression (braces + `=>` arms) still dominates', () => {
    assert.equal(verifiedRole(verify('php-after-match', 'match.php')), 'isadministrator')
  })

  it('recall: an alternative-syntax `if (...): exit; endif;` guard dominates the trailing work', () => {
    assert.equal(verifiedRole(verify('php-alt-exit', 'alt.php')), 'isadministrator')
  })

  it('FP twin: an alternative-syntax arm that never exits is vacuous', () => {
    assertRejected(verify('php-alt-no-exit', 'alt-no-exit.php'), 'alt no exit')
  })

  it('recall: `if (!guard): redirect; else: <work> endif;` confines the work to the else arm', () => {
    assert.equal(verifiedRole(verify('php-alt-else', 'alt-else.php')), 'isadministrator')
  })

  it('FP twin: work trailing the alternative-syntax if/else (outside the else arm) is unguarded', () => {
    assertRejected(verify('php-alt-else-tail', 'alt-else-tail.php'), 'else-arm trailing sibling')
  })

  it('extractor recall: the IR reads exiting PHP principal guards (braced and alternative syntax)', () => {
    assert.deepEqual(phpRules('braced'), ['admin@4'])
    assert.deepEqual(phpRules('alternative'), ['admin@10'])
  })

  it('extractor FP twins: heredoc text, entity-argument predicates, assignment-only and elseif arms confer no role', () => {
    assert.deepEqual(phpRules('heredocText'), [])
    assert.deepEqual(phpRules('entityArg'), [])
    assert.deepEqual(phpRules('assignOnly'), [])
    assert.deepEqual(phpRules('elseifArm'), [])
  })
})

// ---- C#: interpolated strings with nested quotes, raw string literals, `[return: ...]` attribute targets ---------

const CS_CTRL = 'Controllers/ReportsController.cs'
const csAction = (attrs: readonly string[], sig: string, body: readonly string[]): string[] => [
  ...attrs.map(a => `        ${a}`),
  `        public IActionResult ${sig}`,
  '        {',
  ...body.map(b => `            ${b}`),
  '        }',
  '',
]

describe('C61 corner cases: C# interpolation, raw strings, return-target attributes', () => {
  const fx = fixture({
    [CS_CTRL]: [
      'using Microsoft.AspNetCore.Authorization;',
      'using Microsoft.AspNetCore.Mvc;',
      '',
      'namespace App.Controllers',
      '{',
      '    [ApiController]',
      '    [Route("api/reports")]',
      '    public class ReportsController : ControllerBase',
      '    {',
      ...csAction(['[HttpGet("{id}/label")]'], 'Label(int id, bool ok)', [
        'var s = $"{(ok ? "a" : "b")}"; // @cs-interp',
        'return Ok(s);',
      ]),
      '        private const string Doc = """',
      '            [Authorize(Roles = "Admin")]',
      '            """;',
      ...csAction(['[HttpGet("{id}/template")]'], 'Template(int id) // @cs-raw', [
        'return Ok(Doc);',
      ]),
      ...csAction(
        ['[HttpPost("{id}/publish")]', '[return: Authorize(Roles = "Admin")] // @cs-return-target'],
        'Publish(int id)',
        ['return Ok();'],
      ),
      ...csAction(
        ['[Authorize(Roles = "Admin")] // @cs-real', '[HttpDelete("{id}")]'],
        'Delete(int id)',
        ['return Ok();'],
      ),
      '    }',
      '}',
    ],
  })

  it('recall: an action after an interpolated string with nested quotes keeps its role and route', () => {
    assert.deepEqual(fx.roles(CS_CTRL, 'Delete'), ['admin'])
    assert.ok(
      fx.premises(CS_CTRL).includes('DELETE /api/reports/:id [admin]'),
      JSON.stringify(fx.premises(CS_CTRL)),
    )
    assert.equal(verifiedRole(fx.verify('cs-real', 'DELETE /api/reports/:id')), 'admin')
  })

  it('FP twin: the action holding `$"{(ok ? "a" : "b")}"` is unguarded', () => {
    assert.deepEqual(fx.roles(CS_CTRL, 'Label'), [])
    assert.ok(!fx.premises(CS_CTRL).some(p => p.includes('/label ')))
  })

  it('FP twin: attribute text inside a raw string literal confers no role on the next action', () => {
    assert.deepEqual(fx.roles(CS_CTRL, 'Template'), [])
    assert.ok(
      !fx.premises(CS_CTRL).some(p => p.includes('/template ')),
      JSON.stringify(fx.premises(CS_CTRL)),
    )
  })

  it('FP twin: a `[return: Authorize(...)]` return-target attribute does not authorize the action', () => {
    assert.deepEqual(fx.roles(CS_CTRL, 'Publish'), [])
    assert.ok(
      !fx.premises(CS_CTRL).some(p => p.includes('/publish ')),
      JSON.stringify(fx.premises(CS_CTRL)),
    )
    assertRejected(fx.verify('cs-return-target', 'POST /api/reports/:id/publish'), 'return target')
  })
})

// ---- Kotlin: no structural grammar, so `.kt` sources fail closed (never parsed with the Java grammar) -------------

describe('C61 corner cases: Kotlin fails closed', () => {
  const KT = 'src/main/kotlin/com/acme/web/AdminController.kt'
  const fx = fixture({
    [KT]: [
      'package com.acme.web',
      '',
      '@RestController',
      '@RequestMapping("/api/admin")',
      'class AdminController(private val service: AdminService) {',
      '    @PreAuthorize("hasRole(\'ADMIN\')") // @kt-preauth',
      '    @DeleteMapping("/{id}")',
      '    fun delete(@PathVariable id: Long) = service.delete(id)',
      '',
      '    @GetMapping',
      '    fun list(): List<Item> = service.list()',
      '}',
    ],
  })

  it('a `.kt` controller yields no rules, premises or leads', () => {
    const m = fx.model()
    assert.deepEqual(
      [...m.rules, ...m.rolePremises, ...m.missingGuardLeads, ...m.guardLevelLeads].map(
        x => x.file,
      ),
      [],
    )
  })

  it('a `.kt` guard anchor never verifies', () => {
    assertRejected(fx.verify('kt-preauth', 'DELETE /api/admin/{id}', 'target'), 'kotlin')
  })
})
