/**
 * Polyglot policy parity goldens (C61, hermetic, <5s): the policy model (`extractPolicyModel`) and the guard-anchor
 * verifier (`verifyCamGuardAnchor`) over one representative Go / Python / Ruby / Java / PHP / C# guard fixture repo
 * each, frozen at the pre-Tree-sitter HEAD. A structural parser rewrite must reproduce every golden line byte-for-byte
 * (rules, role premises, sibling / guard-level leads, unguarded operations, anchor verdicts); any intended verdict
 * change is a reviewed golden edit, never a silent drift. Fixtures stay on mainstream syntax only: held-out syntax
 * corner cases live in `polyglot-syntax-corner-cases.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  camGuardAnchorPortOf,
  type CamGuardAnchorVerification,
  verifyCamGuardAnchor,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'

type Files = Readonly<Record<string, readonly string[]>>
/** `[marker, operationKey, scope]`: the anchor is the unique fixture line carrying `@marker`. */
type Probe = readonly [string, string, 'target' | 'sibling']
interface LanguageFixture {
  readonly files: Files
  readonly probes: readonly Probe[]
  readonly golden: readonly string[]
}

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c61-parity-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

function anchorOf(files: Files, marker: string): string {
  for (const [rel, lines] of Object.entries(files)) {
    const at = lines.findIndex(l => l.includes(`@${marker}`))
    if (at >= 0) return `${rel}:${at + 1}`
  }
  throw new Error(`no fixture marker ${marker}`)
}

function anchorLine(
  marker: string,
  { operationKey, scope }: { readonly operationKey: string; readonly scope: Probe[2] },
  v: CamGuardAnchorVerification,
): string {
  return v.verified
    ? `anchor ${marker} ${scope} ${operationKey} -> ${v.requiredRole} ${v.file}:${v.line} ${v.symbol}`
    : `anchor ${marker} ${scope} ${operationKey} -> rejected ${v.reason}`
}

/** Order-free projection of everything a structural rewrite must preserve (prose summaries / lead ids excluded). */
function snapshotOf(fx: LanguageFixture): string[] {
  const root = repoOf(fx.files)
  const m = extractPolicyModel({ repoRoot: root, env: {} })
  const roles = (rs: readonly string[]): string => `[${rs.join('|')}]`
  const out = [
    `model files=${m.filesScanned} truncated=${m.truncated}`,
    ...m.rules.map(
      r =>
        `rule ${r.language} ${r.file}:${r.line} ${r.enclosingSymbol} ${r.role} ${r.action} ${r.objectType} ` +
        `${r.scope} ${r.guardKind} ${r.routeHint ?? '-'}`,
    ),
    ...m.rolePremises.map(
      p => `premise ${p.kind} ${p.file}:${p.line} ${p.operationHint} ${roles(p.requiredRoles)}`,
    ),
    ...m.resourcePolicies.map(
      s =>
        `resource ${s.language} ${s.file} ${s.resource} ${s.guardedHandlers}/${s.handlers} ${roles(s.roles)} ` +
        `unguarded=${roles(s.unguardedPrivileged)}`,
    ),
    ...m.missingGuardLeads.map(
      l =>
        `missing ${l.reason} ${l.file}:${l.line} ${l.enclosingSymbol} ${l.operationHint} ${roles(l.requiredRoles)} ` +
        `${l.confidence} siblings=${roles(l.guardedSiblings)}`,
    ),
    ...m.guardLevelLeads.map(
      l =>
        `guard-level ${l.file}:${l.line} ${l.enclosingSymbol} ${l.operationHint} ${l.verb} ` +
        `${l.guardStrengthTier} ${l.sensitivity}`,
    ),
    ...(m.unguardedOperations ?? []).map(o => `unguarded ${o}`),
  ]
  // One whole-repo policy context per fixture (the run-scoped port); the first probe also runs the one-off
  // `verifyCamGuardAnchor` path (own syntax phase) and must render the identical verdict line.
  const port = camGuardAnchorPortOf(root, () => {})
  assert.equal(port.kind, 'mounted')
  if (port.kind !== 'mounted') return out
  for (const [i, [marker, operationKey, scope]] of fx.probes.entries()) {
    const input = { anchor: anchorOf(fx.files, marker), operationKey, scope }
    const line = anchorLine(marker, input, port.verify(input))
    if (i === 0) assert.equal(anchorLine(marker, input, verifyCamGuardAnchor(root, input)), line)
    out.push(line)
  }
  return out.sort()
}

// ---- Go: chi / net/http handlers, EvalPermission predicates, middleware factories, nested Group route tables ------

const GO: LanguageFixture = {
  files: {
    'internal/handlers/teams.go': [
      'package handlers',
      '',
      'func DeleteTeam(w http.ResponseWriter, r *http.Request) { // @go-eval',
      '\tif !auth.EvalPermission(r, "admin") {',
      '\t\thttp.Error(w, "forbidden", 403)',
      '\t\treturn',
      '\t}',
      '\tw.WriteHeader(204)',
      '}',
      '',
      'func RenameTeam(w http.ResponseWriter, r *http.Request) { // @go-action-literal',
      '\tif !auth.EvalPermission(r, "teams:write") {',
      '\t\thttp.Error(w, "forbidden", 403)',
      '\t\treturn',
      '\t}',
      '\tw.WriteHeader(204)',
      '}',
      '',
      'func ListTeams(w http.ResponseWriter, r *http.Request) { // @go-authn-only',
      '\tif !auth.LoggedIn(r) {',
      '\t\thttp.Error(w, "unauthorized", 401)',
      '\t\treturn',
      '\t}',
      '\tw.WriteHeader(200)',
      '}',
      '',
      'func ArchiveTeam(w http.ResponseWriter, r *http.Request) { // @go-factory',
      '\tw.WriteHeader(204)',
      '}',
      '',
      'func Routes(r chi.Router) {',
      '\tr.Delete("/teams/{id}", DeleteTeam)',
      '\tr.Put("/teams/{id}", RenameTeam)',
      '\tr.Get("/teams", ListTeams)',
      '\tr.With(RequireRole("admin")).Post("/teams/{id}/archive", ArchiveTeam)',
      '}',
    ],
    'internal/auth/perm.go': [
      'package auth',
      '',
      'func EvalPermission(r *http.Request, role string) bool {',
      '\treturn RoleOf(r) == role',
      '}',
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
    ],
    'pkg/api/api.go': [
      'package api',
      'func (s *Server) registerRoutes(r Router) {',
      '\tcanAccess := mw.AdminOrFeatureEnabled(cfg)',
      '\treqSignedIn := mw.ReqSignedIn',
      '\tr.Group("/api", func(api RouteRegister) {',
      '\t\tapi.Group("/items", func(sub RouteRegister) {',
      '\t\t\tsub.Get("/:id/members", wrap(s.GetMembers))',
      '\t\t\tsub.Post("/:id/members", wrap(s.AddMember))',
      '\t\t\tsub.Delete("/:id/members/:userId", wrap(s.RemoveMember))',
      '\t\t}, canAccess)',
      '\t}, reqSignedIn)',
      '}',
    ],
    'pkg/api/members.go': [
      'package api',
      'func (s *Server) GetMembers(c *Ctx) Response {',
      '\tmembers := s.store.List(c.Ctx, c.ParamsInt(":id"))',
      '\t_ = members',
      '\treturn JSON(200, nil)',
      '}',
      'func (s *Server) AddMember(c *Ctx) Response {',
      '\tif err := s.guardian.CanAdmin(c.Ctx, c.OrgID, c.ParamsInt(":id")); err != nil { // @go-can-admin',
      '\t\treturn Error(403, "not allowed", err)',
      '\t}',
      '\treturn JSON(200, nil)',
      '}',
      'func (s *Server) RemoveMember(c *Ctx) Response {',
      '\ts.store.Remove(c.Ctx, c.ParamsInt(":userId"))',
      '\treturn JSON(200, nil)',
      '}',
    ],
  },
  probes: [
    ['go-eval', 'DELETE /teams/{id}', 'target'],
    ['go-eval', 'DELETE /teams/{id}', 'sibling'],
    ['go-action-literal', 'PUT /teams/{id}', 'sibling'],
    ['go-authn-only', 'GET /teams', 'sibling'],
    ['go-factory', 'POST /teams/{id}/archive', 'target'],
    ['go-can-admin', 'POST /api/items/:id/members', 'sibling'],
  ],
  golden: [
    'anchor go-action-literal sibling PUT /teams/{id} -> rejected no_role_guard_ast',
    'anchor go-authn-only sibling GET /teams -> rejected no_role_guard_ast',
    'anchor go-can-admin sibling POST /api/items/:id/members -> admin pkg/api/members.go:8 AddMember',
    'anchor go-eval sibling DELETE /teams/{id} -> admin internal/handlers/teams.go:4 DeleteTeam',
    'anchor go-eval target DELETE /teams/{id} -> admin internal/handlers/teams.go:4 DeleteTeam',
    'anchor go-factory target POST /teams/{id}/archive -> admin internal/handlers/teams.go:35 ArchiveTeam',
    'model files=4 truncated=false',
    'premise whitebox_guard_premise internal/handlers/teams.go:35 POST /teams/{id}/archive [admin]',
    'premise whitebox_guard_premise pkg/api/members.go:13 DELETE /api/items/:id/members/:userId [admin]',
    'premise whitebox_guard_premise pkg/api/members.go:2 GET /api/items/:id/members [admin]',
    'premise whitebox_guard_premise pkg/api/members.go:8 POST /api/items/:id/members [admin]',
    'resource go internal/handlers/teams.go teams 1/5 [admin] unguarded=[DeleteTeam]',
    'resource go pkg/api/members.go server 3/3 [admin] unguarded=[]',
    'rule go internal/handlers/teams.go:27 ArchiveTeam admin create teams tenant middleware POST /teams/{id}/archive',
    'rule go internal/handlers/teams.go:35 ArchiveTeam admin create teams tenant role_call POST /teams/{id}/archive',
    'rule go pkg/api/members.go:13 RemoveMember admin delete server tenant middleware DELETE /api/items/:id/members/:userId',
    'rule go pkg/api/members.go:2 GetMembers admin read server tenant middleware GET /api/items/:id/members',
    'rule go pkg/api/members.go:7 AddMember admin create server tenant middleware POST /api/items/:id/members',
    'rule go pkg/api/members.go:8 AddMember admin create server tenant role_flag POST /api/items/:id/members',
    'unguarded GET /teams',
  ],
}

// ---- Python: DRF permission_classes, predicate helpers, Flask role decorators -------------------------------------

const PYTHON: LanguageFixture = {
  files: {
    'app/permissions.py': [
      'from rest_framework.permissions import BasePermission',
      '',
      'class IsTenantAdmin(BasePermission):',
      '    def has_permission(self, request, view):',
      '        return request.user.role == "admin"',
      '',
      'class IsTenantStaff(BasePermission):',
      '    def has_permission(self, request, view):',
      '        return request.user.role == "admin" or request.user.is_owner',
      '',
      'def check_role(user, role):',
      '    return user.role == role',
    ],
    'app/views.py': [
      'from rest_framework import viewsets',
      'from app.permissions import IsTenantAdmin, IsTenantStaff, check_role',
      '',
      'class MemberViewSet(viewsets.ModelViewSet):',
      '    permission_classes = [IsTenantAdmin]',
      '',
      '    def destroy(self, request, pk=None): # @drf-destroy',
      '        return Response(status=204)',
      '',
      'class InviteViewSet(viewsets.ModelViewSet):',
      '    permission_classes = [IsTenantStaff]',
      '',
      '    def destroy(self, request, pk=None): # @drf-disjunctive',
      '        return Response(status=204)',
      '',
      'def remove_member(request, pk): # @py-predicate',
      '    if not check_role(request.user, "admin"):',
      '        raise PermissionDenied()',
      '    return Response(status=204)',
    ],
    'app/routes.py': [
      'from flask import Blueprint, abort',
      'from flask_login import current_user, login_required',
      "bp = Blueprint('orgs', __name__)",
      '',
      "@bp.route('/orgs/<int:org_id>', methods=['DELETE'])",
      '@login_required',
      'def delete_org(org_id):',
      "    if current_user.role != 'admin': # @flask-inline",
      '        abort(403)',
      '    Org.query.get(org_id).delete()',
      "    return '', 204",
      '',
      "@bp.route('/orgs/<int:org_id>', methods=['GET'])",
      '@login_required',
      'def show_org(org_id): # @flask-open',
      '    return Org.query.get(org_id).to_dict()',
    ],
  },
  probes: [
    ['drf-destroy', 'DELETE /members/{pk}', 'sibling'],
    ['drf-disjunctive', 'DELETE /invites/{pk}', 'sibling'],
    ['py-predicate', 'DELETE /members/{pk}', 'sibling'],
    ['flask-inline', 'DELETE /orgs/<int:org_id>', 'target'],
    ['flask-inline', 'DELETE /orgs/<int:org_id>', 'sibling'],
    ['flask-open', 'GET /orgs/<int:org_id>', 'sibling'],
  ],
  golden: [
    'anchor drf-destroy sibling DELETE /members/{pk} -> admin app/views.py:5 destroy',
    'anchor drf-disjunctive sibling DELETE /invites/{pk} -> rejected cross_file_policy_unverified',
    'anchor flask-inline sibling DELETE /orgs/<int:org_id> -> admin app/routes.py:8 delete_org',
    'anchor flask-inline target DELETE /orgs/<int:org_id> -> admin app/routes.py:8 delete_org',
    'anchor flask-open sibling GET /orgs/<int:org_id> -> rejected no_role_guard_ast',
    'anchor py-predicate sibling DELETE /members/{pk} -> admin app/views.py:17 remove_member',
    'guard-level app/routes.py:15 show_org ANY /orgs/<int:org_id> manage authn_only mutation',
    'model files=3 truncated=false',
    'premise whitebox_guard_premise app/routes.py:8 ANY /orgs/<int:org_id> [admin]',
    'premise whitebox_guard_premise app/views.py:11 destroy [owner|admin|staff]',
    'premise whitebox_guard_premise app/views.py:17 remove_member [admin]',
    'premise whitebox_guard_premise app/views.py:5 destroy [admin]',
    'resource python app/routes.py app 1/2 [admin] unguarded=[]',
    'resource python app/views.py app 1/1 [admin] unguarded=[]',
    'resource python app/views.py invite 1/1 [owner|admin|staff] unguarded=[]',
    'resource python app/views.py member 1/1 [admin] unguarded=[]',
    'rule python app/permissions.py:5 has_permission admin has_permission istenantadmin tenant policy_method -',
    'rule python app/permissions.py:9 has_permission admin has_permission istenantstaff tenant policy_method -',
    'rule python app/permissions.py:9 has_permission owner has_permission istenantstaff tenant role_flag -',
    'rule python app/routes.py:8 delete_org admin manage app unknown role_comparison ANY /orgs/<int:org_id>',
    'rule python app/views.py:11 destroy admin IsTenantStaff invite tenant permission_class -',
    'rule python app/views.py:11 destroy owner IsTenantStaff invite tenant permission_class -',
    'rule python app/views.py:11 destroy staff IsTenantStaff invite tenant permission_class -',
    'rule python app/views.py:11 destroy staff manage invite tenant role_flag -',
    'rule python app/views.py:17 remove_member admin manage app unknown role_call -',
    'rule python app/views.py:5 destroy admin IsTenantAdmin member tenant permission_class -',
    'rule python app/views.py:5 destroy admin manage member tenant role_flag -',
    'unguarded ANY /orgs/<int:org_id>',
  ],
}

// ---- Ruby: Rails routes + inherited before_action filters, inline deny-unless predicates, Pundit policies ---------

const RUBY: LanguageFixture = {
  files: {
    'config/routes.rb': [
      'Rails.application.routes.draw do',
      '  namespace :api do',
      '    resources :teams',
      '    resources :widgets, only: [:index, :destroy, :update]',
      '    resources :inboxes, only: [:destroy]',
      '  end',
      'end',
    ],
    'app/controllers/api/base_controller.rb': [
      'class Api::BaseController < ApplicationController',
      '  before_action :authenticate_user!',
      '',
      '  private',
      '',
      '  def check_admin_authorization?',
      '    raise Pundit::NotAuthorizedError unless Current.account_user.administrator? # @rb-filter-body',
      '  end',
      'end',
    ],
    'app/controllers/api/teams_controller.rb': [
      'class Api::TeamsController < Api::BaseController',
      '  before_action :check_admin_authorization?, except: [:index, :show]',
      '',
      '  def index',
      '    @teams = Current.account.teams',
      '  end',
      '',
      '  def show; end',
      '',
      '  def create',
      '    @team = Current.account.teams.create!(team_params)',
      '  end',
      '',
      '  def update',
      '    @team.update!(team_params)',
      '  end',
      '',
      '  def destroy',
      '    @team.destroy!',
      '    head :ok',
      '  end',
      'end',
    ],
    'app/controllers/api/widgets_controller.rb': [
      'class Api::WidgetsController < Api::BaseController',
      '  def index',
      '    @widgets = Widget.all',
      '  end',
      '',
      '  def destroy',
      '    return head :unauthorized unless current_user.administrator? # @rb-inline',
      '    Widget.find(params[:id]).destroy!',
      '  end',
      '',
      '  def update',
      '    return head :unauthorized unless current_user.administrator? || current_user.agent? # @rb-disjunctive',
      '    Widget.find(params[:id]).update!(enabled: true)',
      '  end',
      'end',
    ],
    'app/controllers/api/inboxes_controller.rb': [
      'class Api::InboxesController < Api::BaseController',
      '  def destroy',
      '    @inbox = Inbox.find(params[:id])',
      '    authorize @inbox, :destroy? # @rb-pundit',
      '    @inbox.destroy!',
      '  end',
      'end',
    ],
    'app/policies/inbox_policy.rb': [
      'class InboxPolicy < ApplicationPolicy',
      '  def destroy?',
      '    @account_user.administrator?',
      '  end',
      'end',
    ],
  },
  probes: [
    ['rb-inline', 'DELETE /api/widgets/:id', 'target'],
    ['rb-inline', 'DELETE /api/widgets/:id', 'sibling'],
    ['rb-disjunctive', 'PATCH /api/widgets/:id', 'sibling'],
    ['rb-pundit', 'DELETE /api/inboxes/:id', 'sibling'],
    ['rb-filter-body', 'DELETE /api/teams/:id', 'sibling'],
  ],
  golden: [
    'anchor rb-disjunctive sibling PATCH /api/widgets/:id -> rejected no_role_guard_ast',
    'anchor rb-filter-body sibling DELETE /api/teams/:id -> admin app/controllers/api/base_controller.rb:7 check_admin_authorization',
    'anchor rb-inline sibling DELETE /api/widgets/:id -> admin app/controllers/api/widgets_controller.rb:7 destroy',
    'anchor rb-inline target DELETE /api/widgets/:id -> admin app/controllers/api/widgets_controller.rb:7 destroy',
    'anchor rb-pundit sibling DELETE /api/inboxes/:id -> admin app/controllers/api/inboxes_controller.rb:4 destroy',
    'guard-level app/controllers/api/widgets_controller.rb:11 update PATCH /api/widgets/:id update none mutation',
    'guard-level app/controllers/api/widgets_controller.rb:11 update PUT /api/widgets/:id update none mutation',
    'model files=6 truncated=false',
    'premise whitebox_guard_premise app/controllers/api/inboxes_controller.rb:4 DELETE /api/inboxes/:id [admin]',
    'premise whitebox_guard_premise app/controllers/api/teams_controller.rb:10 POST /api/teams [admin]',
    'premise whitebox_guard_premise app/controllers/api/teams_controller.rb:14 PATCH /api/teams/:id [admin]',
    'premise whitebox_guard_premise app/controllers/api/teams_controller.rb:14 PUT /api/teams/:id [admin]',
    'premise whitebox_guard_premise app/controllers/api/teams_controller.rb:18 DELETE /api/teams/:id [admin]',
    'premise whitebox_guard_premise app/controllers/api/widgets_controller.rb:7 DELETE /api/widgets/:id [admin]',
    'resource ruby app/controllers/api/inboxes_controller.rb inboxes 1/1 [admin] unguarded=[]',
    'resource ruby app/controllers/api/teams_controller.rb teams 4/6 [admin] unguarded=[]',
    'resource ruby app/controllers/api/widgets_controller.rb widgets 1/4 [admin] unguarded=[]',
    'rule ruby app/controllers/api/base_controller.rb:6 check_admin_authorization admin manage base unknown role_call -',
    'rule ruby app/controllers/api/base_controller.rb:7 check_admin_authorization admin manage base tenant role_flag -',
    'rule ruby app/controllers/api/inboxes_controller.rb:4 destroy admin destroy inbox unknown policy_authorize DELETE /api/inboxes/:id',
    'rule ruby app/controllers/api/teams_controller.rb:10 create admin create teams tenant before_action POST /api/teams',
    'rule ruby app/controllers/api/teams_controller.rb:14 update admin update teams tenant before_action PATCH /api/teams/:id',
    'rule ruby app/controllers/api/teams_controller.rb:14 update admin update teams tenant before_action PUT /api/teams/:id',
    'rule ruby app/controllers/api/teams_controller.rb:18 destroy admin delete teams tenant before_action DELETE /api/teams/:id',
    'rule ruby app/controllers/api/widgets_controller.rb:7 destroy admin delete widgets unknown role_flag DELETE /api/widgets/:id',
    'rule ruby app/policies/inbox_policy.rb:3 destroy admin destroy inbox tenant role_flag -',
    'unguarded GET /api/teams',
    'unguarded GET /api/teams/:id',
    'unguarded GET /api/widgets',
    'unguarded PATCH /api/widgets/:id',
    'unguarded PUT /api/widgets/:id',
  ],
}

// ---- Java: Spring @PreAuthorize SpEL, @Secured, JSR-250 @RolesAllowed, authn-only and member-admitting guards -----

const javaMethod = (anns: readonly string[], mapping: string, sig: string): string[] => [
  ...anns.map(a => `    ${a}`),
  `    ${mapping}`,
  `    public void ${sig} {`,
  '        service.run(id);',
  '    }',
]

const JAVA: LanguageFixture = {
  files: {
    'src/main/java/com/acme/web/ProjectController.java': [
      'package com.acme.web;',
      '@RestController',
      '@RequestMapping("/api/projects")',
      'public class ProjectController {',
      ...javaMethod(
        ['@PreAuthorize("hasRole(\'ADMIN\')") // @java-preauth'],
        '@DeleteMapping("/{id}")',
        'delete(@PathVariable long id)',
      ),
      ...javaMethod(
        ['@Secured("ROLE_OWNER") // @java-secured'],
        '@PostMapping("/{id}/transfer")',
        'transfer(long id)',
      ),
      ...javaMethod(
        ['@RolesAllowed("admin") // @java-jsr250'],
        '@PostMapping("/{id}/archive")',
        'archive(long id)',
      ),
      ...javaMethod(
        ['@PreAuthorize("isAuthenticated()") // @java-authn'],
        '@GetMapping("/{id}")',
        'show(long id)',
      ),
      ...javaMethod(
        ["@PreAuthorize(\"hasAnyRole('ADMIN', 'MEMBER')\") // @java-any"],
        '@PutMapping("/{id}")',
        'update(long id)',
      ),
      ...javaMethod([], '@GetMapping', 'list(long id)'),
      '}',
    ],
  },
  probes: [
    ['java-preauth', 'DELETE /api/projects/{id}', 'target'],
    ['java-preauth', 'DELETE /api/projects/{id}', 'sibling'],
    ['java-secured', 'POST /api/projects/{id}/transfer', 'sibling'],
    ['java-jsr250', 'POST /api/projects/{id}/archive', 'sibling'],
    ['java-authn', 'GET /api/projects/{id}', 'sibling'],
    ['java-any', 'PUT /api/projects/{id}', 'sibling'],
  ],
  golden: [
    'anchor java-any sibling PUT /api/projects/{id} -> rejected no_role_guard_ast',
    'anchor java-authn sibling GET /api/projects/{id} -> rejected no_role_guard_ast',
    'anchor java-jsr250 sibling POST /api/projects/{id}/archive -> admin src/main/java/com/acme/web/ProjectController.java:15 archive',
    'anchor java-preauth sibling DELETE /api/projects/{id} -> admin src/main/java/com/acme/web/ProjectController.java:5 delete',
    'anchor java-preauth target DELETE /api/projects/{id} -> admin src/main/java/com/acme/web/ProjectController.java:5 delete',
    'anchor java-secured sibling POST /api/projects/{id}/transfer -> owner src/main/java/com/acme/web/ProjectController.java:10 transfer',
    'guard-level src/main/java/com/acme/web/ProjectController.java:27 update PUT /api/projects/{id} update none mutation',
    'model files=1 truncated=false',
    'premise whitebox_guard_premise src/main/java/com/acme/web/ProjectController.java:10 POST /api/projects/{id}/transfer [owner]',
    'premise whitebox_guard_premise src/main/java/com/acme/web/ProjectController.java:15 POST /api/projects/{id}/archive [admin]',
    'premise whitebox_guard_premise src/main/java/com/acme/web/ProjectController.java:5 DELETE /api/projects/{id} [admin]',
    'resource java src/main/java/com/acme/web/ProjectController.java project 3/6 [owner|admin] unguarded=[]',
    'rule java src/main/java/com/acme/web/ProjectController.java:10 transfer owner create ' +
      'project tenant role_decorator POST /api/projects/{id}/transfer',
    'rule java src/main/java/com/acme/web/ProjectController.java:15 archive admin create ' +
      'project tenant role_decorator POST /api/projects/{id}/archive',
    'rule java src/main/java/com/acme/web/ProjectController.java:5 delete admin delete project ' +
      'tenant role_decorator DELETE /api/projects/{id}',
    'unguarded GET /api/projects/{id}',
    'unguarded PUT /api/projects/{id}',
  ],
}

// ---- PHP: session-traced structural principal guards, dispatch branches, entity / non-exiting negatives ----------

const PHP_HEAD = ['<?php', "require_once(__DIR__ . '/../system/common.php');"]
const PHP: LanguageFixture = {
  files: {
    'system/common.php': [
      '<?php',
      'session_start();',
      "$gCurrentSession = $_SESSION['gCurrentSession'];",
      "$gCurrentUser = new User($gCurrentSession->getValue('ses_usr_id'));",
    ],
    'modules/preferences.php': [
      ...PHP_HEAD,
      "$getMode = admFuncVariableIsValid($_GET, 'mode', 'string');",
      'if (!$gCurrentUser->isAdministrator()) { // @php-admin',
      '    exit;',
      '}',
      'switch ($getMode) {',
      "    case 'save':",
      '        savePrefs();',
      '        break;',
      "    case 'delete':",
      '        if (!$gCurrentUser->editUsers()) { // @php-dispatch',
      '            exit;',
      '        }',
      '        deletePrefs();',
      '        break;',
      '}',
    ],
    'modules/profile.php': [
      ...PHP_HEAD,
      "$getUserId = admFuncVariableIsValid($_GET, 'user_id', 'int');",
      '$user = new User($getUserId);',
      'if (!$gCurrentUser->hasRightEditProfile($user)) { // @php-entity',
      '    exit;',
      '}',
    ],
    'modules/misc.php': [
      ...PHP_HEAD,
      'if (!$gCurrentUser->isAdministrator()) { // @php-no-exit',
      "    logAccess('denied');",
      '}',
      'deleteAll();',
    ],
    'modules/else.php': [
      ...PHP_HEAD,
      'if (!$gCurrentUser->isAdministrator()) { // @php-else',
      "    header('Location: login.php');",
      '} else {',
      '    deleteAll();',
      '}',
    ],
    'app/Http/Controllers/TeamController.php': [
      '<?php',
      'namespace App\\Http\\Controllers;',
      'class TeamController extends Controller',
      '{',
      '    public function destroy(Team $team)',
      '    {',
      "        if (auth()->user()->role !== 'admin') { // @laravel-inline",
      '            abort(403);',
      '        }',
      '        $team->delete();',
      '    }',
      '',
      '    public function show(Team $team)',
      '    {',
      '        return $team;',
      '    }',
      '}',
    ],
  },
  probes: [
    ['php-admin', 'POST /modules/preferences.php', 'target'],
    ['php-dispatch', 'POST /modules/preferences.php?mode=delete', 'target'],
    ['php-dispatch', 'POST /modules/preferences.php?mode=save', 'target'],
    ['php-entity', 'POST /modules/profile.php', 'target'],
    ['php-no-exit', 'POST /modules/misc.php', 'target'],
    ['php-else', 'POST /modules/else.php', 'target'],
    ['laravel-inline', 'DELETE /teams/{team}', 'sibling'],
  ],
  golden: [
    'anchor laravel-inline sibling DELETE /teams/{team} -> admin app/Http/Controllers/TeamController.php:7 destroy',
    'anchor php-admin target POST /modules/preferences.php -> isadministrator modules/preferences.php:4 $gCurrentUser',
    'anchor php-dispatch target POST /modules/preferences.php?mode=delete -> editusers modules/preferences.php:12 $gCurrentUser',
    'anchor php-dispatch target POST /modules/preferences.php?mode=save -> rejected operation_unbound',
    'anchor php-else target POST /modules/else.php -> isadministrator modules/else.php:3 $gCurrentUser',
    'anchor php-entity target POST /modules/profile.php -> rejected entity_binding_guard',
    'anchor php-no-exit target POST /modules/misc.php -> rejected vacuous_guard',
    'guard-level app/Http/Controllers/TeamController.php:13 show manage team (show) manage none mutation',
    'model files=6 truncated=false',
    'premise whitebox_guard_premise app/Http/Controllers/TeamController.php:7 destroy [admin]',
    'resource php app/Http/Controllers/TeamController.php team 1/2 [admin] unguarded=[]',
    'rule php app/Http/Controllers/TeamController.php:7 destroy admin manage team tenant role_comparison -',
  ],
}

// ---- C#: ASP.NET Core [Authorize(Roles|Policy)] attribute chains, [AllowAnonymous] bypass, bare authn -------------

const csAction = (attrs: readonly string[], sig: string): string[] => [
  ...attrs.map(a => `        ${a}`),
  `        public IActionResult ${sig}`,
  '        {',
  '            return Ok();',
  '        }',
]
const CSHARP: LanguageFixture = {
  files: {
    'Controllers/UsersController.cs': [
      'using Microsoft.AspNetCore.Authorization;',
      'using Microsoft.AspNetCore.Mvc;',
      '',
      'namespace App.Controllers',
      '{',
      '    [ApiController]',
      '    [Route("api/[controller]")]',
      '    [Authorize(Roles = "Admin")] // @cs-class-roles',
      '    public class UsersController : ControllerBase',
      '    {',
      ...csAction(['[HttpGet]'], 'List()'),
      ...csAction(['[HttpDelete("{id:int}")]'], 'Delete(int id)'),
      ...csAction(['[AllowAnonymous]', '[HttpGet("stats")]'], 'PublicStats()'),
      '    }',
      '}',
    ],
    'Controllers/BillingController.cs': [
      'using Microsoft.AspNetCore.Authorization;',
      'using Microsoft.AspNetCore.Mvc;',
      '',
      'namespace App.Controllers',
      '{',
      '    [ApiController]',
      '    [Route("api/billing")]',
      '    [Authorize]',
      '    public class BillingController : ControllerBase',
      '    {',
      ...csAction(['[HttpGet("invoices")]'], 'Invoices()'),
      ...csAction(
        ['[Authorize(Policy = "OwnerOnly")] // @cs-policy', '[HttpPost("plan")]'],
        'ChangePlan()',
      ),
      ...csAction(
        ['[Authorize(Roles = "Admin,Member")] // @cs-any', '[HttpPut("seats")]'],
        'Seats()',
      ),
      '    }',
      '}',
    ],
    'Program.cs': [
      'var builder = WebApplication.CreateBuilder(args);',
      'builder.Services.AddAuthorization(options =>',
      '{',
      '    options.AddPolicy("OwnerOnly", p => p.RequireRole("Owner"));',
      '});',
    ],
  },
  probes: [
    ['cs-class-roles', 'DELETE /api/Users/:id', 'sibling'],
    ['cs-policy', 'POST /api/billing/plan', 'sibling'],
    ['cs-any', 'PUT /api/billing/seats', 'sibling'],
  ],
  golden: [
    'anchor cs-any sibling PUT /api/billing/seats -> rejected no_role_guard_ast',
    'anchor cs-class-roles sibling DELETE /api/Users/:id -> admin Controllers/UsersController.cs:8 List',
    'anchor cs-policy sibling POST /api/billing/plan -> owner Controllers/BillingController.cs:16 ChangePlan',
    'guard-level Controllers/BillingController.cs:12 Invoices GET /api/billing/invoices read none privileged_read',
    'guard-level Controllers/BillingController.cs:24 Seats PUT /api/billing/seats update weak_perm mutation',
    'guard-level Controllers/UsersController.cs:23 PublicStats GET /api/Users/stats read none privileged_read',
    'model files=3 truncated=false',
    'premise whitebox_guard_premise Controllers/BillingController.cs:16 POST /api/billing/plan [owner]',
    'premise whitebox_guard_premise Controllers/UsersController.cs:8 DELETE /api/Users/:id [admin]',
    'premise whitebox_guard_premise Controllers/UsersController.cs:8 GET /api/Users [admin]',
    'resource csharp Controllers/BillingController.cs billing 2/3 [owner] unguarded=[]',
    'resource csharp Controllers/UsersController.cs users 2/3 [admin] unguarded=[]',
    'rule csharp Controllers/BillingController.cs:16 ChangePlan owner policy:OwnerOnly billing ' +
      'unknown role_decorator POST /api/billing/plan',
    'rule csharp Controllers/BillingController.cs:22 Seats permission roles:\"Admin,Member\" ' +
      'billing tenant permission_decorator PUT /api/billing/seats',
    'rule csharp Controllers/UsersController.cs:8 Delete admin delete users unknown role_decorator DELETE /api/Users/:id',
    'rule csharp Controllers/UsersController.cs:8 List admin read users unknown role_decorator GET /api/Users',
    'unguarded GET /api/Users/stats',
    'unguarded GET /api/billing/invoices',
  ],
}

const FIXTURES: Readonly<Record<string, LanguageFixture>> = {
  go: GO,
  python: PYTHON,
  ruby: RUBY,
  java: JAVA,
  php: PHP,
  csharp: CSHARP,
}

describe('C61 parity goldens: polyglot policy model + guard-anchor verdicts frozen at HEAD', () => {
  for (const [lang, fx] of Object.entries(FIXTURES)) {
    it(`${lang}: model rules / premises / leads and anchor verdicts match the HEAD golden`, () => {
      assert.deepEqual(snapshotOf(fx), [...fx.golden].sort())
    })
  }

  it('every golden is non-trivial: at least one premise or verified anchor and one rejection per language', () => {
    for (const [lang, fx] of Object.entries(FIXTURES)) {
      assert.ok(
        fx.golden.some(
          l => l.startsWith('premise ') || (l.startsWith('anchor ') && !l.includes(' rejected ')),
        ),
        `${lang}: golden pins no positive verdict`,
      )
      assert.ok(
        fx.golden.some(l => l.includes(' -> rejected ')),
        `${lang}: golden pins no rejection`,
      )
    }
  })
})
