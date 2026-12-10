/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for C49 Move 3: the guard-anchor verifier reads ONE run-cached whole-repo
 * policy context, so a polyglot controller guard whose role lives in another file resolves through exact, structurally
 * verified linkage, and every disjunctive or unrelated cross-file policy fails closed (0 FP):
 *   (a) Rails Pundit `authorize @webhook` -> `WebhookPolicy#create?`, a DRF `permission_classes` class and a Go
 *       `r.With(RequireAdmin)` middleware, each admin-only, verify `admin` and fire `cross_file_policy_verified`;
 *   (b) `c49_fp_cross_file_policy_disjunctive_or_unrelated`: the same chains granting `admin || agent` (connective,
 *       literal role set, literal-`true` alternative grant) bind nothing;
 *   (c) an unrelated sibling policy (`BillingPolicy#destroy?` beside `POST /messages`) binds nothing, from either the
 *       controller or the policy file;
 *   (d) the port extracts the whole-repo context once and reuses it across verify / resolve calls.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  CAM_GUARD_CROSS_FILE_POLICY_VERIFIED,
  CAM_GUARD_POLICY_MODEL_EXTRACTED,
  camGuardAnchorPortOf,
  type CamGuardAnchorCounter,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

type Grant = 'admin_only' | 'or_connective' | 'role_set' | 'alt_true_grant'

function repo(t: TestContext, files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'c49-xfile-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(join(root, dirname(rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

const RAILS_CONTROLLERS = {
  'config/routes.rb': [
    'Rails.application.routes.draw do',
    '  resources :webhooks, only: [:index, :create]',
    '  resources :messages, only: [:create]',
    'end',
  ],
  'app/controllers/webhooks_controller.rb': [
    'class WebhooksController < ApplicationController',
    '  def index',
    '    render json: Webhook.all',
    '  end',
    '',
    '  def create', // 6
    '    @webhook = Webhook.new(webhook_params)',
    '    authorize @webhook', // 8
    '    @webhook.save!',
    '    render json: @webhook',
    '  end',
    'end',
  ],
  'app/controllers/messages_controller.rb': [
    'class MessagesController < ApplicationController',
    '  def create', // 2
    '    @message = Message.new(message_params)',
    '    authorize @message',
    '    @message.save!',
    '    render json: @message',
    '  end',
    'end',
  ],
  'app/policies/billing_policy.rb': [
    'class BillingPolicy < ApplicationPolicy',
    '  def destroy?',
    '    @user.admin?', // 3
    '  end',
    'end',
  ],
}

function railsRepo(t: TestContext, grant: Grant): string {
  const body: Record<Grant, readonly string[]> = {
    admin_only: ['    @user.admin?'],
    or_connective: ['    @user.admin? || @user.agent?'],
    role_set: ['    %w[admin agent].include?(@user.role)'],
    alt_true_grant: ['    return true if @user.agent?', '    @user.admin?'],
  }
  return repo(t, {
    ...RAILS_CONTROLLERS,
    'app/policies/webhook_policy.rb': [
      'class WebhookPolicy < ApplicationPolicy',
      '  def create?',
      ...body[grant],
      '  end',
      'end',
    ],
  })
}

function drfRepo(t: TestContext, grant: Grant): string {
  const body: Record<Grant, readonly string[]> = {
    admin_only: ["        return request.user.role == 'admin'"],
    or_connective: ["        return request.user.role == 'admin' or request.user.role == 'agent'"],
    role_set: ["        return request.user.role in ('admin', 'agent')"],
    alt_true_grant: [
      "        if request.user.role == 'agent':",
      '            return True',
      "        return request.user.role == 'admin'",
    ],
  }
  return repo(t, {
    'api/views.py': [
      'from rest_framework import viewsets',
      'from .permissions import IsTenantAdmin',
      '',
      '',
      'class WebhookViewSet(viewsets.ModelViewSet):',
      '    permission_classes = [IsTenantAdmin]',
      '',
      '    def create(self, request):', // 8
      "        return Response({'ok': True})",
    ],
    'api/permissions.py': [
      'from rest_framework.permissions import BasePermission',
      '',
      '',
      'class IsTenantAdmin(BasePermission):',
      '    def has_permission(self, request, view):',
      ...body[grant],
    ],
  })
}

function goRepo(t: TestContext, grant: Grant): string {
  const cond: Record<Grant, readonly string[]> = {
    admin_only: ['\t\tif userOf(r).Role != "admin" {'],
    or_connective: ['\t\tif userOf(r).Role != "admin" && userOf(r).Role != "agent" {'],
    role_set: ['\t\tif !slices.Contains([]string{"admin", "agent"}, userOf(r).Role) {'],
    alt_true_grant: [
      '\t\tif userOf(r).Role == "agent" {',
      '\t\t\tnext.ServeHTTP(w, r)',
      '\t\t\treturn',
      '\t\t}',
      '\t\tif userOf(r).Role != "admin" {',
    ],
  }
  return repo(t, {
    'internal/http/routes.go': [
      'package http',
      '',
      'func Routes(r chi.Router, h *Handler) {',
      '\tr.With(RequireAdmin).Post("/webhooks", h.CreateWebhook)', // 4
      '}',
      '',
      'func (h *Handler) CreateWebhook(w http.ResponseWriter, r *http.Request) {', // 7
      '\tw.WriteHeader(201)',
      '}',
    ],
    'internal/http/middleware.go': [
      'package http',
      '',
      'func RequireAdmin(next http.Handler) http.Handler {',
      '\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
      ...cond[grant],
      '\t\t\thttp.Error(w, "forbidden", 403)',
      '\t\t\treturn',
      '\t\t}',
      '\t\tnext.ServeHTTP(w, r)',
      '\t})',
      '}',
    ],
  })
}

const CHAINS = [
  {
    name: 'Rails Pundit WebhookPolicy#create?',
    build: railsRepo,
    anchor: 'app/controllers/webhooks_controller.rb:6',
  },
  { name: 'DRF permission_classes IsTenantAdmin', build: drfRepo, anchor: 'api/views.py:8' },
  {
    name: 'Go r.With(RequireAdmin) middleware',
    build: goRepo,
    anchor: 'internal/http/routes.go:7',
  },
] as const

function portOf(root: string) {
  const counters: CamGuardAnchorCounter[] = []
  const port = camGuardAnchorPortOf(root, c => void counters.push(c))
  assert.equal(port.kind, 'mounted')
  if (port.kind !== 'mounted') throw new Error('unreachable')
  const verify = (anchor: string, operationKey = 'POST /webhooks') =>
    port.verify({ anchor, operationKey, scope: 'target' })
  return { port, verify, counters }
}

describe('C49 Move 3: cross-file policy guard anchors over the run-cached whole-repo policy model', () => {
  for (const chain of CHAINS) {
    it(`(a) ${chain.name}: an admin-only cross-file policy verifies admin`, t => {
      const { verify, counters } = portOf(chain.build(t, 'admin_only'))
      const res = verify(chain.anchor)
      assert.ok(res.verified, `${chain.anchor}: ${JSON.stringify(res)}`)
      assert.equal(res.requiredRole, 'admin')
      assert.match(res.guardPattern, / -> \S+:\d+ \(admin\)$/)
      assert.ok(counters.filter(c => c === CAM_GUARD_CROSS_FILE_POLICY_VERIFIED).length > 0)
    })

    for (const grant of ['or_connective', 'role_set', 'alt_true_grant'] as const) {
      it(`(b) c49_fp_cross_file_policy_disjunctive_or_unrelated: ${chain.name} granting admin|agent (${grant}) fails closed`, t => {
        const { verify, counters } = portOf(chain.build(t, grant))
        const res = verify(chain.anchor)
        assert.equal(res.verified, false, JSON.stringify(res))
        assert.ok(
          !res.verified &&
            ['cross_file_policy_unverified', 'no_role_guard_ast'].includes(res.reason),
        )
        assert.equal(counters.includes(CAM_GUARD_CROSS_FILE_POLICY_VERIFIED), false)
      })
    }
  }

  it('(c) an unrelated sibling policy (BillingPolicy#destroy?) never guards POST /messages', t => {
    const { verify, port } = portOf(railsRepo(t, 'admin_only'))
    assert.deepEqual(verify('app/controllers/messages_controller.rb:2', 'POST /messages'), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
    assert.deepEqual(verify('app/policies/billing_policy.rb:3', 'POST /messages'), {
      verified: false,
      reason: 'cross_file_policy_unverified',
    })
    assert.deepEqual(port.resolve({ operationKey: 'POST /messages' }), {
      kind: 'unresolved',
      reason: 'no_verified_route_guard',
    })
    // The routed controller chain is what binds a policy method: WebhookPolicy#create? only for POST /webhooks.
    assert.equal(verify('app/policies/webhook_policy.rb:3', 'POST /messages').verified, false)
    assert.equal(verify('app/policies/webhook_policy.rb:3', 'POST /webhooks').verified, true)
  })

  it('(d) the port extracts the whole-repo policy context once and reuses it across calls', t => {
    const { verify, port, counters } = portOf(railsRepo(t, 'admin_only'))
    const auto = port.resolve({ operationKey: 'POST /webhooks' })
    assert.equal(auto.kind, 'resolved', JSON.stringify(auto))
    assert.equal(auto.kind === 'resolved' && auto.verdict.requiredRole, 'admin')
    for (let i = 0; i < 3; i += 1)
      assert.equal(verify('app/controllers/webhooks_controller.rb:6').verified, true)
    port.resolve({ operationKey: 'POST /messages' })
    assert.equal(counters.filter(c => c === CAM_GUARD_POLICY_MODEL_EXTRACTED).length, 1)
    assert.equal(counters.filter(c => c === CAM_GUARD_CROSS_FILE_POLICY_VERIFIED).length, 4)
  })
})
