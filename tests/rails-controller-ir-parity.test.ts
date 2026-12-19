/**
 * Rails controller grammar read from the Ruby syntax IR (`policy-ruby-routes.ts`): `before_action` / `skip_before_action`
 * filters (multi-line, parenthesized, `prepend_`, `only:` / `except:`, conditional, inherited through a concern's
 * `included do`), Pundit `authorize` (explicit query, constant / symbol records, the `alias` keyword, `super(Model)` and
 * a bare `super` delegation), `private` section visibility, and the fail-closed `unprovenHaltingDeny` port: a halting
 * filter whose condition is not a literal role (an opaque predicate, a `case`, a bang-helper hop, a `return if` admit)
 * stays a checked `policy_authorize` marker and is never read as cleanly unguarded; existence-only filters stay clean.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import {
  applyRailsRouteTable,
  type RubyUnitShape,
} from '../src/server/discovery/audit/policy-ruby-routes.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

const ROUTES = `Rails.application.routes.draw do\n  resources :widgets, only: [:index, :show, :create, :destroy]\nend`
const CTRL = 'app/controllers/widgets_controller.rb'
const APP_CTRL = `class ApplicationController < ActionController::Base\nend`
const ACTIONS = ['index', 'show', 'create', 'destroy'] as const

/**
 * Bind the widgets routes onto `controller` (plus `extra` files) and summarize each action:
 * `<action> <route | unbound> <kind[roles]>...`.
 */
function bind(
  controller: readonly string[],
  extra: Readonly<Record<string, string>> = {},
): string[] {
  const text = controller.join('\n')
  const lines = controller.map(l => l.trim())
  const units: RubyUnitShape[] = ACTIONS.flatMap(name => {
    const k = lines.findIndex(l => new RegExp(`^(?:\\w+ )?def ${name}\\b`).test(l))
    return k < 0
      ? []
      : [{ name, lang: 'ruby', file: CTRL, start: k + 1, handlerLike: false, guards: [] }]
  })
  const files = [
    { rel: 'config/routes.rb', ext: '.rb', text: ROUTES },
    { rel: 'app/controllers/application_controller.rb', ext: '.rb', text: APP_CTRL },
    { rel: CTRL, ext: '.rb', text },
    ...Object.entries(extra).map(([rel, t]) => ({ rel, ext: '.rb', text: t })),
  ]
  applyRailsRouteTable(units, files, syntaxOf, n => (n.includes('admin') ? ['admin'] : []))
  return units.map(
    u =>
      `${u.name} ${u.routeHint ?? 'unbound'}${u.guards.map(g => ` ${g.kind}[${g.roles.join('|')}]`).join('')}`,
  )
}
const ctrl = (...body: string[]): string[] => [
  'class WidgetsController < ApplicationController',
  ...body.map(l => `  ${l}`),
  'end',
]
const ACTION_DEFS = ['def index; end', 'def show; end', 'def create; end', 'def destroy; end']
const ADMIN_GATE = ['def require_admin', '  head :forbidden unless current_user.admin?', 'end']

test('before_action: parenthesized multi-line, prepend_, only: symbol / %i list, skip and if: conditions', () => {
  assert.deepEqual(
    bind(
      ctrl(
        'before_action(',
        '  :require_admin,',
        '  only: %i[destroy]',
        ')',
        'prepend_before_action :require_admin, only: :create',
        ...ACTION_DEFS,
        'private',
        ...ADMIN_GATE,
      ),
    ),
    [
      'index GET /widgets',
      'show GET /widgets/:id',
      'create POST /widgets before_action[admin]',
      'destroy DELETE /widgets/:id before_action[admin]',
    ],
  )
  assert.deepEqual(
    bind(
      ctrl(
        'before_action :require_admin',
        'skip_before_action :require_admin, except: [:destroy]',
        'before_action :require_admin, only: [:show], if: :strict_mode?',
        ...ACTION_DEFS,
        'private',
        ...ADMIN_GATE,
      ),
    ),
    [
      'index GET /widgets',
      'show GET /widgets/:id policy_authorize[]', // conditional: a checked marker, never a role premise
      'create POST /widgets',
      'destroy DELETE /widgets/:id before_action[admin]',
    ],
  )
})

test('before_action declared in a concern `included do` block is inherited through `include`', () => {
  const concern = [
    'module AdminGate',
    '  extend ActiveSupport::Concern',
    '  included do',
    '    before_action :require_admin, except: :index',
    '  end',
    '  private',
    ...ADMIN_GATE.map(l => `  ${l}`),
    'end',
  ].join('\n')
  assert.deepEqual(
    bind(ctrl('include AdminGate', ...ACTION_DEFS), {
      'app/controllers/concerns/admin_gate.rb': concern,
    }),
    [
      'index GET /widgets',
      'show GET /widgets/:id before_action[admin]',
      'create POST /widgets before_action[admin]',
      'destroy DELETE /widgets/:id before_action[admin]',
    ],
  )
})

test('filter targets defined inside `included do` and class-level `if` branches are indexed (never unguarded)', () => {
  const concern = [
    'module AdminGate',
    '  extend ActiveSupport::Concern',
    '  included do',
    '    before_action :require_admin, except: :index',
    '    private',
    ...ADMIN_GATE.map(l => `    ${l}`),
    '  end',
    'end',
  ].join('\n')
  assert.deepEqual(
    bind(ctrl('include AdminGate', ...ACTION_DEFS), {
      'app/controllers/concerns/admin_gate.rb': concern,
    }),
    [
      'index GET /widgets',
      'show GET /widgets/:id before_action[admin]',
      'create POST /widgets before_action[admin]',
      'destroy DELETE /widgets/:id before_action[admin]',
    ],
  )
  assert.deepEqual(
    bind(
      ctrl(
        'before_action :require_admin, only: [:destroy]',
        'def index; end',
        'def destroy; end',
        'private',
        'if Rails.env.production?',
        ...ADMIN_GATE.map(l => `  ${l}`),
        '  def show; end', // a private-section definition: never a routed action
        'end',
      ),
    ),
    ['index GET /widgets', 'show unbound', 'destroy DELETE /widgets/:id before_action[admin]'],
  )
})

test('Pundit authorize: explicit query, constant and symbol records, keyword `alias`, unresolved policy marker', () => {
  const policy = [
    'class WidgetPolicy < ApplicationPolicy',
    '  def manage?',
    '    return true if user.admin?',
    '    user.admin? && record.open?',
    '  end',
    '  def index?; true; end',
    '  alias destroy? manage?',
    'end',
  ].join('\n')
  assert.deepEqual(
    bind(
      ctrl(
        'def index; authorize Widget; end',
        'def show',
        '  @widget = Widget.find(params[:id])',
        '  authorize @widget, :manage?',
        'end',
        'def create; authorize :dashboard; end',
        'def destroy; authorize ::Widget; end',
      ),
      { 'app/policies/widget_policy.rb': policy },
    ),
    [
      'index GET /widgets policy_authorize[]', // `index? -> true` is member-open: checked, no role
      'show GET /widgets/:id policy_authorize[admin]',
      'create POST /widgets policy_authorize[]', // no DashboardPolicy indexed: checked marker only
      'destroy DELETE /widgets/:id policy_authorize[admin]', // `alias destroy? manage?`
    ],
  )
})

test('super delegation: `super(Model)` carries its record; a bare `super` (dropped by the lowering) still hops', () => {
  const base = [
    'class ApplicationController < ActionController::Base',
    '  private',
    '  def check_authorization(model = nil)',
    '    model ||= controller_name.classify.constantize',
    '    authorize(model)',
    '  end',
    ...ADMIN_GATE.map(l => `  ${l}`),
    'end',
  ].join('\n')
  const policies = {
    'app/policies/gadget_policy.rb': 'class GadgetPolicy\n  def destroy?; user.admin?; end\nend',
    'app/policies/widget_policy.rb': 'class WidgetPolicy\n  def destroy?; true; end\nend',
  }
  const rows = (filter: string, override: string[]): string[] =>
    bind(
      ctrl(`before_action :${filter}, only: [:destroy]`, ...ACTION_DEFS, 'private', ...override),
      {
        'app/controllers/application_controller.rb': base,
        ...policies,
      },
    ).filter(r => r.startsWith('destroy'))
  assert.deepEqual(
    rows('check_authorization', ['def check_authorization', '  super(Gadget)', 'end']),
    ['destroy DELETE /widgets/:id policy_authorize[admin]'],
  )
  assert.deepEqual(rows('check_authorization', []), [
    'destroy DELETE /widgets/:id policy_authorize[]',
  ])
  assert.deepEqual(rows('require_admin', ['def require_admin', '  super', 'end']), [
    'destroy DELETE /widgets/:id before_action[admin]',
  ])
})

test('private section visibility: private and `private def` actions are never bound as routed handlers', () => {
  assert.deepEqual(
    bind(
      ctrl(
        'def index; end',
        'public def show; end',
        'private def create; end',
        'private',
        'def destroy; end',
      ),
    ),
    [
      'index GET /widgets',
      'show GET /widgets/:id policy_authorize[]',
      'create unbound',
      'destroy unbound',
    ],
  )
})

test('unprovenHaltingDeny (fail closed): halting filters without a literal role stay checked markers', () => {
  const gate = (...body: string[]): string =>
    bind(
      ctrl(
        'before_action :gate, only: [:destroy]',
        ...ACTION_DEFS,
        'private',
        'def gate',
        ...body.map(l => `  ${l}`),
        'end',
        'def verify_clearance!',
        '  raise Forbidden unless current_user.clearance_ok?',
        'end',
      ),
    ).find(r => r.startsWith('destroy'))!
  const MARKER = 'destroy DELETE /widgets/:id policy_authorize[]'
  const CLEAN = 'destroy DELETE /widgets/:id'
  assert.equal(
    gate('head :forbidden unless helpers.cleared?(current_user)'),
    MARKER,
    'opaque predicate',
  )
  assert.equal(
    gate('case current_user.tier', 'when :basic then head :forbidden', 'end'),
    MARKER,
    'case',
  )
  assert.equal(gate('verify_clearance!'), MARKER, 'bare bang-helper hop (opaque call)')
  assert.equal(
    gate('return if current_user.sharing_enabled?', 'head :forbidden'),
    MARKER,
    'admit + halt',
  )
  assert.equal(
    gate(
      'unless current_user.may?(:x)',
      "  flash[:alert] = 'no'",
      '  redirect_to root_path',
      'end',
    ),
    MARKER,
  )
  assert.equal(gate('head :forbidden unless current_user.admin?'), `${CLEAN} before_action[admin]`)
  assert.equal(
    gate('head :unauthorized unless current_user'),
    CLEAN,
    'identity existence is not a restriction',
  )
  assert.equal(
    gate('@w = Widget.find_by(id: 1)', 'head :not_found unless @w'),
    CLEAN,
    'record existence',
  )
  assert.equal(gate('@seen = true'), CLEAN, 'no halt at all')
})

test('fail closed: a wrapped `private def` filter body or a class with parse errors is an unproven guard', () => {
  const wrapped = bind(
    ctrl(
      'before_action :gate, only: [:destroy]',
      ...ACTION_DEFS,
      'private def gate',
      '  head :forbidden unless current_user.admin?',
      'end',
    ),
  )
  assert.equal(
    wrapped.find(r => r.startsWith('destroy')),
    'destroy DELETE /widgets/:id policy_authorize[]',
  )
  // A recovered parse error inside the class: every action of the chain keeps an unproven marker.
  const local = bind(
    ctrl('before_action :gate', ...ACTION_DEFS, 'private', 'def gate', '  @@', 'end'),
  )
  assert.deepEqual(local, [
    'index GET /widgets policy_authorize[]',
    'show GET /widgets/:id policy_authorize[]',
    'create POST /widgets policy_authorize[]',
    'destroy DELETE /widgets/:id policy_authorize[]',
  ])
  // An unrecoverable file lowers no class at all: nothing binds (the route IR's fail-closed rule), nothing is guessed.
  const lost = bind(ctrl('def index; end', 'def show; end', 'def create', '  x = (1 +', 'end'))
  assert.deepEqual(lost.slice(0, 2), ['index unbound', 'show unbound'])
})
