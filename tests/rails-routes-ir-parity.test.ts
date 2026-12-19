/**
 * Rails `routes.rb` route table read from the Ruby syntax IR (`policy-ruby-route-ir.ts`): parity with the route
 * fixtures the line grammar resolved, heredoc / string / comment text never becomes a route, and every unreadable
 * read option (`only:` / `except:` / `path:` / `to:` / `controller:` / `module:`), splat, or parse failure yields
 * no binding for that call or anything nested under it (fail closed, never guessed).
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import { collectRailsRouteTable } from '../src/server/discovery/audit/policy-ruby-route-ir.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

/** Sorted `controller#action METHOD /path` rows of one routes file. */
const tableOf = (lines: readonly string[], rel = 'config/routes.rb'): string[] =>
  collectRailsRouteTable([{ rel, ext: '.rb', text: lines.join('\n') }], syntaxOf)
    .map(b => `${b.controller}#${b.action} ${b.method} ${b.path}`)
    .sort()
const draw = (...body: string[]): string[] => [
  'Rails.application.routes.draw do',
  ...body.map(l => `  ${l}`),
  'end',
]

test('parity: the C61 golden Ruby routes fixture (incl. a one-element `only:` list) resolves every action', () => {
  assert.deepEqual(
    tableOf(
      draw(
        'namespace :api do',
        '  resources :teams',
        '  resources :widgets, only: [:index, :destroy, :update]',
        '  resources :inboxes, only: [:destroy]',
        'end',
      ),
    ),
    [
      'api/inboxes#destroy DELETE /api/inboxes/:id',
      'api/teams#create POST /api/teams',
      'api/teams#destroy DELETE /api/teams/:id',
      'api/teams#edit GET /api/teams/:id/edit',
      'api/teams#index GET /api/teams',
      'api/teams#new GET /api/teams/new',
      'api/teams#show GET /api/teams/:id',
      'api/teams#update PATCH /api/teams/:id',
      'api/teams#update PUT /api/teams/:id',
      'api/widgets#destroy DELETE /api/widgets/:id',
      'api/widgets#index GET /api/widgets',
      'api/widgets#update PATCH /api/widgets/:id',
      'api/widgets#update PUT /api/widgets/:id',
    ],
  )
})

test('parity: multiline namespace / resources / member / collection / rocket routes; heredoc content emits nothing', () => {
  const rows = tableOf([
    `Rails.application.routes.draw do`,
    `  # admin area (comments never become routes): resources :comment_ghosts`,
    `  namespace :admin,`,
    `            path: 'manage' do # trailing comment`,
    `    resources :users,`,
    `              only: %i[index show update],`,
    `              param: :uid,`,
    `              constraints: {`,
    `                uid: /\\d+/,`,
    `              } do`,
    `      member do`,
    `        post :lock # do end`,
    `      end`,
    `      collection { get :export }`,
    `      get 'stats', on: :collection, as: <<~NAME.strip`,
    `        user_stats # resources :ghosts`,
    `      NAME`,
    `    end`,
    `  end`,
    `  resources :reports, except: %w[destroy]`,
    `  get 'about' => 'pages#about'`,
    `end`,
  ])
  assert.deepEqual(rows, [
    'admin/users#export GET /manage/users/export',
    'admin/users#index GET /manage/users',
    'admin/users#lock POST /manage/users/:uid/lock',
    'admin/users#show GET /manage/users/:uid',
    'admin/users#update PATCH /manage/users/:uid',
    'admin/users#update PUT /manage/users/:uid',
    'pages#about GET /about',
    'reports#create POST /reports',
    'reports#edit GET /reports/:id/edit',
    'reports#index GET /reports',
    'reports#new GET /reports/new',
    'reports#show GET /reports/:id',
    'reports#update PATCH /reports/:id',
    'reports#update PUT /reports/:id',
  ])
})

test('parity: scope / controller / singular resource / on: / match via: / root / if-else / concern', () => {
  const rows = tableOf(
    draw(
      "root to: 'dashboard#index'",
      "scope '/v2', module: :v2 do",
      "  resource :profile, only: [:show, :update], controller: 'me'",
      '  controller :health do',
      "    get 'ping', action: :ping",
      '  end',
      'end',
      'resources :posts, only: [] do',
      '  post :publish, on: :member',
      '  delete :destroy, on: :collection',
      'end',
      "match 'hooks/:id(.:format)', to: 'hooks#receive', via: [:get, :post]",
      'if Rails.env.development?',
      "  get 'dev' => 'dev#index'",
      'else',
      "  get 'prod', to: 'prod#index'",
      'end',
      'concern :commentable do',
      '  resources :comments',
      'end',
    ),
  )
  assert.deepEqual(rows, [
    'dashboard#index GET /',
    'dev#index GET /dev',
    'hooks#receive GET /hooks/:id',
    'hooks#receive POST /hooks/:id',
    'posts#destroy DELETE /posts',
    'posts#publish POST /posts/:id/publish',
    'prod#index GET /prod',
    'v2/health#ping GET /v2/ping',
    'v2/me#show GET /v2/profile',
    'v2/me#update PATCH /v2/profile',
    'v2/me#update PUT /v2/profile',
  ])
})

test('heredocs, string literals, and comments that spell route DSL emit zero routes', () => {
  assert.deepEqual(
    tableOf(
      draw(
        'NOTE = <<~RUBY',
        '  resources :ghosts',
        "  get 'haunt' => 'ghosts#haunt'",
        'RUBY',
        'puts "resources :phantoms"',
        "desc = %q(namespace :x do get 'y' => 'z#y' end)",
        '# resources :comment_ghosts',
      ),
    ),
    [],
  )
})

test('fail closed: a non-literal read option emits no binding for its call or anything nested under it', () => {
  const kept = 'ok#index GET /ok'
  const cases: ReadonlyArray<readonly [string, readonly string[]]> = [
    ['only: constant', ['resources :a, only: ONLY_ACTIONS do', '  get :nested', 'end']],
    ['except: call', ['resources :a, except: skipped(:destroy)']],
    ['path: interpolation', ['namespace :api, path: "v#{VERSION}" do', '  resources :b', 'end']],
    ['to: call', ["get 'go', to: redirect('/elsewhere')"]],
    ['to: constant', ["get 'go', to: TARGET"]],
    ['controller: variable', ['resources :a, controller: ctrl']],
    ['module: variable', ['scope module: mod do', "  get 'p', to: 'c#a'", 'end']],
    ['positional name', ['resources resource_name do', "  get 'p', to: 'c#a'", 'end']],
    ['splat options', ['resources :a, **opts']],
  ]
  for (const [label, body] of cases) {
    assert.deepEqual(
      tableOf(draw('resources :ok, only: :index', ...body)),
      [kept],
      `${label}: only the literal sibling route survives`,
    )
  }
})

test('fail closed: parse-error regions or a file without syntax IR yield no binding at all', () => {
  assert.deepEqual(
    tableOf(
      draw('resources :ok, only: :index', 'resources :broken, only: [:index', "get 'x' => 'y#x'"),
    ),
    [],
  )
  const files = [{ rel: 'config/routes.rb', ext: '.rb', text: draw('resources :ok').join('\n') }]
  assert.deepEqual(
    collectRailsRouteTable(files, () => null),
    [],
  )
})

test('only Rails routes files are read, and bindings carry the call line', () => {
  const body = draw('resources :ok, only: :index')
  assert.deepEqual(tableOf(body, 'app/models/routes.rb'), [])
  assert.deepEqual(tableOf(body, 'engines/blog/config/routes/admin.rb'), ['ok#index GET /ok'])
  const [b] = collectRailsRouteTable(
    [{ rel: 'config/routes.rb', ext: '.rb', text: body.join('\n') }],
    syntaxOf,
  )
  assert.deepEqual([b?.file, b?.line], ['config/routes.rb', 2])
})
