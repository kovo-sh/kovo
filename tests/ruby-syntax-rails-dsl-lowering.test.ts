/**
 * Ruby grammar spec: the Rails routing DSL lowers to plain syntax IR through Tree-sitter, never through line text.
 * Multiline `namespace` / `resources` / `member do` blocks, keyword options split across lines, comments, heredoc
 * arguments, and `%i[...]` / `%w[...]` option lists become nested call / closure trees whose option keys are literal
 * names (`hash_key_symbol` lowers as a string, never `Opaque`), so a route-table consumer reads structure, not text.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import type {
  Arg,
  Expr,
  ParsedSyntaxFile,
  Stmt,
} from '../src/server/discovery/syntax/polyglot-ir.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

const lower = (rel: string, lines: readonly string[]): ParsedSyntaxFile => {
  const sf = syntaxOf({ rel, ext: '.rb', text: lines.join('\n') })
  assert.ok(sf, `${rel} lowers to syntax IR`)
  assert.deepEqual(sf.errorSpans, [], `${rel} parses without error regions`)
  return sf
}
type Call = Extract<Expr, { kind: 'call' }>
type Func = Extract<Expr, { kind: 'func' }>
const callOf = (s: Stmt | undefined): Call => {
  assert.ok(s?.kind === 'expr' && s.expr.kind === 'call', 'statement is a call')
  return s.expr
}
const calleeName = (c: Call): string => (c.callee.kind === 'ident' ? c.callee.name : '?')
const blockOf = (c: Call): Func => {
  const last = c.args.at(-1)?.value
  assert.ok(last?.kind === 'func', `${calleeName(c)} carries a do-block`)
  return last
}
/** Literal name of a string / symbol expression. */
const nameOf = (e: Expr): string | undefined =>
  e.kind === 'string' ? e.value : e.kind === 'symbol' ? e.name : undefined
/** `key: value` options of a call: keys must be literal names, never opaque. */
const optionsOf = (args: readonly Arg[]): Record<string, Expr> =>
  Object.fromEntries(
    args.flatMap(a =>
      a.value.kind === 'binary' && (a.value.op === ':' || a.value.op === '=>')
        ? [[nameOf(a.value.left) ?? `<${a.value.left.kind}>`, a.value.right]]
        : [],
    ),
  )
const names = (e: Expr | undefined): string[] =>
  e === undefined
    ? []
    : e.kind === 'list'
      ? e.items.flatMap(i => nameOf(i) ?? [])
      : [nameOf(e) ?? '?']
/** Every `Opaque` node under one expression / statement tree (structure never hides behind span text). */
function opaques(node: unknown, out: string[] = []): string[] {
  if (Array.isArray(node)) node.forEach(n => opaques(n, out))
  else if (node !== null && typeof node === 'object') {
    const rec = node as Record<string, unknown>
    if (rec.kind === 'opaque') out.push(String(rec.grammarType))
    for (const [k, v] of Object.entries(rec)) if (k !== 'span') opaques(v, out)
  }
  return out
}

const ROUTES = [
  `Rails.application.routes.draw do`,
  `  # admin area (comments never become routes)`,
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
]

test('multiline namespace / resources / member blocks lower to nested call trees with literal option keys', () => {
  const sf = lower('config/routes.rb', ROUTES)
  // Only option VALUES the route table never reads as structure stay Opaque: an inline `{ }` hash (no map lowering
  // yet) and a heredoc opener. Every call, block, option key, and option list is structural.
  assert.deepEqual(opaques(sf.topLevel).sort(), ['hash', 'heredoc_beginning'])
  const draw = callOf(sf.topLevel[0])
  const [ns, reports, about] = blockOf(draw).body.map(callOf)
  assert.equal(calleeName(ns!), 'namespace')
  assert.equal(nameOf(ns!.args[0]!.value), 'admin')
  assert.equal(
    nameOf(optionsOf(ns!.args).path!),
    'manage',
    'a keyword option on a continuation line',
  )

  const users = callOf(blockOf(ns!).body[0])
  assert.equal(calleeName(users), 'resources')
  const opts = optionsOf(users.args)
  assert.deepEqual(
    Object.keys(opts),
    ['only', 'param', 'constraints'],
    'option keys are literal names',
  )
  assert.deepEqual(names(opts.only), ['index', 'show', 'update'], '`%i[...]` lowers to a list')
  assert.equal(nameOf(opts.param!), 'uid')

  const [mStmt, cStmt, sStmt, heredoc] = blockOf(users).body
  const [member, collection, stats] = [mStmt, cStmt, sStmt].map(callOf)
  assert.equal(calleeName(member!), 'member')
  const lock = callOf(blockOf(member!).body[0])
  assert.deepEqual([calleeName(lock), nameOf(lock.args[0]!.value)], ['post', 'lock'])
  assert.equal(calleeName(collection!), 'collection')
  assert.equal(
    calleeName(callOf(blockOf(collection!).body[0])),
    'get',
    'a `{ }` block nests like `do`',
  )
  assert.equal(calleeName(stats!), 'get')
  assert.equal(nameOf(optionsOf(stats!.args).on!), 'collection')
  assert.equal(blockOf(users).body.length, 4)
  assert.ok(
    heredoc?.kind === 'expr' && heredoc.expr.kind === 'string',
    'heredoc content is a string literal, never a call',
  )
  assert.ok(heredoc.expr.value.includes('resources :ghosts'))

  assert.equal(calleeName(reports!), 'resources')
  assert.deepEqual(
    names(optionsOf(reports!.args).except),
    ['destroy'],
    '`%w[...]` items lower as names',
  )
  assert.equal(calleeName(about!), 'get')
  const rocket = about!.args[0]!.value
  assert.ok(rocket.kind === 'binary' && rocket.op === '=>')
  assert.deepEqual([nameOf(rocket.left), nameOf(rocket.right)], ['about', 'pages#about'])
})

test('controller classes and action bodies lower through the same grammar (nesting, superclass, visibility)', () => {
  const sf = lower('app/controllers/admin/users_controller.rb', [
    `module Admin`,
    `  class UsersController < ApplicationController`,
    `    before_action :require_admin,`,
    `                  only: %i[index show], # multiline options`,
    `                  if: -> { feature_on? }`,
    `    def index`,
    `      authorize User, :index?`,
    `    end`,
    `    private`,
    `    def require_admin`,
    `      head :forbidden unless current_user.admin?`,
    `    end`,
    `  end`,
    `end`,
  ])
  const mod = sf.decls[0]
  assert.ok(mod?.kind === 'type' && mod.form === 'module' && mod.name === 'Admin')
  const cls = mod.members[0]
  assert.ok(cls?.kind === 'type' && cls.form === 'class' && cls.name === 'UsersController')
  assert.deepEqual(
    cls.bases.map(b => (b.kind === 'ident' ? b.name : b.kind)),
    ['ApplicationController'],
  )
  const defs = cls.members.flatMap(m => (m.kind === 'function' ? [m] : []))
  assert.deepEqual(
    defs.map(d => d.name),
    ['index', 'require_admin'],
  )
  const authorize = callOf(defs[0]!.body?.[0])
  assert.equal(calleeName(authorize), 'authorize')
  assert.deepEqual(
    authorize.args.map(a => (a.value.kind === 'ident' ? a.value.name : nameOf(a.value))),
    ['User', 'index?'],
  )
  const deny = defs[1]!.body?.[0]
  assert.ok(
    deny?.kind === 'if' && deny.test.kind === 'unary' && deny.test.op === '!',
    '`unless` lowers to `if !`',
  )
  assert.equal(calleeName(callOf(deny.then[0])), 'head')
})
