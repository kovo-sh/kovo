/**
 * Polyglot syntax IR type bodies: statement-position children of a class body (Ruby callback / mixin calls, Python
 * class-body statements) lower to `type.bodyStmts` as structured calls, while `type.members` keeps exactly its
 * declaration-only shape (each such child stays an `Opaque` member) and the default IR walk never descends into
 * `bodyStmts`. Ruby `private` / `protected` / `public` section calls tag the declared visibility of the later
 * instance methods in the same body; wrapper calls with arguments and singleton methods are left as written.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import { walkDecl } from '../src/server/discovery/syntax/flow.ts'
import type {
  Decl,
  Expr,
  ParsedSyntaxFile,
  Stmt,
} from '../src/server/discovery/syntax/polyglot-ir.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

type TypeDecl = Extract<Decl, { kind: 'type' }>
const lower = (rel: string, ext: string, lines: readonly string[]): ParsedSyntaxFile => {
  const sf = syntaxOf({ rel, ext, text: lines.join('\n') })
  assert.ok(sf, `${rel} lowers to syntax IR`)
  assert.deepEqual(sf.errorSpans, [], `${rel} parses without error regions`)
  return sf
}
const findType = (decls: readonly Decl[], name: string): TypeDecl | null => {
  for (const d of decls) {
    if (d.kind !== 'type') continue
    if (d.name === name) return d
    const hit = findType(d.members, name)
    if (hit !== null) return hit
  }
  return null
}
const typeNamed = (decls: readonly Decl[], name: string): TypeDecl => {
  const hit = findType(decls, name)
  assert.ok(hit, `type ${name} lowered`)
  return hit
}
const calleeOf = (s: Stmt): string => {
  if (s.kind !== 'expr') return `<${s.kind}>`
  const e: Expr = s.expr.kind === 'call' ? s.expr.callee : s.expr
  return e.kind === 'ident' ? e.name : `<${e.kind}>`
}
/** Span-free projection of `members`: the declaration-only shape consumers read. */
const shapeOf = (members: readonly Decl[]): (readonly unknown[])[] =>
  members.map(m =>
    m.kind === 'opaque'
      ? ['opaque', m.grammarType]
      : m.kind === 'function'
        ? ['function', m.name, m.receiver?.name ?? null, m.modifiers]
        : [m.kind, m.name, m.modifiers],
  )

const CONTROLLER = [
  `class AdminController < ApplicationController`,
  `  before_action :require_admin, only: [:destroy]`,
  `  include Auditable`,
  ``,
  `  def index`,
  `  end`,
  ``,
  `  def self.finder`,
  `  end`,
  ``,
  `  private`,
  ``,
  `  def require_admin`,
  `  end`,
  ``,
  `  protected`,
  `  def helper; end`,
  ``,
  `  public`,
  `  def show; end`,
  ``,
  `  private def inline_private`,
  `  end`,
  ``,
  `  def destroy; end`,
  `end`,
]

test('Ruby class-body calls lower into `bodyStmts` as structured calls (callback symbol + option keys)', () => {
  const cls = typeNamed(
    lower('app/admin_controller.rb', '.rb', CONTROLLER).decls,
    'AdminController',
  )
  assert.deepEqual(cls.bodyStmts.map(calleeOf), [
    'before_action',
    'include',
    'private',
    'protected',
    'public',
    'private',
  ])
  const first = cls.bodyStmts[0]
  assert.ok(first?.kind === 'expr' && first.expr.kind === 'call', 'callback registration is a call')
  const [target, option] = first.expr.args
  assert.deepEqual(target?.value.kind === 'symbol' ? target.value.name : null, 'require_admin')
  assert.ok(option?.value.kind === 'binary' && option.value.op === ':')
  assert.deepEqual(option.value.left.kind === 'string' ? option.value.left.value : null, 'only')
})

test('`members` keeps its declaration-only shape: each body statement stays an `Opaque` member at its span', () => {
  const cls = typeNamed(
    lower('app/admin_controller.rb', '.rb', CONTROLLER).decls,
    'AdminController',
  )
  assert.deepEqual(shapeOf(cls.members), [
    ['opaque', 'call'],
    ['opaque', 'call'],
    ['function', 'index', null, []],
    ['function', 'finder', 'self', []],
    ['opaque', 'identifier'],
    ['function', 'require_admin', null, ['private']],
    ['opaque', 'identifier'],
    ['function', 'helper', null, ['protected']],
    ['opaque', 'identifier'],
    ['function', 'show', null, ['public']],
    ['opaque', 'call'],
    // `private def inline_private` carries an argument: a wrapper call, never a section change.
    ['function', 'destroy', null, ['public']],
  ])
  const opaqueSpans = cls.members.flatMap(m => (m.kind === 'opaque' ? [m.span] : []))
  assert.deepEqual(
    cls.bodyStmts.map(s => s.span),
    opaqueSpans,
  )
  // The default IR walk stays byte-identical: it never descends into `bodyStmts`.
  const seen: string[] = []
  walkDecl(cls, {
    expr: e => {
      if (e.kind === 'ident') seen.push(e.name)
    },
    decl: () => undefined,
  })
  assert.equal(seen.includes('before_action'), false)
  assert.equal(seen.includes('Auditable'), false)
})

test('Ruby visibility sections are per body: nested bodies never inherit or leak a section', () => {
  const sf = lower('lib/outer.rb', '.rb', [
    `module Outer`,
    `  private`,
    `  def hidden; end`,
    `  class Inner`,
    `    def open_one; end`,
    `    protected`,
    `    def guarded; end`,
    `    class << self`,
    `      def single_open; end`,
    `      private`,
    `      def single_hidden; end`,
    `    end`,
    `    def guarded_too; end`,
    `  end`,
    `  def hidden_too; end`,
    `end`,
  ])
  const outer = typeNamed(sf.decls, 'Outer')
  assert.deepEqual(
    shapeOf(outer.members).filter(m => m[0] === 'function'),
    [
      ['function', 'hidden', null, ['private']],
      ['function', 'hidden_too', null, ['private']],
    ],
  )
  const inner = typeNamed(sf.decls, 'Inner')
  assert.deepEqual(
    shapeOf(inner.members).filter(m => m[0] === 'function'),
    [
      ['function', 'open_one', null, []],
      ['function', 'guarded', null, ['protected']],
      ['function', 'guarded_too', null, ['protected']],
    ],
  )
})

test('non-section languages: class-body statements reach `bodyStmts`, member modifiers stay as written', () => {
  const py = typeNamed(
    lower('app/views.py', '.py', [
      `class View(Base):`,
      `    """Docs."""`,
      `    limit = 3`,
      `    register(View)`,
      `    def get(self):`,
      `        return 1`,
    ]).decls,
    'View',
  )
  assert.deepEqual(py.bodyStmts.map(calleeOf).slice(-1), ['register'])
  assert.deepEqual(
    shapeOf(py.members).filter(m => m[0] !== 'opaque'),
    [
      ['variable', 'limit', []],
      ['function', 'get', null, []],
    ],
  )
  const java = typeNamed(
    lower('src/A.java', '.java', [
      `class A {`,
      `  static { init(); }`,
      `  private int n;`,
      `  public void run() {}`,
      `  void plain() {}`,
      `}`,
    ]).decls,
    'A',
  )
  assert.deepEqual(
    shapeOf(java.members).filter(m => m[0] === 'function'),
    [
      ['function', 'run', null, ['public']],
      ['function', 'plain', null, []],
    ],
  )
})
