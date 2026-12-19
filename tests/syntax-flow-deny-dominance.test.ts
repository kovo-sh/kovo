/**
 * `alwaysDeniesDominating` (polyglot IR deny dominance): a guard's deny arm denies only when every path reaches a deny
 * exit and nothing before that exit can return, loop, `try`, or hide control flow in an unlowered region. Rejecting
 * pins sit next to clean twins (plain throw, straight-line return, nested throw chain, unlowered exit operand).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { alwaysDeniesDominating, alwaysExits } from '../src/server/discovery/syntax/flow.ts'
import type { Expr, Stmt } from '../src/server/discovery/syntax/polyglot-ir.ts'

const span = { startOffset: 0, endOffset: 0, startLine: 1, endLine: 1, startCol: 0, endCol: 0 }
const id = (name: string): Expr => ({ kind: 'ident', name, span })
const call = (name: string, ...args: Expr[]): Expr => ({
  kind: 'call',
  callee: id(name),
  args: args.map(value => ({ name: null, spread: false, value, span })),
  span,
})
const opaqueExpr: Expr = { kind: 'opaque', grammarType: 'object_literal', span }
const opaqueStmt: Stmt = { kind: 'opaque', grammarType: 'switch_statement', span }
const deny: Stmt = { kind: 'throw', value: call('Forbidden'), span }
const ret = (value: Expr | null): Stmt => ({ kind: 'return', value, span })
const iff = (test: Expr, then: Stmt[], otherwise: Stmt[] = []): Stmt => ({
  kind: 'if',
  test,
  then,
  otherwise,
  span,
})
const stmt = (expr: Expr): Stmt => ({ kind: 'expr', expr, span })
const never = (): boolean => false
const exitCall = (c: Extract<Expr, { kind: 'call' }>): boolean =>
  c.callee.kind === 'ident' && c.callee.name === 'exit'
const denies = (arm: Stmt[]): boolean => alwaysDeniesDominating(arm, never)

test('clean twins: plain throw, straight-line deny return, terminal call, nested throw chain', () => {
  assert.equal(denies([deny]), true)
  assert.equal(denies([stmt(call('log')), ret(call('respond', opaqueExpr))]), true)
  assert.equal(alwaysDeniesDominating([stmt(call('exit'))], exitCall), true)
  assert.equal(denies([iff(id('locked'), [deny]), deny]), true)
  assert.equal(denies([iff(id('a'), [deny], [stmt(call('log')), deny])]), true)
})

test('a nested return before the deny is a pass-through, not a dominating deny', () => {
  const arm = [iff(id('owner'), [ret(call('handler'))]), deny]
  assert.equal(alwaysExits(arm, never), true, 'exit semantics still hold')
  assert.equal(denies(arm), false)
  assert.equal(denies([iff(id('owner'), [ret(call('handler'))], [ret(call('respond'))])]), false)
})

test('loops, try and unlowered regions before the deny fail closed', () => {
  assert.equal(denies([{ kind: 'loop', head: null, body: [], span }, deny]), false)
  assert.equal(denies([{ kind: 'try', body: [], handlers: [], finalizer: [], span }, deny]), false)
  assert.equal(denies([opaqueStmt, deny]), false)
  assert.equal(denies([stmt(call('log', opaqueExpr)), deny]), false)
  assert.equal(denies([iff(opaqueExpr, [deny], [deny])]), false)
})

test('an arm without any deny exit never denies', () => {
  assert.equal(denies([]), false)
  assert.equal(denies([stmt(call('log'))]), false)
  assert.equal(denies([iff(id('a'), [deny])]), false)
})
