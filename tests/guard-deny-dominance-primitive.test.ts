/**
 * Strict guard deny / exit dominance (`guard-deny-dominance.ts`), hermetic and <5s (QA 8e3ea2a05 class flush #1, 3rd
 * hit after 89fdd548c7e / 4c4f3c7b2c2: `exits()` / `deniesOnly()` in `cam-guard-param-bound-ir.ts` flattened nested
 * `if` / loop / `try` arms, so one nested deny made a whole guard branch "deny").
 *
 *   (a) Runtime, Python / Go / PHP / Java syntax IR (TS: its compiler-AST twin `alwaysDenies`): a guard branch whose
 *       only deny sits under a nested `if (cond)` neither exits nor denies on every path; the flat twin does. A
 *       pass-through `return` before a deny never denies, and a loop never proves either.
 *   (c) Static: no guard verifier under `src/server/discovery/audit/**` defines its own exit / deny helper over a
 *       flattened statement list (`blockStmts` / `flatStmts`) outside the shared primitive.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'

import ts from 'typescript-v6'

import { alwaysDenies } from '../src/server/discovery/audit/cam-guard-deny-dominance.ts'
import {
  armDenies,
  returnsWithoutDenying,
} from '../src/server/discovery/audit/guard-deny-dominance.ts'
import { alwaysDeniesDominating } from '../src/server/discovery/syntax/flow.ts'
import type { Expr, Span, Stmt } from '../src/server/discovery/syntax/polyglot-ir.ts'

const TS: readonly string[] = [
  'export function update(req: any, res: any) {',
  "  if (req.user.role !== 'admin') { // @ts-nested",
  '    if (req.query.debug) {',
  '      return res.status(403).end()',
  '    }',
  '  }',
  "  if (req.user.role !== 'admin') { // @ts-flat",
  '    return res.status(403).end()',
  '  }',
  '  return res.json({ ok: true })',
  '}',
]

describe('(a) a nested deny never makes the guard branch exit or deny on every path', () => {
  it('ts (TS compiler AST twin `alwaysDenies`): nested `if (cond) { deny }` never denies', () => {
    const sf = ts.createSourceFile('update.ts', TS.join('\n'), ts.ScriptTarget.Latest, true)
    const ifs: ts.IfStatement[] = []
    const walk = (n: ts.Node): void => {
      if (ts.isIfStatement(n)) ifs.push(n)
      ts.forEachChild(n, walk)
    }
    walk(sf)
    const at = (marker: string): ts.Statement => {
      const line = TS.findIndex(l => l.endsWith(`@${marker}`))
      const g = ifs.find(n => sf.getLineAndCharacterOfPosition(n.getStart()).line === line)
      assert.ok(g, marker)
      return g.thenStatement
    }
    assert.equal(alwaysDenies(at('ts-nested')), false)
    assert.equal(alwaysDenies(at('ts-flat')), true)
  })
})

describe('(a2) armDenies delegates to flow.ts alwaysDeniesDominating (no weaker dual path)', () => {
  const sp: Span = {
    startOffset: 0,
    endOffset: 0,
    startLine: 1,
    endLine: 1,
    startCol: 0,
    endCol: 0,
  }
  const id = (name: string): Expr => ({ kind: 'ident', name, span: sp })
  const call = (name: string, ...args: Expr[]): Expr => ({
    kind: 'call',
    callee: id(name),
    args: args.map(value => ({ name: null, spread: false, value, span: sp })),
    span: sp,
  })
  const opaque: Expr = { kind: 'opaque', grammarType: 'match_expression', span: sp }
  const expr = (e: Expr): Stmt => ({ kind: 'expr', expr: e, span: sp })
  const deny: Stmt = expr(call('abort', { kind: 'number', raw: '403', span: sp }))
  const raise: Stmt = { kind: 'throw', value: null, span: sp }
  const ret = (value: Expr | null): Stmt => ({ kind: 'return', value, span: sp })
  const iff = (test: Expr, then: Stmt[], otherwise: Stmt[]): Stmt => ({
    kind: 'if',
    test,
    then,
    otherwise,
    span: sp,
  })
  const tryOf = (body: Stmt[], handlers: Stmt[][], finalizer: Stmt[]): Stmt => ({
    kind: 'try',
    body,
    handlers,
    finalizer,
    span: sp,
  })
  const flowDenies = (ss: readonly Stmt[]): boolean =>
    alwaysDeniesDominating(ss, c => c.callee.kind === 'ident' && c.callee.name === 'abort')

  const REJECTED: Readonly<Record<string, readonly Stmt[]>> = {
    'unlowered expression before the deny': [expr(call('audit', opaque)), deny],
    'unlowered if-test heading two denying arms': [iff(opaque, [raise], [raise])],
    'try denying through its finalizer': [tryOf([expr(call('work'))], [], [raise])],
    'try denying through its body and every handler': [tryOf([raise], [[raise]], [])],
    'nested caller-widened return before the deny': [iff(id('mine'), [ret(id('err'))], []), raise],
  }
  for (const [name, arm] of Object.entries(REJECTED))
    it(`fails closed: ${name}`, () => {
      assert.equal(flowDenies(arm), false, `${name}: flow.ts must reject it`)
      assert.equal(
        armDenies(arm, () => true),
        false,
        name,
      )
    })

  it('narrows, never widens: a straight-line return denies only on a deny value or the caller vocabulary', () => {
    const bare = [expr(call('log')), ret(null)]
    assert.equal(flowDenies(bare), true, 'flow.ts reads the straight-line return as the exit')
    assert.equal(
      armDenies(bare, () => false),
      false,
      'a bare return may be the success path',
    )
    assert.equal(
      armDenies(bare, () => true),
      true,
    )
    assert.equal(
      armDenies([ret(call('abort', id('ctx')))], () => false),
      true,
    )
  })

  it('recall twins: flat deny, a lowered if with two denying arms, a deny after a lowered prefix', () => {
    for (const arm of [
      [deny],
      [iff(id('x'), [deny], [raise])],
      [expr(call('log', id('x'))), raise],
    ]) {
      assert.equal(flowDenies(arm), true)
      assert.equal(
        armDenies(arm, () => false),
        true,
      )
    }
  })

  it('returnsWithoutDenying: a try with a pass-through return is a bypass even with a denying finalizer', () => {
    assert.equal(returnsWithoutDenying([tryOf([ret(id('next'))], [], [raise])]), true)
    assert.equal(returnsWithoutDenying([deny, ret(id('next'))]), false)
  })
})

describe('(c) static: one deny-dominance primitive for the discovery guard verifiers', () => {
  const DIR = join(import.meta.dirname, '..', 'src', 'server', 'discovery', 'audit')
  const PRIMITIVE = 'guard-deny-dominance.ts'
  const FLATTENERS: ReadonlySet<string> = new Set(['blockStmts', 'flatStmts'])
  /** Helper names answering "does this exit / deny" (`exits`, `deniesOnly`, `armDenies`, `bodyExits`, ...). */
  const EXIT_NAMES = /^(?:exits?|deny|denies|deniesOnly)$|(?:Exits?|Deny|Denies|DeniesOnly)$/
  /**
   * Out-of-lease residuals of the same class (shrink-only; follow-up streams migrate them onto the primitive):
   * `policy-go-wrapper-guard.ts` judges a wrapper branch's deny over `flatStmts`; `policy-ruby-unproven-deny.ts`
   * reads any nested halt as a deny.
   */
  const RESIDUAL: readonly string[] = [
    'policy-go-wrapper-guard.ts#deny',
    'policy-ruby-unproven-deny.ts#unprovenHaltingDeny',
  ]

  const flatteningExitHelpers = (rel: string, text: string): string[] => {
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
    const out: string[] = []
    const flattens = (body: ts.Node): boolean => {
      let hit = false
      const walk = (n: ts.Node): void => {
        if (ts.isIdentifier(n) && FLATTENERS.has(n.text)) hit = true
        else if (!hit) ts.forEachChild(n, walk)
      }
      walk(body)
      return hit
    }
    const visit = (n: ts.Node): void => {
      const fn =
        ts.isFunctionDeclaration(n) && n.name && n.body
          ? { name: n.name.text, body: n.body as ts.Node }
          : ts.isVariableDeclaration(n) &&
              ts.isIdentifier(n.name) &&
              n.initializer &&
              (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))
            ? { name: n.name.text, body: n.initializer.body as ts.Node }
            : ts.isMethodDeclaration(n) && ts.isIdentifier(n.name) && n.body
              ? { name: n.name.text, body: n.body as ts.Node }
              : null
      if (fn && EXIT_NAMES.test(fn.name) && flattens(fn.body)) out.push(`${rel}#${fn.name}`)
      ts.forEachChild(n, visit)
    }
    visit(sf)
    return out
  }

  it('the scanner flags the deleted flattening `exits` / `deniesOnly` shapes', () => {
    const legacy = [
      'export const deniesOnly = (ss: readonly Stmt[]): boolean =>',
      "  blockStmts(ss).some(s => s.kind === 'throw')",
      'export function exits(ss: readonly Stmt[]): boolean {',
      "  return blockStmts(ss).some(s => s.kind === 'return') || deniesOnly(ss)",
      '}',
      'const armExits = (ss: readonly Stmt[]) => ss.flatMap(blockStmts).length > 0',
    ].join('\n')
    assert.deepEqual(flatteningExitHelpers('x.ts', legacy), [
      'x.ts#deniesOnly',
      'x.ts#exits',
      'x.ts#armExits',
    ])
  })

  it('no audit module outside the primitive defines a flattening exit / deny helper', () => {
    const files = readdirSync(DIR, { recursive: true })
      .map(String)
      .filter(f => f.endsWith('.ts') && f !== PRIMITIVE)
    const hits = files.flatMap(f => flatteningExitHelpers(f, readFileSync(join(DIR, f), 'utf8')))
    assert.deepEqual(hits.sort(), [...RESIDUAL].sort())
  })

  it('the flattening `exits` / `deniesOnly` helpers are gone from the verifiers module surface', async () => {
    const ir: Record<string, unknown> =
      await import('../src/server/discovery/audit/cam-guard-param-bound-ir.ts')
    for (const legacy of ['exits', 'deniesOnly']) assert.equal(legacy in ir, false, legacy)
  })
})
