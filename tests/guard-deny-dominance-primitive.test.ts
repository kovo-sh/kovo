/**
 * Strict guard deny / exit dominance (`guard-deny-dominance.ts`), hermetic and <5s (QA 8e3ea2a05 class flush #1, 3rd
 * hit after 89fdd548c7e / 4c4f3c7b2c2: `exits()` / `deniesOnly()` in `cam-guard-param-bound-ir.ts` flattened nested
 * `if` / loop / `try` arms, so one nested deny made a whole guard branch "deny").
 *
 *   (a) Runtime, Python / Go / PHP / Java syntax IR (TS: its compiler-AST twin `alwaysDenies`): a guard branch whose
 *       only deny sits under a nested `if (cond)` neither exits nor denies on every path; the flat twin does. A
 *       pass-through `return` before a deny never denies, and a loop never proves either.
 *   (b) End to end (`verifyCamGuardAnchor`): a nested-only deny no longer gates an inline guard, and an earlier arm that
 *       may return before its nested deny bypasses the guard; flat twins still verify.
 *   (c) Static: no guard verifier under `src/server/discovery/audit/**` defines its own exit / deny helper over a
 *       flattened statement list (`blockStmts` / `flatStmts`) outside the shared primitive.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import ts from 'typescript-v6'

import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { alwaysDenies } from '../src/server/discovery/audit/cam-guard-deny-dominance.ts'
import { stmtsOf } from '../src/server/discovery/audit/cam-guard-param-bound-ir.ts'
import { repoPolicyContextOf } from '../src/server/discovery/audit/cam-guard-polyglot-linkage.ts'
import {
  armDenies,
  armExits,
  returnsWithoutDenying,
} from '../src/server/discovery/audit/guard-deny-dominance.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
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
const PY_UNIT: readonly string[] = [
  'def update(request):',
  "    if request.user.role != 'admin':  # @py-nested",
  "        if request.args.get('debug'):",
  '            abort(403)',
  "    if request.user.role != 'admin':  # @py-flat",
  '        abort(403)',
  "    if request.user.role != 'admin':  # @py-owner",
  "        if request.user.id == request.view_args['id']:",
  '            return next_handler()',
  "        raise PermissionError('forbidden')",
  "    if request.user.role != 'admin':  # @py-loop",
  "        for x in request.json['items']:",
  '            raise PermissionError(x)',
  "    return {'ok': True}",
]
const GO_UNIT: readonly string[] = [
  'package api',
  '',
  'func Update(w http.ResponseWriter, r *http.Request) {',
  '\tif CurrentUser(r).Role != "admin" { // @go-nested',
  '\t\tif r.URL.Query().Get("debug") != "" {',
  '\t\t\thttp.Error(w, "forbidden", 403)',
  '\t\t\treturn',
  '\t\t}',
  '\t}',
  '\tif CurrentUser(r).Role != "admin" { // @go-flat',
  '\t\thttp.Error(w, "forbidden", 403)',
  '\t\treturn',
  '\t}',
  '\tw.WriteHeader(200)',
  '}',
]
const PHP: readonly string[] = [
  '<?php',
  'function update($user) {',
  "    if ($user->role !== 'admin') { // @php-nested",
  "        if (isset($_GET['debug'])) {",
  '            http_response_code(403);',
  '            return;',
  '        }',
  '    }',
  "    if ($user->role !== 'admin') { // @php-flat",
  '        http_response_code(403);',
  '        return;',
  '    }',
  "    return 'ok';",
  '}',
]
const JAVA: readonly string[] = [
  'package app;',
  'public class C {',
  '  public Object update(User u, boolean debug) {',
  '    if (!u.getRole().equals("admin")) { // @java-nested',
  '      if (debug) {',
  '        throw new ResponseStatusException(HttpStatus.FORBIDDEN);',
  '      }',
  '    }',
  '    if (!u.getRole().equals("admin")) { // @java-flat',
  '      throw new ResponseStatusException(HttpStatus.FORBIDDEN);',
  '    }',
  '    return null;',
  '  }',
  '}',
]

// End-to-end inline guards (Flask): the guard line carries the marker, its branch is the deny under test.
const pyRoute = (name: string, marker: string, pre: readonly string[], arm: readonly string[]) => [
  '',
  `@app.route('/${name}', methods=['POST'])`,
  `def ${name}():`,
  ...pre,
  `    if request.user.role != 'admin':  # @${marker}`,
  ...arm,
  "    return {'ok': True}",
]
const PY_E2E: readonly string[] = [
  'from flask import Flask, request, abort',
  'app = Flask(__name__)',
  ...pyRoute(
    'nested_deny',
    'e2e-nested',
    [],
    ["        if request.args.get('debug'):", '            abort(403)'],
  ),
  ...pyRoute('flat_deny', 'e2e-flat', [], ['        abort(403)']),
  ...pyRoute(
    'owner_first',
    'e2e-owner-first',
    [
      "    if request.args.get('mine'):",
      '        if not request.user:',
      '            abort(403)',
      "        return {'mine': True}",
    ],
    ['        abort(403)'],
  ),
  ...pyRoute(
    'deny_first',
    'e2e-deny-first',
    ["    if request.args.get('mine'):", '        abort(403)'],
    ['        abort(403)'],
  ),
]

const CORPUS: Readonly<Record<string, readonly string[]>> = {
  'app/unit.py': PY_UNIT,
  'api/unit.go': GO_UNIT,
  'www/update.php': PHP,
  'src/main/java/app/C.java': JAVA,
  'app/views.py': PY_E2E,
}

const root = mkdtempSync(join(tmpdir(), 'kovo-guard-deny-dominance-'))
for (const [rel, lines] of Object.entries(CORPUS)) {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
}
const phase = openPolicySyntaxPhase(root, policySyntaxDeadlineAtMs())
const ctx = repoPolicyContextOf(root, phase.source)
after(() => {
  phase.close()
  rmSync(root, { recursive: true, force: true })
})

const siteOf = (marker: string): { rel: string; line: number } => {
  for (const [rel, lines] of Object.entries(CORPUS)) {
    const at = lines.findIndex(l => l.endsWith(`@${marker}`))
    if (at >= 0) return { rel, line: at + 1 }
  }
  throw new Error(`no marker ${marker}`)
}
/** The guard `if` headed on the marker line, read from the syntax IR. */
const guardOf = (marker: string): Extract<Stmt, { kind: 'if' }> => {
  const { rel, line } = siteOf(marker)
  const sf = ctx.irOf(rel, CORPUS[rel]!)
  assert.ok(sf, `${rel} must parse`)
  const g = stmtsOf(sf).find(s => s.kind === 'if' && s.span.startLine === line)
  assert.ok(g && g.kind === 'if', `${marker}: no guard if`)
  return g
}
const noReturnDenies = (): boolean => false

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

  for (const lang of ['py', 'go', 'php', 'java'])
    it(`${lang}: nested \`if (cond) { deny }\` is neither; the flat twin is both`, () => {
      const nested = guardOf(`${lang}-nested`).then
      assert.equal(armExits(nested), false, `${lang}-nested exits`)
      assert.equal(armDenies(nested, noReturnDenies), false, `${lang}-nested denies`)
      const flat = guardOf(`${lang}-flat`).then
      assert.equal(armExits(flat), true, `${lang}-flat exits`)
      assert.equal(armDenies(flat, noReturnDenies), true, `${lang}-flat denies`)
    })

  it('a pass-through `return` before the deny exits but never denies (it may return undenied)', () => {
    const owner = guardOf('py-owner').then
    assert.equal(armExits(owner), true)
    assert.equal(armDenies(owner, noReturnDenies), false)
    assert.equal(returnsWithoutDenying(owner), true)
    assert.equal(returnsWithoutDenying(guardOf('py-flat').then), false)
  })

  it('a loop never proves a deny or an exit (its body may not run)', () => {
    const loop = guardOf('py-loop').then
    assert.equal(armExits(loop), false)
    assert.equal(armDenies(loop, noReturnDenies), false)
  })

  it("a caller-widened denying return (a Go error value) counts only as the arm's own straight-line exit", () => {
    const nested = guardOf('go-nested').then
    assert.equal(
      armDenies(nested, () => true),
      false,
    )
    // A nested `return` before the deny may hand the handler result back: the widened vocabulary never covers it
    // (`alwaysDeniesDominating` fails closed on any nested return; the dual-path copy accepted it).
    assert.equal(
      armDenies(guardOf('py-owner').then, () => true),
      false,
    )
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

describe('(b) end to end: inline guards over the strict primitive', () => {
  const verify = (marker: string) => {
    const { rel, line } = siteOf(marker)
    return verifyCamGuardAnchor(
      root,
      { anchor: `${rel}:${line}`, operationKey: 'POST /api/x', scope: 'sibling' },
      { policyContext: () => ctx },
    )
  }

  it('a nested-only deny under the guard never gates (n8 regression)', () => {
    const v = verify('e2e-nested')
    assert.equal(v.verified, false, JSON.stringify(v))
  })

  it('an earlier arm that returns before its nested deny bypasses the guard', () => {
    const v = verify('e2e-owner-first')
    assert.equal(v.verified, false, JSON.stringify(v))
  })

  it('recall twins: a flat deny and an earlier deny-only arm still verify', () => {
    for (const m of ['e2e-flat', 'e2e-deny-first']) {
      const v = verify(m)
      assert.ok(v.verified, `${m}: ${JSON.stringify(v)}`)
      assert.equal(v.requiredRole, 'admin', m)
    }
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
