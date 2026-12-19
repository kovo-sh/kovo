/**
 * `LoweredIrResult<T>` (`complete | opaque_blocked`) for syntax-IR guard walks (hermetic, <5s). An IR query that crosses
 * an unlowered node (Go `switch` / `select`, Python `match`, Ruby `case`, Java `switch`, a tree-sitter `ERROR` subtree)
 * answers `opaque_blocked`; its value is reachable only after narrowing on `kind === 'complete'` (compile-time pins
 * below), so no caller reads a walk past an opaque region by forgetting a separate check. Recall twins: the same
 * guard with the unlowered statement strictly AFTER it stays `complete`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import {
  exprStmt,
  type FnDecl,
  fileStmts,
  loweredCallable,
  loweredGuardOf,
  loweredWithin,
  type ResolvedCallable,
  scopesOf,
} from '../src/server/discovery/audit/cam-guard-param-bound-ir.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  syntaxFileOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import {
  andThenLoweredIr,
  isLoweredComplete,
  loweredComplete,
  loweredOpaqueBlocked,
  type LoweredIrResult,
  mapLoweredIr,
  type OpaqueSpan,
  unwrapLoweredOrFailClosed,
} from '../src/server/discovery/syntax/lowered-ir-result.ts'
import type { ParsedSyntaxFile, Stmt } from '../src/server/discovery/syntax/polyglot-ir.ts'

// ---- fixtures: per language, a guard after an unlowered statement (`before`) and its recall twin (`after`) ---------

const GO = [
  'package app',
  '',
  'import "net/http"',
  '',
  'func Before(w http.ResponseWriter, r *http.Request) {',
  '\tswitch r.Method {',
  '\tcase "GET":',
  '\t\treturn',
  '\t}',
  '\tif r.Header.Get("X-Role") != "admin" {',
  '\t\thttp.Error(w, "forbidden", 403)',
  '\t\treturn',
  '\t}',
  '}',
  '',
  'func After(w http.ResponseWriter, r *http.Request) {',
  '\tif r.Header.Get("X-Role") != "admin" {',
  '\t\thttp.Error(w, "forbidden", 403)',
  '\t\treturn',
  '\t}',
  '\tswitch r.Method {',
  '\tcase "GET":',
  '\t\treturn',
  '\t}',
  '}',
  '',
  'func SelectBefore(w http.ResponseWriter, r *http.Request) {',
  '\tselect {',
  '\tcase <-r.Context().Done():',
  '\t\treturn',
  '\tdefault:',
  '\t}',
  '\tif r.Header.Get("X-Role") != "admin" {',
  '\t\thttp.Error(w, "forbidden", 403)',
  '\t\treturn',
  '\t}',
  '}',
]

const PY = [
  'def before(request):',
  '    match request.mode:',
  "        case 'preview':",
  '            return {}',
  "    if request.user.role != 'admin':",
  '        abort(403)',
  '',
  'def after(request):',
  "    if request.user.role != 'admin':",
  '        abort(403)',
  '    match request.mode:',
  "        case 'preview':",
  '            return {}',
  '',
  'def error_before(request):',
  '    ids = [x for x in request.ids if]',
  "    if request.user.role != 'admin':",
  '        abort(403)',
  '',
  'def ternary(request):',
  "    if (request.user.role if request.user else 'anon') != 'admin':",
  '        abort(403)',
]

const RB = [
  'class PostsController',
  '  def before',
  '    case params[:mode]',
  "    when 'preview'",
  '      return',
  '    end',
  "    if current_user.role != 'admin'",
  '      raise Forbidden',
  '    end',
  '  end',
  '',
  '  def after',
  "    if current_user.role != 'admin'",
  '      raise Forbidden',
  '    end',
  '    case params[:mode]',
  "    when 'preview'",
  '      return',
  '    end',
  '  end',
  'end',
]

const JAVA = [
  'class PostController {',
  '  void before(Request r) {',
  '    switch (r.mode()) {',
  '      case "preview": return;',
  '    }',
  '    if (!r.user().role().equals("admin")) {',
  '      throw new Forbidden();',
  '    }',
  '  }',
  '',
  '  void after(Request r) {',
  '    if (!r.user().role().equals("admin")) {',
  '      throw new Forbidden();',
  '    }',
  '    switch (r.mode()) {',
  '      case "preview": return;',
  '    }',
  '  }',
  '}',
]

// ---- harness: one bounded syntax phase over a scratch root (files are parsed from text, never written) -------------

const root = mkdtempSync(join(tmpdir(), 'kovo-lowered-ir-'))
const phase = openPolicySyntaxPhase(root, policySyntaxDeadlineAtMs())
after(() => {
  phase.close()
  rmSync(root, { recursive: true, force: true })
})

function parse(rel: string, lines: readonly string[]): ParsedSyntaxFile {
  const sf = syntaxFileOf(phase.source, rel, `${lines.join('\n')}\n`)
  assert.equal(sf.kind, 'parsed', rel)
  return sf as ParsedSyntaxFile
}
const files = {
  go: { rel: 'app/handlers.go', lines: GO },
  python: { rel: 'app/views.py', lines: PY },
  ruby: { rel: 'app/controllers/posts_controller.rb', lines: RB },
  java: { rel: 'src/main/java/app/PostController.java', lines: JAVA },
} as const
type Lang = keyof typeof files

function callable(lang: Lang, name: string): ResolvedCallable {
  const { rel, lines } = files[lang]
  const sf = parse(rel, lines)
  const fn = scopesOf(fileStmts(sf)).fns.find((f: FnDecl) => f.name === name)
  assert.ok(fn, `${lang} ${name} declared`)
  return { file: rel, line: fn.nameSpan.startLine, lines, fn, sf }
}
/** The callable's first top-level `if` (the guard) and the line the guard ends on. */
function guardOf(c: ResolvedCallable): { readonly stmt: Stmt; readonly end: number } {
  const stmt = (c.fn.body ?? []).find(s => s.kind === 'if')
  assert.ok(stmt, `${c.fn.name} guard`)
  return { stmt, end: stmt.span.endLine }
}
/** The guard's own condition (the statements the inline-guard query reads for unlowered expressions). */
const guardTest = (s: Stmt): Stmt[] => (s.kind === 'if' ? [exprStmt(s.test)] : [s])
/** The walk from the callable's head through its guard (the inline-guard query). */
const throughGuard = (c: ResolvedCallable): LoweredIrResult<readonly Stmt[]> =>
  loweredWithin(c.sf, fileStmts(c.sf), c.fn.span.startLine, guardOf(c).end)

function assertBlocked<T>(r: LoweredIrResult<T>, grammar: RegExp, label: string): void {
  assert.equal(r.kind, 'opaque_blocked', `${label}: ${JSON.stringify(r).slice(0, 200)}`)
  if (r.kind !== 'opaque_blocked') return
  assert.ok(r.spans.length > 0 && r.reason.length > 0, label)
  assert.ok(
    r.spans.some(s => grammar.test(s.grammarType)),
    `${label}: ${r.spans.map(s => s.grammarType).join(',')}`,
  )
}

// ---- runtime fail-closed pins ---------------------------------------------------------------------------------

describe('IR guard walks crossing an unlowered node answer opaque_blocked', () => {
  const cases: readonly (readonly [Lang, string, RegExp])[] = [
    ['go', 'Before', /switch/],
    ['go', 'SelectBefore', /select/],
    ['python', 'before', /match/],
    ['ruby', 'before', /case/],
    ['java', 'before', /switch/],
  ]
  for (const [lang, name, grammar] of cases)
    it(`${lang} ${name}: an unlowered statement before the guard blocks the walk and the callable`, () => {
      const c = callable(lang, name)
      assertBlocked(throughGuard(c), grammar, `${lang} ${name} through guard`)
      assertBlocked(loweredCallable(c), grammar, `${lang} ${name} callable`)
      assertBlocked(loweredCallable(c, guardOf(c).end), grammar, `${lang} ${name} through guard`)
      const own = [guardOf(c).stmt]
      const from = c.fn.span.startLine
      assertBlocked(loweredGuardOf(c.sf, fileStmts(c.sf), from, guardOf(c).end, own), grammar, name)
    })

  it('a tree-sitter ERROR region before the guard blocks as grammar type ERROR', () => {
    const c = callable('python', 'error_before')
    assert.ok(c.sf.errorSpans.length > 0, 'fixture parses with an error region')
    assertBlocked(throughGuard(c), /^ERROR$/, 'python error_before')
    assertBlocked(loweredCallable(c), /^ERROR$/, 'python error_before callable')
  })

  it('an unlowered expression in the guard itself blocks the guard query (not the region walk)', () => {
    const c = callable('python', 'ternary')
    const { stmt, end } = guardOf(c)
    assert.equal(throughGuard(c).kind, 'complete')
    const own = guardTest(stmt)
    const guard = loweredGuardOf(c.sf, fileStmts(c.sf), c.fn.span.startLine, end, own)
    assert.equal(guard.kind, 'opaque_blocked')
  })
})

describe('recall twins: an unlowered statement strictly after the guard stays complete', () => {
  for (const lang of ['go', 'python', 'ruby', 'java'] as const) {
    const name = lang === 'go' ? 'After' : 'after'
    it(`${lang} ${name}`, () => {
      const c = callable(lang, name)
      const walk = throughGuard(c)
      assert.equal(walk.kind, 'complete', JSON.stringify(walk).slice(0, 200))
      const { stmt, end } = guardOf(c)
      assert.equal(loweredCallable(c, end).kind, 'complete')
      // The whole callable still holds the trailing unlowered statement: never silently complete.
      assert.equal(loweredCallable(c).kind, 'opaque_blocked')
      const own = guardTest(stmt)
      const guard = loweredGuardOf(c.sf, fileStmts(c.sf), c.fn.span.startLine, end, own)
      assert.ok(isLoweredComplete(guard) && guard.value.length > 0, `${lang} guard exprs`)
      const ir = unwrapLoweredOrFailClosed(loweredCallable(c, end), null)
      assert.equal(ir?.fn, c.fn)
    })
  }
})

// ---- pure combinators ------------------------------------------------------------------------------------------

const SPAN: OpaqueSpan = {
  grammarType: 'switch_statement',
  span: { startOffset: 0, endOffset: 1, startLine: 3, endLine: 5, startCol: 1, endCol: 2 },
}

describe('LoweredIrResult combinators', () => {
  const blocked: LoweredIrResult<number> = loweredOpaqueBlocked([SPAN], 'unlowered switch')
  const done: LoweredIrResult<number> = loweredComplete(2)

  it('map / andThen apply only to complete values; opaque_blocked passes through with spans + reason', () => {
    assert.deepEqual(
      mapLoweredIr(done, n => n * 3),
      { kind: 'complete', value: 6 },
    )
    assert.equal(
      mapLoweredIr(blocked, () => assert.fail('never mapped')),
      blocked,
    )
    assert.deepEqual(
      andThenLoweredIr(done, n => loweredComplete(`${n}`)),
      { kind: 'complete', value: '2' },
    )
    assert.deepEqual(
      andThenLoweredIr(done, () => blocked),
      blocked,
    )
    assert.equal(
      andThenLoweredIr(blocked, () => assert.fail('never chained')),
      blocked,
    )
  })

  it('unwrap yields the caller fail-closed verdict on opaque_blocked', () => {
    assert.equal(unwrapLoweredOrFailClosed(done, false), 2)
    assert.equal(unwrapLoweredOrFailClosed(blocked, false), false)
    assert.equal(isLoweredComplete(done), true)
    assert.equal(isLoweredComplete(blocked), false)
  })

  it('compile-time: .value is unreadable without narrowing; an empty span list is no block', () => {
    const r: LoweredIrResult<number> = done
    // @ts-expect-error `value` exists only on the `complete` member: narrow on `kind` first.
    const unnarrowed: number = r.value
    void unnarrowed
    // @ts-expect-error `spans` exists only on the `opaque_blocked` member.
    void r.spans
    // @ts-expect-error an `opaque_blocked` result crosses at least one unlowered region.
    void loweredOpaqueBlocked([], 'nothing crossed')
    // @ts-expect-error a bare `false` / `null` is not a walk result: silent fallthrough does not typecheck.
    const silent: LoweredIrResult<number> = false
    void silent
    if (r.kind === 'complete') assert.equal(r.value, 2)
    if (isLoweredComplete(r)) assert.equal(r.value, 2)
  })
})
