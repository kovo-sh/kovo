/**
 * C61 Wave 1b polyglot lowerer, flow, and content-keyed index (hermetic, worker-free, <5s).
 *
 * (a) the generic `TreeCursor` lowerer projects `ERROR` / `MISSING` subtrees to `Opaque` (closed over the whole
 *     statement, never over healthy siblings), keeps UTF-16 offsets / 1-based lines (PHP tag-less row-0 shift
 *     included), and returns frozen plain data with no grammar handle — driven by a scripted cursor, then by the
 *     pinned in-process tree-sitter grammars (a hard dependency: a missing install fails the suite); the snapshot
 *     stops at `maxCstNodes` and clips past `maxSyntaxDepth` to `Opaque`;
 * (b) `alwaysExits` / `dominatingConds` / `bypassedBefore` over hand-built IR, fail-closed on `Opaque`;
 * (c) De Morgan condition formulas, including bitwise masks that fail closed unless in exact capability-flag form;
 * (d) the run-scoped `(realpath, byteLength, sha256)` cache plus `enclosingDecl` / `definitionsOf` / `referencesOf`
 *     / `resolveImport`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { before, describe, test } from 'node:test'
import { deserialize, serialize } from 'node:v8'

import {
  alwaysExits,
  bypassedBefore,
  conditionFormula,
  dominatingConds,
  type CallExpr,
  type TerminalCallPredicate,
} from '../src/server/discovery/syntax/flow.ts'
import {
  createPolyglotSyntaxIndex,
  definitionsOf,
  enclosingDecl,
  referencesOf,
  resolveImport,
  syntaxCacheKey,
} from '../src/server/discovery/syntax/index.ts'
import {
  lowerSyntaxTree,
  type PolyglotSyntaxSpec,
  type SyntaxCursor,
} from '../src/server/discovery/syntax/lower.ts'
import type {
  Decl,
  Expr,
  ParsedSyntaxFile,
  Span,
  Stmt,
  SyntaxFile,
  SyntaxLang,
} from '../src/server/discovery/syntax/polyglot-ir.ts'
import { GO_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/go.ts'
import { JAVA_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/java.ts'
import { PHP_SYNTAX_SPEC, phpParseSource } from '../src/server/discovery/syntax/specs/php.ts'
import { PYTHON_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/python.ts'
import { POLYGLOT_LOWER_BUDGETS } from '../src/server/run-safety-budgets.ts'

// ---- IR builders ----------------------------------------------------------------------------------------------

const sp = (startLine: number, endLine = startLine): Span => ({
  startOffset: 0,
  endOffset: 0,
  startLine,
  endLine,
  startCol: 1,
  endCol: 1,
})
const id = (name: string, line = 1): Expr => ({ kind: 'ident', name, span: sp(line) })
const num = (raw: string, line = 1): Expr => ({ kind: 'number', raw, span: sp(line) })
const not = (e: Expr): Expr => ({ kind: 'unary', op: '!', operand: e, span: e.span })
const bin = (op: string, left: Expr, right: Expr): Expr => ({
  kind: 'binary',
  op,
  left,
  right,
  span: left.span,
})
const call = (name: string, line: number, ...args: Expr[]): CallExpr => ({
  kind: 'call',
  callee: id(name, line),
  args: args.map(value => ({ name: null, spread: false, value, span: sp(line) })),
  span: sp(line),
})
const run = (e: Expr, line: number, endLine = line): Stmt => ({
  kind: 'expr',
  expr: e,
  span: sp(line, endLine),
})
const ret = (line: number): Stmt => ({ kind: 'return', value: null, span: sp(line) })
const opaque = (line: number): Stmt => ({ kind: 'opaque', grammarType: 'x', span: sp(line) })
const ifs = (test: Expr, then: Stmt[], otherwise: Stmt[], start: number, end: number): Stmt => ({
  kind: 'if',
  test,
  then,
  otherwise,
  span: sp(start, end),
})
const work = (line: number): Stmt => run(call('work', line), line)
/** Caller vocabulary for the tests: `halt(...)` never returns. */
const halts: TerminalCallPredicate = c => c.callee.kind === 'ident' && c.callee.name === 'halt'

// ---- (a) lowerer: scripted cursor ----------------------------------------------------------------------------

interface FakeNode {
  readonly type: string
  readonly named: boolean
  readonly missing: boolean
  readonly field: string | null
  readonly start: number
  readonly end: number
  readonly children: readonly FakeNode[]
}

/** A plain-tree `TreeCursor` (the lowerer's only grammar dependency) over `text`. */
function fakeCursor(text: string, root: FakeNode): SyntaxCursor {
  const point = (index: number) => {
    const before = text.slice(0, index)
    const row = before.split('\n').length - 1
    return { row, column: index - (before.lastIndexOf('\n') + 1) }
  }
  const path: { node: FakeNode; index: number }[] = [{ node: root, index: 0 }]
  const top = () => path[path.length - 1]!.node
  return {
    get nodeType() {
      return top().type
    },
    get nodeIsNamed() {
      return top().named
    },
    get nodeIsMissing() {
      return top().missing
    },
    get currentFieldName() {
      return top().field
    },
    get startIndex() {
      return top().start
    },
    get endIndex() {
      return top().end
    },
    get startPosition() {
      return point(top().start)
    },
    get endPosition() {
      return point(top().end)
    },
    gotoFirstChild() {
      const first = top().children[0]
      if (first === undefined) return false
      path.push({ node: first, index: 0 })
      return true
    },
    gotoNextSibling() {
      const parent = path[path.length - 2]
      const self = path[path.length - 1]!
      const next = parent?.node.children[self.index + 1]
      if (next === undefined) return false
      path[path.length - 1] = { node: next, index: self.index + 1 }
      return true
    },
    gotoParent() {
      if (path.length === 1) return false
      path.pop()
      return true
    },
  }
}

/**
 * Builds fake nodes over `text`: leaves are positioned by searching forward from the previous leaf (arguments
 * evaluate in source order), inner nodes span their children, and a MISSING leaf is zero-width at the cursor.
 */
function scripted(text: string) {
  let from = 0
  const at = (fragment: string): [number, number] => {
    const start = text.indexOf(fragment, from)
    assert.ok(start >= 0, `fragment ${fragment} not found after ${from}`)
    from = start + fragment.length
    return [start, from]
  }
  const node = (
    type: string,
    fragment: string,
    children: FakeNode[] = [],
    opts: { field?: string; named?: boolean; missing?: boolean } = {},
  ): FakeNode => {
    const [first, last] = [children[0], children.at(-1)]
    const [start, end] =
      first !== undefined && last !== undefined
        ? [first.start, last.end]
        : opts.missing === true
          ? [from, from]
          : at(fragment)
    const named = opts.named ?? true
    return {
      type,
      named,
      missing: opts.missing ?? false,
      field: opts.field ?? null,
      start,
      end,
      children,
    }
  }
  return { node, tok: (t: string) => node(t, t, [], { named: false }) }
}

const GO_SPEC: PolyglotSyntaxSpec = GO_SYNTAX_SPEC
const fakeKey = syntaxCacheKey('/repo/a.go', 'x')

function lowerFake(text: string, root: FakeNode): ParsedSyntaxFile {
  const { file } = lowerSyntaxTree(fakeCursor(text, root), {
    spec: GO_SPEC,
    rel: 'a.go',
    key: fakeKey,
    parsed: { kind: 'tagged', text },
  })
  assert.equal(file.kind, 'parsed')
  return file as ParsedSyntaxFile
}

test('a CST past maxCstNodes stops the snapshot and lowers to budget_exceeded', () => {
  const leaf: FakeNode = {
    type: 'identifier',
    named: true,
    missing: false,
    field: null,
    start: 0,
    end: 1,
    children: [],
  }
  const children = Array.from({ length: POLYGLOT_LOWER_BUDGETS.maxCstNodes + 10 }, () => leaf)
  const root: FakeNode = { ...leaf, type: 'source_file', children }
  const lowered = lowerSyntaxTree(fakeCursor('x', root), {
    spec: GO_SPEC,
    rel: 'big.go',
    key: fakeKey,
    parsed: { kind: 'tagged', text: 'x' },
  })
  assert.deepEqual(lowered, {
    file: {
      kind: 'unparsed',
      reason: 'budget_exceeded',
      rel: 'big.go',
      lang: 'go',
      budgetId: 'POLYGLOT_LOWER_BUDGETS.maxCstNodes',
      limit: POLYGLOT_LOWER_BUDGETS.maxCstNodes,
      observed: POLYGLOT_LOWER_BUDGETS.maxCstNodes + 1,
    },
    clippedSubtrees: 0,
  })
})

describe('lowerer: fail-closed Opaque projection (scripted cursor)', () => {
  // The guard's call is missing its `)`; a stray `}` after the function is an ERROR node.
  const text = 'func f() {\n\tif !ok( {\n\t\treturn\n\t}\n\twork()\n}\n}\n'
  const { node, tok } = scripted(text)
  const root = node('source_file', 'func', [
    node('function_declaration', 'func f() {', [
      tok('func'),
      node('identifier', 'f', [], { field: 'name' }),
      node('parameter_list', '()', [tok('('), tok(')')], { field: 'parameters' }),
      node(
        'block',
        '{',
        [
          tok('{'),
          node('if_statement', 'if', [
            tok('if'),
            node(
              'unary_expression',
              '!ok(',
              [
                tok('!'),
                node('call_expression', 'ok(', [
                  node('identifier', 'ok', [], { field: 'function' }),
                  node(
                    'argument_list',
                    '(',
                    [tok('('), node(')', '', [], { named: false, missing: true })],
                    { field: 'arguments' },
                  ),
                ]),
              ],
              { field: 'condition' },
            ),
            node(
              'block',
              '{',
              [tok('{'), node('return_statement', 'return', [tok('return')]), tok('}')],
              { field: 'consequence' },
            ),
          ]),
          node('expression_statement', 'work()', [
            node('call_expression', 'work()', [
              node('identifier', 'work', [], { field: 'function' }),
              node('argument_list', '()', [tok('('), tok(')')], { field: 'arguments' }),
            ]),
          ]),
          tok('}'),
        ],
        { field: 'body' },
      ),
    ]),
    node('ERROR', '}', [tok('}')]),
  ])
  const file = lowerFake(text, root)
  const fn = file.decls[0]
  const body = fn?.kind === 'function' ? (fn.body ?? []) : []

  test('a MISSING token closes its whole statement to Opaque; healthy siblings still lower', () => {
    assert.equal(fn?.kind, 'function')
    assert.deepEqual(
      body.map(s => s.kind),
      ['opaque', 'expr'],
    )
    assert.equal(body[0]?.kind === 'opaque' && body[0].grammarType, 'if_statement')
    assert.equal(file.decls[1]?.kind, 'opaque', 'a top-level ERROR node is an Opaque decl')
    assert.deepEqual(
      file.errorSpans.map(s => [s.startLine, s.startOffset === s.endOffset]),
      [
        [2, true],
        [7, false],
      ],
    )
  })

  test('flow never reads an Opaque guard as an exit or a dominating condition', () => {
    assert.equal(alwaysExits(body, halts), false)
    assert.deepEqual(dominatingConds(body, 5, halts), { kind: 'reached', conds: [] })
    const bypass = bypassedBefore(body, 5, halts)
    assert.equal(bypass.kind === 'bypassed' && bypass.reason, 'opaque')
  })

  test('output is frozen plain data with exact UTF-16 positions', () => {
    assert.ok(Object.isFrozen(file) && Object.isFrozen(file.decls) && Object.isFrozen(body[1]))
    assert.deepEqual(structuredClone(file), file)
    const callStmt = body[1]
    assert.equal(callStmt?.kind, 'expr')
    if (callStmt?.kind === 'expr') {
      const s = callStmt.span
      assert.equal(text.slice(s.startOffset, s.endOffset), 'work()')
      assert.deepEqual([s.startLine, s.startCol, s.endLine, s.endCol], [5, 2, 5, 8])
    }
  })
})

// ---- (a) lowerer: pinned tree-sitter grammars (in-process wasm, no worker) ------------------------------------

interface TsTree {
  walk(): SyntaxCursor & { delete(): void }
  delete(): void
}
interface TsModule {
  Parser: {
    init(opts: { locateFile: () => string }): Promise<void>
    new (): { setLanguage(l: unknown): void; parse(s: string): TsTree | null; delete(): void }
  }
  Language: { load(wasm: Uint8Array): Promise<unknown> }
}
const require = createRequire(import.meta.url)
const TREE_SITTER_PKG = '@vscode/tree-sitter-wasm'
// The pinned grammar package is a hard dependency: a missing install fails the suite, never skips it.
try {
  require.resolve(`${TREE_SITTER_PKG}/package.json`)
} catch (err) {
  throw new Error(
    `${TREE_SITTER_PKG} is not installed in node_modules: run npm ci (${(err as Error).message})`,
  )
}

describe('lowerer: pinned tree-sitter grammars', () => {
  let sitter: TsModule | null = null
  const languages = new Map<string, unknown>()
  before(async () => {
    sitter = ((await import(TREE_SITTER_PKG)) as { default: TsModule }).default
    const wasm = (name: string) => require.resolve(`${TREE_SITTER_PKG}/wasm/${name}`)
    await sitter.Parser.init({ locateFile: () => wasm('tree-sitter.wasm') })
    for (const g of ['go', 'python', 'php', 'java']) {
      languages.set(g, await sitter.Language.load(readFileSync(wasm(`tree-sitter-${g}.wasm`))))
    }
  })

  function lowerReal(spec: PolyglotSyntaxSpec, grammar: string, rel: string, text: string) {
    assert.ok(sitter, 'tree-sitter runtime not initialized')
    const parsed = spec.lang === 'php' ? phpParseSource(text) : { kind: 'tagged' as const, text }
    const parser = new sitter.Parser()
    parser.setLanguage(languages.get(grammar))
    const tree = parser.parse(parsed.text)
    assert.ok(tree)
    const cursor = tree.walk()
    try {
      const lowered = lowerSyntaxTree(cursor, { spec, rel, key: syntaxCacheKey(rel, text), parsed })
      assert.equal(lowered.file.kind, 'parsed')
      return { ...(lowered.file as ParsedSyntaxFile), clippedSubtrees: lowered.clippedSubtrees }
    } finally {
      cursor.delete()
      tree.delete()
      parser.delete()
    }
  }

  test('Go: early-return guard dominates the operation; astral text keeps UTF-16 offsets', () => {
    const text = [
      'package h',
      'import ac "example.com/acl"',
      'func (s *Srv) Del(w W, r *R) {',
      '\tmsg := "😀 done"',
      '\tif !ac.Allowed(r) || r.Method != "DELETE" {',
      '\t\treturn',
      '\t}',
      '\ts.db.Drop(msg)',
      '}',
    ].join('\n')
    const file = lowerReal(GO_SYNTAX_SPEC, 'go', 'h.go', text)
    assert.equal(file.namespace, 'h')
    assert.deepEqual(resolveImport(file, 'ac'), {
      kind: 'explicit',
      fact: file.imports[0],
      imported: null,
    })
    const fn = file.decls[0]
    assert.ok(fn?.kind === 'function' && fn.body !== null && fn.receiver?.name === 's')
    const dom = dominatingConds(fn.body, 8, halts)
    assert.equal(dom.kind, 'reached')
    if (dom.kind !== 'reached') return
    assert.equal(dom.conds.length, 1)
    assert.equal(dom.conds[0]?.holds, false)
    const formula = conditionFormula(dom.conds[0]!.test, false)
    assert.equal(formula.kind, 'all')
    if (formula.kind === 'all') {
      assert.deepEqual(
        formula.terms.map(t => (t.kind === 'compare' ? t.op : t.kind === 'truthy' && t.holds)),
        [true, '=='],
      )
    }
    const drop = fn.body[2]
    assert.ok(drop?.kind === 'expr')
    assert.equal(text.slice(drop.span.startOffset, drop.span.endOffset), 's.db.Drop(msg)')
    assert.equal(drop.span.startLine, 8)
    assert.equal(enclosingDecl(file, 6)?.qualifiedName, 'Del')
  })

  test('a CST deeper than maxSyntaxDepth clips to Opaque; the shallow part and siblings still lower', () => {
    const depth = POLYGLOT_LOWER_BUDGETS.maxSyntaxDepth + 64
    const nested = `${'('.repeat(depth)}1${')'.repeat(depth)}`
    const text = `package d\nfunc f() {\n\tx := ${nested}\n\twork()\n}\n`
    const file = lowerReal(GO_SYNTAX_SPEC, 'go', 'd.go', text)
    assert.ok(file.clippedSubtrees > 0, 'the clip is counted')
    assert.equal(file.errorSpans.length, 0, 'a depth clip is never a syntax error span')
    const fn = file.decls[0]
    assert.ok(fn?.kind === 'function' && fn.body !== null)
    assert.deepEqual(
      fn.body.map(s => s.kind),
      ['assign', 'expr'],
    )
    let opaqueAtDepth = 0
    let maxDepth = 0
    const visit = (value: unknown, level: number): void => {
      if (typeof value !== 'object' || value === null) return
      maxDepth = Math.max(maxDepth, level)
      if ((value as { kind?: unknown }).kind === 'opaque') opaqueAtDepth++
      for (const child of Object.values(value)) visit(child, level + 1)
    }
    visit(fn.body[0], 0)
    assert.ok(opaqueAtDepth > 0, 'the clipped subtree lowers to Opaque')
    assert.ok(
      maxDepth <= POLYGLOT_LOWER_BUDGETS.maxSyntaxDepth * 4,
      `IR depth ${maxDepth} stays bounded by the CST clip`,
    )
    assert.deepEqual(
      deserialize(serialize(file)),
      file,
      'the bounded IR round-trips the host deserializer',
    )
  })

  test('Python: a recovered syntax error is contained to its own declaration', () => {
    const text = [
      'from m import a as b',
      'def broken(:',
      '    pass',
      'def ok(x):',
      '    assert x',
      '    return x',
    ].join('\n')
    const file = lowerReal(PYTHON_SYNTAX_SPEC, 'python', 'p.py', text)
    assert.ok(file.errorSpans.length > 0)
    assert.deepEqual(
      file.decls.map(d => d.kind),
      ['opaque', 'function'],
    )
    const ok = file.decls[1]
    assert.ok(ok?.kind === 'function' && ok.body !== null)
    assert.equal(ok.body[0]?.kind, 'if', '`assert` lowers to a conditional raise, not an exit')
    assert.equal(alwaysExits(ok.body.slice(0, 1), halts), false)
    const imported = resolveImport(file, 'b')
    assert.equal(imported.kind === 'explicit' && imported.imported?.name, 'a')
  })

  test('PHP: a tag-less fragment maps row-0 columns and offsets back by the open-tag shift', () => {
    const text = 'class A { public function f() { return 1; } }\n'
    const file = lowerReal(PHP_SYNTAX_SPEC, 'php', 'a.php', text)
    const cls = file.decls[0]
    assert.ok(cls?.kind === 'type')
    assert.deepEqual([cls.span.startOffset, cls.span.startLine, cls.span.startCol], [0, 1, 1])
    assert.equal(text.slice(cls.nameSpan.startOffset, cls.nameSpan.endOffset), 'A')
    assert.equal(cls.nameSpan.startCol, 7)
    assert.equal(cls.members[0]?.kind === 'function' && cls.members[0].modifiers[0], 'public')
  })

  test('Java: annotations, members, and a capability-flag guard', () => {
    const text = [
      'class A {',
      '  static final int FLAG = 4;',
      '  @Delete("/x") void del() {',
      '    if ((user.flags & FLAG) == 0) { throw new E(); }',
      '    go();',
      '  }',
      '}',
    ].join('\n')
    const file = lowerReal(JAVA_SYNTAX_SPEC, 'java', 'A.java', text)
    assert.deepEqual(
      file.consts.map(c => [c.scope, c.name]),
      [['A', 'FLAG']],
    )
    const del = enclosingDecl(file, 5)
    assert.equal(del?.qualifiedName, 'A.del')
    assert.ok(del?.decl.kind === 'function' && del.decl.body !== null)
    assert.equal(del.decl.annotations[0]?.name, 'Delete')
    const dom = dominatingConds(del.decl.body, 5, halts)
    assert.ok(dom.kind === 'reached' && dom.conds[0] !== undefined)
    const formula = conditionFormula(dom.conds[0].test, dom.conds[0].holds)
    assert.equal(formula.kind === 'flag' && formula.set, true)
  })
})

// ---- (b) flow -------------------------------------------------------------------------------------------------

describe('flow: alwaysExits', () => {
  test('return / throw / terminal calls exit; branches need every arm; loops and Opaque never prove it', () => {
    const thr: Stmt = { kind: 'throw', value: null, span: sp(1) }
    const tryOf = (body: Stmt[], handlers: Stmt[][], finalizer: Stmt[]): Stmt => ({
      kind: 'try',
      body,
      handlers,
      finalizer,
      span: sp(1),
    })
    const cases: [string, Stmt[], boolean][] = [
      ['return', [work(1), ret(2)], true],
      ['plain call', [work(1)], false],
      ['terminal call', [run(call('halt', 1), 1)], true],
      ['if both arms', [ifs(id('c'), [ret(2)], [thr], 1, 3)], true],
      ['if one arm', [ifs(id('c'), [ret(2)], [], 1, 3)], false],
      ['try body exits, handler falls through', [tryOf([ret(1)], [[work(2)]], [])], false],
      ['try body and handlers exit', [tryOf([ret(1)], [[thr]], [])], true],
      ['finally exits', [tryOf([work(1)], [], [thr])], true],
      ['loop body', [{ kind: 'loop', head: id('c'), body: [ret(2)], span: sp(1, 3) }], false],
      ['opaque', [opaque(1)], false],
    ]
    for (const [name, stmts, expected] of cases) {
      assert.equal(alwaysExits(stmts, halts), expected, name)
    }
  })
})

describe('flow: dominatingConds', () => {
  const guard = ifs(not(id('allowed', 1)), [ret(2)], [], 1, 3)
  const body = [guard, ifs(id('x', 4), [work(5)], [], 4, 6), work(7)]

  test('early-exit guards and enclosing branches dominate the target', () => {
    const dom = dominatingConds(body, 5, halts)
    assert.equal(dom.kind, 'reached')
    if (dom.kind !== 'reached') return
    assert.deepEqual(
      dom.conds.map(c => [c.test.kind, c.holds]),
      [
        ['unary', false],
        ['ident', true],
      ],
    )
  })

  test('only arms that always exit contribute; an exiting else contributes the true test', () => {
    const logOnly = ifs(id('c', 1), [work(2)], [], 1, 3)
    assert.deepEqual(dominatingConds([logOnly, work(4)], 4, halts), { kind: 'reached', conds: [] })
    const elseExit = ifs(id('c', 1), [work(2)], [run(call('halt', 3), 3)], 1, 3)
    const dom = dominatingConds([elseExit, work(4)], 4, halts)
    assert.ok(dom.kind === 'reached')
    assert.deepEqual(
      dom.conds.map(c => c.holds),
      [true],
    )
  })

  test('unreachable, not found, ambiguous line, and fresh conditions inside a function literal', () => {
    assert.equal(dominatingConds([ret(1), work(2)], 2, halts).kind, 'unreachable')
    assert.equal(dominatingConds(body, 99, halts).kind, 'not_found')
    assert.equal(dominatingConds([work(3), work(3)], 3, halts).kind, 'ambiguous_line')
    const literal: Expr = { kind: 'func', params: [], body: [work(10)], span: sp(9, 11) }
    const register = run(call('register', 9, literal), 9, 11)
    assert.deepEqual(dominatingConds([guard, register], 10, halts), {
      kind: 'reached',
      conds: [],
    })
  })
})

describe('flow: bypassedBefore', () => {
  test('earlier exits, Opaque statements, and conditional positions bypass; finally does not', () => {
    const reason = (stmts: Stmt[], line: number) => {
      const r = bypassedBefore(stmts, line, halts)
      return r.kind === 'bypassed' ? r.reason : r.kind
    }
    const tryOf = (body: Stmt[], handlers: Stmt[][], finalizer: Stmt[]): Stmt => ({
      kind: 'try',
      body,
      handlers,
      finalizer,
      span: sp(1, 5),
    })
    const literal: Expr = { kind: 'func', params: [], body: [work(3)], span: sp(2, 4) }
    assert.equal(reason([ifs(id('c'), [ret(2)], [], 1, 3), work(4)], 4), 'may_exit')
    assert.equal(reason([work(1), work(2)], 2), 'unbypassed')
    assert.equal(reason([opaque(1), work(2)], 2), 'opaque')
    assert.equal(reason([ifs(id('c'), [work(2)], [], 1, 3)], 2), 'conditional')
    assert.equal(reason([{ kind: 'loop', head: null, body: [work(2)], span: sp(1, 3) }], 2), 'loop')
    assert.equal(reason([tryOf([ret(2)], [], [work(4)])], 4), 'unbypassed')
    assert.equal(reason([tryOf([work(2)], [[work(3)]], [])], 3), 'handler')
    assert.equal(reason([run(call('register', 1, literal), 1, 5)], 3), 'nested_function')
  })
})

// ---- (c) condition formulas -------------------------------------------------------------------------------------

describe('flow: De Morgan condition formulas', () => {
  const a = id('a')
  const b = id('b')
  const role = id('role')
  const flag = id('FLAG')
  const mask = bin('&', role, flag)
  const opaqueExpr: Expr = { kind: 'opaque', grammarType: 'x', span: sp(1) }

  test('negation pushes through and/or and flips comparisons', () => {
    assert.deepEqual(conditionFormula(not(bin('&&', a, b)), true), {
      kind: 'any',
      terms: [
        { kind: 'truthy', expr: a, holds: false },
        { kind: 'truthy', expr: b, holds: false },
      ],
    })
    assert.deepEqual(conditionFormula(bin('or', a, b), false), {
      kind: 'all',
      terms: [
        { kind: 'truthy', expr: a, holds: false },
        { kind: 'truthy', expr: b, holds: false },
      ],
    })
    const eq = conditionFormula(not(bin('==', role, id('x'))), true)
    assert.equal(eq.kind === 'compare' && eq.op, '!=')
    const lt = conditionFormula(bin('<', a, b), false)
    assert.equal(lt.kind === 'compare' && lt.op, '>=')
    const pyIn = conditionFormula(bin('in', a, b), false)
    assert.equal(pyIn.kind === 'compare' && pyIn.op, 'not in')
  })

  test('Opaque operands: a disjunction collapses, a conjunction keeps its known terms', () => {
    assert.equal(conditionFormula(bin('||', a, opaqueExpr), true).kind, 'opaque')
    const all = conditionFormula(bin('&&', a, opaqueExpr), true)
    assert.ok(all.kind === 'all')
    assert.deepEqual(
      all.terms.map(t => t.kind),
      ['truthy', 'opaque'],
    )
    assert.equal(conditionFormula(bin('==', opaqueExpr, a), true).kind, 'opaque')
  })

  test('bitwise masks fail closed unless in exact capability-flag form', () => {
    const flagSet = (e: Expr, holds: boolean) => {
      const f = conditionFormula(e, holds)
      return f.kind === 'flag' ? f.set : f.kind === 'opaque' ? f.reason : f.kind
    }
    assert.equal(flagSet(mask, true), true)
    assert.equal(flagSet(mask, false), false)
    assert.equal(flagSet(not(mask), true), false)
    assert.equal(flagSet(bin('&', role, num('4')), true), true)
    assert.equal(flagSet(bin('&', role, num('0b100')), true), true)
    assert.equal(flagSet(bin('!=', mask, num('0')), true), true)
    assert.equal(flagSet(bin('>', mask, num('0')), true), true)
    assert.equal(flagSet(bin('==', mask, num('0')), true), false)
    assert.equal(flagSet(bin('==', mask, id('FLAG')), true), true)
    assert.equal(flagSet(bin('==', mask, num('0')), false), true)
    assert.equal(flagSet(bin('&', role, num('6')), true), 'bitwise', 'multi-bit literal mask')
    assert.equal(flagSet(bin('==', mask, id('OTHER')), true), 'bitwise')
    assert.equal(flagSet(bin('|', role, flag), true), 'bitwise')
    assert.equal(flagSet(bin('&', role, bin('|', flag, id('G'))), true), 'bitwise')
    assert.equal(flagSet(bin('^', role, flag), true), 'bitwise')
    assert.equal(flagSet(call('allowed', 1, bin('>>', role, num('1'))), true), 'bitwise')
    assert.equal(flagSet({ kind: 'unary', op: '~', operand: role, span: sp(1) }, true), 'bitwise')
  })
})

// ---- (d) content-keyed index --------------------------------------------------------------------------------

function parsedFile(
  rel: string,
  lang: SyntaxLang,
  decls: Decl[],
  imports: ParsedSyntaxFile['imports'] = [],
) {
  const file: ParsedSyntaxFile = {
    kind: 'parsed',
    lang,
    rel,
    key: syntaxCacheKey(`/repo/${rel}`, ''),
    namespace: null,
    imports,
    consts: [],
    decls,
    topLevel: [],
    errorSpans: [],
  }
  return file
}

const fnDecl = (name: string, start: number, end: number, body: Stmt[]): Decl => ({
  kind: 'function',
  name,
  receiver: null,
  params: [],
  annotations: [],
  modifiers: [],
  body,
  nameSpan: sp(start),
  span: sp(start, end),
})

describe('index: run-scoped (realpath, byteLength, sha256) cache', () => {
  const recordingIndex = () => {
    const lowered: string[] = []
    const index = createPolyglotSyntaxIndex((source, key) => {
      lowered.push(`${source.realpath}#${key.sha256.slice(0, 8)}`)
      return { ...parsedFile(source.rel, 'go', [fnDecl('Handle', 1, 3, [])]), key }
    })
    return { index, lowered }
  }

  test('content key is the UTF-8 byte length and lowercase-hex SHA-256 of the text', () => {
    const key = syntaxCacheKey('/repo/é.go', 'é')
    assert.deepEqual(key, {
      realpath: '/repo/é.go',
      byteLength: 2,
      sha256: createHash('sha256').update(Buffer.from('é', 'utf8')).digest('hex'),
    })
  })

  test('hits on the same (realpath, content); misses on another realpath; supersedes an edited file', () => {
    const { index, lowered } = recordingIndex()
    const src = { rel: 'a.go', realpath: '/repo/a.go', text: 'package a\n' }
    const first = index.syntaxOf(src)
    assert.equal(index.syntaxOf({ ...src }), first)
    index.syntaxOf({ ...src, realpath: '/repo/b.go' })
    const edited = index.syntaxOf({ ...src, text: 'package a // edited\n' })
    assert.notEqual(edited, first)
    assert.equal(lowered.length, 3)
    assert.deepEqual(index.stats(), { entries: 2, hits: 1, misses: 3, superseded: 1 })
    assert.equal(index.parsedFiles().length, 2)
    index.dispose()
    assert.throws(() => index.syntaxOf(src), /after dispose/)
  })

  test('a lowering that echoes a different content key fails fast', () => {
    const index = createPolyglotSyntaxIndex(source => parsedFile(source.rel, 'go', []))
    assert.throws(
      () => index.syntaxOf({ rel: 'a.go', realpath: '/repo/a.go', text: 'package a' }),
      /different content key/,
    )
  })

  test('definitionsOf / referencesOf / enclosingDecl walk every cached parsed file', () => {
    const typeDecl: Decl = {
      kind: 'type',
      form: 'class',
      name: 'Svc',
      bases: [],
      annotations: [],
      modifiers: [],
      members: [fnDecl('drop', 2, 4, [run(call('drop', 3), 3)])],
      nameSpan: sp(1),
      span: sp(1, 5),
    }
    const files: Record<string, SyntaxFile> = {
      '/repo/a.py': parsedFile('a.py', 'python', [typeDecl]),
      '/repo/b.py': parsedFile('b.py', 'python', [fnDecl('drop', 1, 2, [work(2)])]),
    }
    const index = createPolyglotSyntaxIndex((source, key) => {
      const file = files[source.realpath]
      assert.ok(file && file.kind === 'parsed')
      return { ...file, key }
    })
    for (const realpath of Object.keys(files)) {
      index.syntaxOf({ rel: realpath.slice(6), realpath, text: realpath })
    }
    assert.deepEqual(
      definitionsOf(index, 'drop').map(d => `${d.rel}:${d.qualifiedName}`),
      ['a.py:Svc.drop', 'b.py:drop'],
    )
    assert.deepEqual(
      referencesOf(index, 'drop').map(r => `${r.rel}:${r.form}:${r.span.startLine}`),
      ['a.py:ident:3'],
    )
    const a = index.parsedFiles()[0]
    assert.ok(a)
    assert.equal(enclosingDecl(a, 3)?.qualifiedName, 'Svc.drop')
    assert.equal(enclosingDecl(a, 1)?.qualifiedName, 'Svc')
    assert.equal(enclosingDecl(a, 9), null)
  })
})

describe('index: resolveImport', () => {
  const fact = (
    source: string,
    alias: string | null,
    wildcard = false,
    names: { name: string; alias: string | null }[] = [],
  ) => ({
    source,
    alias,
    names,
    wildcard,
    span: sp(1),
  })

  test('explicit names and aliases win; language defaults bind module names; wildcards are candidates', () => {
    const go = parsedFile(
      'a.go',
      'go',
      [],
      [fact('net/http', null), fact('example.com/acl', 'ac'), fact('example.com/dot', null, true)],
    )
    assert.equal(resolveImport(go, 'http').kind, 'explicit')
    const ac = resolveImport(go, 'ac')
    assert.equal(ac.kind === 'explicit' && ac.fact.source, 'example.com/acl')
    const dot = resolveImport(go, 'Thing')
    assert.equal(dot.kind === 'wildcard' && dot.facts[0]?.source, 'example.com/dot')

    const py = parsedFile(
      'a.py',
      'python',
      [],
      [fact('os.path', null), fact('m', null, false, [{ name: 'a', alias: 'b' }])],
    )
    assert.equal(resolveImport(py, 'os').kind, 'explicit')
    assert.equal(resolveImport(py, 'path').kind, 'unresolved')
    const b = resolveImport(py, 'b')
    assert.equal(b.kind === 'explicit' && b.imported?.name, 'a')

    const cs = parsedFile('a.cs', 'csharp', [], [fact('System', null), fact('My.Auth', 'Auth')])
    assert.equal(resolveImport(cs, 'Console').kind, 'wildcard')
    assert.equal(resolveImport(cs, 'Auth').kind, 'explicit')
    assert.equal(resolveImport(parsedFile('a.rb', 'ruby', []), 'X').kind, 'unresolved')
  })
})
