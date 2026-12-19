/**
 * Structural dead-code mask (`dead-code-mask.ts`, hermetic, <5s): JS / TS dead code is read from the `typescript-v6`
 * AST, polyglot dead code from the syntax IR (`flow.ts` `alwaysExits`, calls never exit), and unparsed text keeps only
 * full-line comments and multi-line `"""` string interiors blanked. Every case pairs the masked dead shape with a live
 * clean twin that must stay byte-identical, and every mask is line- and offset-preserving.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { before, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { maskDeadCode, maskDeadCodeLines } from '../src/server/discovery/audit/dead-code-mask.ts'
import { hasPostFetchTenantCheck } from '../src/server/discovery/audit/post-fetch-guard-shape.ts'
import { lowerSyntaxTree, type SyntaxCursor } from '../src/server/discovery/syntax/lower.ts'
import type { ParsedSyntaxFile } from '../src/server/discovery/syntax/polyglot-ir.ts'
import { GO_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/go.ts'
import { PYTHON_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/python.ts'

// ---- pinned tree-sitter grammars (createRequire keeps typecheck independent of node_modules) ----------------------

interface TsTree {
  walk(): SyntaxCursor & { delete(): void }
  delete(): void
}
interface TsParser {
  setLanguage(language: unknown): void
  parse(source: string): TsTree | null
}
interface TsModule {
  Parser: { init(opts: { locateFile: () => string }): Promise<void>; new (): TsParser }
  Language: { load(wasm: Uint8Array): Promise<unknown> }
}
const require = createRequire(import.meta.url)
const PKG = '@vscode/tree-sitter-wasm'
const parsers: { go?: TsParser; python?: TsParser } = {}

before(async () => {
  const { Parser, Language } = ((await import(PKG)) as { default: TsModule }).default
  await Parser.init({ locateFile: () => require.resolve(`${PKG}/wasm/tree-sitter.wasm`) })
  for (const lang of ['go', 'python'] as const) {
    const wasm = readFileSync(require.resolve(`${PKG}/wasm/tree-sitter-${lang}.wasm`))
    const parser = new Parser()
    parser.setLanguage(await Language.load(wasm))
    parsers[lang] = parser
  }
})

function lower(lang: 'go' | 'python', text: string): ParsedSyntaxFile {
  const parser = parsers[lang]
  assert.ok(parser, `${lang} tree-sitter runtime not initialized`)
  const tree = parser.parse(text)
  assert.ok(tree, `${lang} parse returned no tree`)
  const cursor = tree.walk()
  try {
    const rel = lang === 'go' ? 'h.go' : 'h.py'
    const key = { realpath: `/fixture/${rel}`, byteLength: text.length, sha256: '0'.repeat(64) }
    const spec = lang === 'go' ? GO_SYNTAX_SPEC : PYTHON_SYNTAX_SPEC
    const { file } = lowerSyntaxTree(cursor, { spec, rel, key, parsed: { kind: 'tagged', text } })
    assert.equal(file.kind, 'parsed', JSON.stringify(file))
    return file as ParsedSyntaxFile
  } finally {
    cursor.delete()
    tree.delete()
  }
}

/** Line- and offset-preserving: same length, and every kept character is the original one. */
function assertBlankOnly(text: string, masked: string): void {
  assert.equal(masked.length, text.length)
  assert.equal(masked.split('\n').length, text.split('\n').length)
  for (let k = 0; k < text.length; k += 1)
    if (masked[k] !== ' ' && masked[k] !== ';') assert.equal(masked[k], text[k], `offset ${k}`)
}
const lineOf = (masked: string, n: number): string => masked.split('\n')[n]!.trim()

describe('TS / JS: compiler-AST dead code', () => {
  it('`if (false)` arms are blanked; the live `if (user)` twin is untouched', () => {
    const text = [
      'function h(user) {',
      '  if (false) { throw new ForbiddenException() }',
      '  if (!true) deny()',
      '  if (user) { throw new ForbiddenException() }',
      '}',
    ].join('\n')
    const masked = maskDeadCode(text, 'typescript')
    assertBlankOnly(text, masked)
    assert.equal(lineOf(masked, 1), '')
    assert.equal(lineOf(masked, 2), '')
    assert.equal(lineOf(masked, 3), 'if (user) { throw new ForbiddenException() }')
  })

  it('a constant-true `if` blanks its `else` arm only', () => {
    const masked = maskDeadCode('if (true) { allow() } else { deny() }', 'typescript')
    assert.equal(masked, `if (true) { allow() }${' '.repeat(' else { deny() }'.length)}`)
  })

  it('a constant-false `if` keeps its `else` arm as the live statement', () => {
    const masked = maskDeadCode('if (false) { deny() } else { allow() }', 'typescript')
    assert.equal(masked, `${' '.repeat('if (false) { deny() } else '.length)}{ allow() }`)
  })

  it('statements after an always-exiting `return` are blanked; hoisted declarations stay live', () => {
    const text = [
      'function h(req) {',
      '  return next()',
      '  requireAdmin(req)',
      '  function helper() { return 1 }',
      '}',
    ].join('\n')
    const masked = maskDeadCode(text, 'typescript')
    assertBlankOnly(text, masked)
    assert.equal(lineOf(masked, 2), '')
    assert.equal(lineOf(masked, 3), 'function helper() { return 1 }')
  })

  it('clean twins: a conditional exit, a `break` escape and a terminal-looking call never mask what follows', () => {
    for (const text of [
      'function h(req) {\n  if (req.ok) return next()\n  requireAdmin(req)\n}',
      'for (;;) {\n  { if (a) break; return }\n  requireAdmin(req)\n}',
      'function h(req) {\n  process.exit(1)\n  requireAdmin(req)\n}',
    ])
      assert.ok(maskDeadCode(text, 'typescript').includes('requireAdmin(req)'), text)
  })

  it('comments are blanked (full-line and trailing); comment-shaped string content stays', () => {
    const text = [
      '// @RolesAllowed("admin")',
      'const u = "//not-a-comment" /* c */',
      '/*',
      ' * x',
      ' */',
    ].join('\n')
    const masked = maskDeadCode(text, 'typescript')
    assertBlankOnly(text, masked)
    assert.deepEqual(
      masked.split('\n').map(l => l.trim()),
      ['', 'const u = "//not-a-comment"', '', '', ''],
    )
  })

  it('the masked text still parses (an unbraced sole body keeps a `;` stand-in arm)', () => {
    const text = [
      'while (x) if (false) deny(); else allow()',
      'while (y) if (false) deny()',
      'if (0) { a() }',
      'function f() { return 1; b() }',
    ].join('\n')
    const masked = maskDeadCode(text, 'typescript')
    assert.equal(lineOf(masked, 0), 'while (x)                         allow()')
    assert.equal(lineOf(masked, 1), `while (y) if (false) ${' '.repeat('deny()'.length - 1)};`)
    const sf = ts.createSourceFile('m.ts', masked, ts.ScriptTarget.Latest, true)
    const diags = (sf as ts.SourceFile & { parseDiagnostics: readonly ts.Diagnostic[] })
      .parseDiagnostics
    assert.equal(diags.length, 0)
  })
})

describe('polyglot IR: constant-false branches and post-exit statements', () => {
  it('Python `if False:` and statements after `raise` are blanked; the `if flag:` twin is live', () => {
    const text = [
      'def h(flag):',
      '    if False:',
      '        require_admin()',
      '    if flag:',
      '        require_admin()',
      '    # require_admin()',
      '    raise Forbidden()',
      '    require_admin()',
      '',
    ].join('\n')
    const masked = maskDeadCode(text, lower('python', text))
    assertBlankOnly(text, masked)
    assert.deepEqual(
      masked.split('\n').map(l => l.trim()),
      [
        'def h(flag):',
        'if False:',
        '',
        'if flag:',
        'require_admin()',
        '',
        'raise Forbidden()',
        '',
        '',
      ],
    )
  })

  it('Go `if false {` and statements after `return` are blanked; a `panic(..)` call is not an exit', () => {
    const text = [
      'package h',
      'func H(c Ctx) error {',
      '\tif false {',
      '\t\trequireAdmin(c)',
      '\t}',
      '\tif c.ok {',
      '\t\trequireAdmin(c)',
      '\t}',
      '\tpanic("x")',
      '\trequireOwner(c)',
      '\t// requireAdmin(c)',
      '\treturn nil',
      '\trequireAdmin(c)',
      '}',
      '',
    ].join('\n')
    const masked = maskDeadCode(text, lower('go', text))
    assertBlankOnly(text, masked)
    assert.deepEqual(
      masked.split('\n').map(l => l.trim()),
      [
        'package h',
        'func H(c Ctx) error {',
        'if false {',
        '',
        '}',
        'if c.ok {',
        'requireAdmin(c)',
        '}',
        'panic("x")',
        'requireOwner(c)',
        '',
        'return nil',
        '',
        '}',
        '',
      ],
    )
  })
})

describe('unparsed text: lexical comments and multi-line string blocks only', () => {
  it('Java text-block content and full-line comments are blanked; no branch is guessed without a parse', () => {
    const text = [
      'class R {',
      '  String t() {',
      '    return """',
      '      {',
      '      """;',
      '  }',
      '  // @RolesAllowed("admin")',
      '  /*',
      '   * @RolesAllowed("admin")',
      '   */',
      '  void d() { if (false) { check(); } }',
      '}',
    ].join('\n')
    const masked = maskDeadCode(text, 'lexical')
    assertBlankOnly(text, masked)
    assert.deepEqual(
      masked.split('\n').map(l => l.trim()),
      [
        'class R {',
        'String t() {',
        'return """',
        '',
        '""";',
        '}',
        '',
        '',
        '',
        '',
        'void d() { if (false) { check(); } }',
        '}',
      ],
    )
  })

  it('clean twins: preprocessor / attribute `#` lines and a one-line string holding `"""` stay live', () => {
    const text = '#include <x.h>\n#[derive(Debug)]\nprint("\\"\\"\\"")\n{ x }\n'
    assert.equal(maskDeadCode(text, 'lexical'), text)
  })

  it('`maskDeadCodeLines` keeps the line array shape', () => {
    const lines = ['def f():', '    # c', '    return 1']
    const sf = lower('python', lines.join('\n'))
    assert.deepEqual(maskDeadCodeLines(lines, sf), ['def f():', '       ', '    return 1'])
  })
})

describe('post-fetch checks read the WHOLE file through its own syntax (pmr-8f26f2139c57)', () => {
  const bound = (...names: string[]): ReadonlySet<string> => new Set(names)

  it('Go: a tenant check after an unconditional `return` is dead; the live twin satisfies the obligation', () => {
    const src = (exit: string): string[] => [
      'package h',
      'func GetInvoice(c Ctx) {',
      '\tdb.First(&invoice, id)',
      exit,
      '\tif invoice.TeamID != teamOf(c) {',
      '\t\tabort(c)',
      '\t}',
      '}',
      '',
    ]
    const dead = src('\treturn'),
      live = src('\tlog(c)')
    const check = (lines: string[]): boolean =>
      hasPostFetchTenantCheck(
        lines,
        lower('go', lines.join('\n')),
        2,
        3,
        undefined,
        bound('invoice', 'id'),
      )
    assert.equal(check(dead), false, 'post-exit tenant check never satisfies the obligation')
    assert.equal(check(live), true, 'live clean twin')
  })

  it('Python: a tenant check inside an `if False:` arm is dead; the live twin satisfies the obligation', () => {
    const src = (test: string): string[] => [
      'def show(request, pk):',
      '    doc = Document.objects.get(pk=pk)',
      `    if ${test}:`,
      '        if doc.org_id != request.user.org_id:',
      '            raise PermissionDenied()',
      '    return doc',
      '',
    ]
    const check = (lines: string[]): boolean =>
      hasPostFetchTenantCheck(
        lines,
        lower('python', lines.join('\n')),
        1,
        2,
        undefined,
        bound('doc', 'pk'),
      )
    assert.equal(check(src('False')), false, 'constant-false arm never satisfies the obligation')
    assert.equal(check(src('request.user')), true, 'live clean twin')
  })

  it('TS: a class-method window is masked through the whole-file AST (a lone method slice does not parse)', () => {
    const src = (exit: string): string[] => [
      'class DocController {',
      '  async show(id: string, user: User) {',
      '    const doc = await prisma.doc.findUnique({ where: { id } })',
      exit,
      '    if (doc.orgId !== user.orgId) throw new ForbiddenException()',
      '    return doc',
      '  }',
      '}',
    ]
    const check = (lines: string[]): boolean =>
      hasPostFetchTenantCheck(lines, 'typescript', 2, 3, undefined, bound('doc', 'id'))
    assert.equal(
      check(src('    return null')),
      false,
      'post-return tenant check never satisfies the obligation',
    )
    assert.equal(check(src('    audit(id)')), true, 'live clean twin')
  })

  it('every production `maskDeadCode` call names its syntax (no silent JS / TS default)', () => {
    const roots = ['src', 'worker'].map(d => new URL(`../${d}/`, import.meta.url))
    const files = roots.flatMap(root =>
      readdirSync(root, { recursive: true, encoding: 'utf8' })
        .filter(rel => /\.(?:ts|mts|tsx)$/.test(rel))
        .map(rel => new URL(rel, root)),
    )
    const offenders: string[] = []
    let calls = 0
    for (const file of files) {
      const text = readFileSync(file, 'utf8')
      if (!text.includes('maskDeadCode(')) continue
      const sf = ts.createSourceFile(file.pathname, text, ts.ScriptTarget.Latest, true)
      const visit = (n: ts.Node): void => {
        if (
          ts.isCallExpression(n) &&
          ts.isIdentifier(n.expression) &&
          n.expression.text === 'maskDeadCode'
        ) {
          calls += 1
          if (n.arguments.length < 2)
            offenders.push(
              `${file.pathname}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`,
            )
        }
        ts.forEachChild(n, visit)
      }
      visit(sf)
    }
    assert.ok(calls > 0, 'scan found the production callers')
    assert.deepEqual(offenders, [])
  })
})
