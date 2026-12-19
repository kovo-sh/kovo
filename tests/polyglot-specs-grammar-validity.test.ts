/**
 * C61 Wave 1a grammar spec validity (hermetic, <5s): every node-kind, field-name, and keyword-token string the seven
 * polyglot language specs declare must exist in the pinned `@vscode/tree-sitter-wasm` grammar it names (walked via
 * `Language.nodeTypeCount` / `nodeTypeForId` / `fieldNameForId`, never a hand-copied list), the specs share one
 * category shape, sample parses resolve the declared role fields, the runtime reports UTF-16 code-unit offsets and
 * columns on astral / CJK / CRLF / BOM input, and the PHP tag-less fragment shift maps positions back exactly.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { before, describe, test } from 'node:test'

import type { SyntaxLang, TypeForm } from '../src/server/discovery/syntax/polyglot-ir.ts'
import { CSHARP_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/csharp.ts'
import { GO_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/go.ts'
import { JAVA_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/java.ts'
import {
  isPhpExitConstruct,
  PHP_FRAGMENT_OPEN_TAG,
  PHP_OPAQUE_CONTROL,
  PHP_SYNTAX_SPEC,
  phpParseSource,
  phpSourcePoint,
} from '../src/server/discovery/syntax/specs/php.ts'
import { PYTHON_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/python.ts'
import { RUBY_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/ruby.ts'
import { RUST_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/rust.ts'

type KindCategory =
  | 'comment'
  | 'namespace'
  | 'import'
  | 'constant'
  | 'function'
  | 'typeDeclaration'
  | 'variable'
  | 'parameter'
  | 'annotation'
  | 'closure'
  | 'call'
  | 'construct'
  | 'member'
  | 'argumentList'
  | 'identifier'
  | 'string'
  | 'number'
  | 'bool'
  | 'null'
  | 'branch'
  | 'alternative'
  | 'switch'
  | 'switchCase'
  | 'loop'
  | 'return'
  | 'throw'
  | 'exit'
  | 'try'
  | 'handler'
  | 'finalizer'
  | 'block'
  | 'modifier'
  | 'base'
type FieldRole =
  | 'name'
  | 'body'
  | 'parameters'
  | 'receiver'
  | 'returnType'
  | 'type'
  | 'callee'
  | 'callReceiver'
  | 'arguments'
  | 'memberObject'
  | 'memberProperty'
  | 'condition'
  | 'subject'
  | 'consequence'
  | 'alternative'
  | 'target'
  | 'value'
  | 'superclass'
  | 'decorated'
  | 'importSource'
  | 'importAlias'
  | 'annotationName'
  | 'annotationArguments'
  | 'tag'
type Visibility =
  | { readonly kind: 'modifier_tokens'; readonly tokens: readonly string[] }
  | { readonly kind: 'identifier_case' }
  | { readonly kind: 'name_convention' }
  | { readonly kind: 'section_call' }

/** Exact (closed) spec shape: a spec missing or adding a category fails typecheck here before it fails at runtime. */
interface SyntaxSpecShape {
  readonly lang: SyntaxLang
  readonly grammar: string
  readonly root: string
  readonly kinds: { readonly [K in KindCategory]: readonly string[] }
  readonly typeForm: { readonly [K in TypeForm]: readonly string[] }
  readonly fields: { readonly [K in FieldRole]: readonly string[] }
  readonly visibility: Visibility
}

const SPECS = {
  go: GO_SYNTAX_SPEC,
  python: PYTHON_SYNTAX_SPEC,
  ruby: RUBY_SYNTAX_SPEC,
  java: JAVA_SYNTAX_SPEC,
  php: PHP_SYNTAX_SPEC,
  csharp: CSHARP_SYNTAX_SPEC,
  rust: RUST_SYNTAX_SPEC,
} as const satisfies { readonly [L in SyntaxLang]: SyntaxSpecShape }
const SPEC_LIST: readonly SyntaxSpecShape[] = Object.values(SPECS)

// ---- tree-sitter runtime (createRequire keeps typecheck independent of node_modules, as in the wasm smoke test) ---

interface TsPoint {
  row: number
  column: number
}
interface TsNode {
  type: string
  text: string
  isNamed: boolean
  startIndex: number
  endIndex: number
  startPosition: TsPoint
  endPosition: TsPoint
  hasError: boolean
  children: TsNode[]
  childForFieldName(field: string): TsNode | null
}
interface TsTree {
  rootNode: TsNode
  delete(): void
}
interface TsParser {
  setLanguage(language: TsLanguage): void
  parse(source: string): TsTree | null
  delete(): void
}
interface TsLanguage {
  readonly nodeTypeCount: number
  readonly fieldCount: number
  nodeTypeForId(id: number): string | null
  nodeTypeIsNamed(id: number): boolean
  fieldNameForId(id: number): string | null
}
interface TsModule {
  Parser: { init(opts: { locateFile: () => string }): Promise<void>; new (): TsParser }
  Language: { load(wasm: Uint8Array): Promise<TsLanguage> }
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

interface GrammarVocabulary {
  readonly language: TsLanguage
  readonly named: ReadonlySet<string>
  readonly tokens: ReadonlySet<string>
  readonly fields: ReadonlySet<string>
}
const grammars = new Map<string, GrammarVocabulary>()
let ParserCtor: TsModule['Parser'] | null = null

/** Every named node type, anonymous token, and field name the loaded grammar declares, walked by numeric id. */
function vocabularyOf(language: TsLanguage): GrammarVocabulary {
  const named = new Set<string>()
  const tokens = new Set<string>()
  for (let id = 0; id < language.nodeTypeCount; id++) {
    const type = language.nodeTypeForId(id)
    if (type === null) continue
    ;(language.nodeTypeIsNamed(id) ? named : tokens).add(type)
  }
  const fields = new Set<string>()
  for (let id = 1; id <= language.fieldCount; id++) {
    const field = language.fieldNameForId(id)
    if (field !== null) fields.add(field)
  }
  return { language, named, tokens, fields }
}

function vocab(spec: SyntaxSpecShape): GrammarVocabulary {
  const found = grammars.get(spec.grammar)
  assert.ok(found, `${spec.lang}: grammar ${spec.grammar} not loaded`)
  return found
}

function parse(spec: SyntaxSpecShape, source: string): TsTree {
  assert.ok(ParserCtor, 'tree-sitter runtime not initialized')
  const parser = new ParserCtor()
  try {
    parser.setLanguage(vocab(spec).language)
    const tree = parser.parse(source)
    assert.ok(tree, `${spec.lang}: parse returned no tree`)
    return tree
  } finally {
    parser.delete()
  }
}

function* walk(node: TsNode): Generator<TsNode> {
  yield node
  for (const child of node.children) yield* walk(child)
}

describe('C61 polyglot grammar specs', () => {
  before(async () => {
    const pkg = JSON.parse(readFileSync(require.resolve(`${TREE_SITTER_PKG}/package.json`), 'utf8'))
    assert.equal(pkg.version, '0.3.1')
    const { Parser, Language } = ((await import(TREE_SITTER_PKG)) as { default: TsModule }).default
    const runtimeWasm = require.resolve(`${TREE_SITTER_PKG}/wasm/tree-sitter.wasm`)
    await Parser.init({ locateFile: () => runtimeWasm })
    ParserCtor = Parser
    for (const spec of SPEC_LIST) {
      const wasm = readFileSync(
        require.resolve(`${TREE_SITTER_PKG}/wasm/tree-sitter-${spec.grammar}.wasm`),
      )
      grammars.set(spec.grammar, vocabularyOf(await Language.load(wasm)))
    }
  })

  test('the seven specs cover every SyntaxLang exactly once with one closed category shape', () => {
    const go = SPECS.go
    for (const [lang, spec] of Object.entries(SPECS)) {
      assert.equal(spec.lang, lang)
      assert.deepEqual(Object.keys(spec).sort(), Object.keys(go).sort(), lang)
      assert.deepEqual(Object.keys(spec.kinds), Object.keys(go.kinds), `${lang} kinds`)
      assert.deepEqual(Object.keys(spec.typeForm), Object.keys(go.typeForm), `${lang} typeForm`)
      assert.deepEqual(Object.keys(spec.fields), Object.keys(go.fields), `${lang} fields`)
    }
    assert.equal(new Set(SPEC_LIST.map(s => s.grammar)).size, SPEC_LIST.length)
  })

  test('every declared node kind, field name, and keyword token exists in its loaded wasm grammar', () => {
    for (const spec of SPEC_LIST) {
      const { named, tokens, fields } = vocab(spec)
      assert.ok(
        named.size > 50 && fields.size > 10,
        `${spec.lang}: grammar vocabulary walk is empty`,
      )
      assert.ok(named.has(spec.root), `${spec.lang}: root ${spec.root}`)
      const kindEntries = [
        ...Object.entries(spec.kinds),
        ...Object.entries(spec.typeForm).map(([form, ks]) => [`typeForm.${form}`, ks] as const),
      ]
      for (const [category, kinds] of kindEntries) {
        assert.equal(new Set(kinds).size, kinds.length, `${spec.lang}.${category}: duplicate kind`)
        for (const kind of kinds) {
          assert.ok(named.has(kind), `${spec.lang}.${category}: '${kind}' is not a named node kind`)
        }
      }
      for (const [role, names] of Object.entries(spec.fields)) {
        assert.equal(new Set(names).size, names.length, `${spec.lang}.fields.${role}: duplicate`)
        for (const name of names) {
          assert.ok(fields.has(name), `${spec.lang}.fields.${role}: '${name}' is not a field name`)
        }
      }
      if (spec.visibility.kind === 'modifier_tokens') {
        assert.ok(spec.visibility.tokens.length > 0, `${spec.lang}: empty visibility tokens`)
        assert.ok(spec.kinds.modifier.length > 0, `${spec.lang}: modifier tokens without a carrier`)
        for (const token of spec.visibility.tokens) {
          assert.ok(tokens.has(token), `${spec.lang}.visibility: '${token}' is not a keyword token`)
        }
      }
    }
  })

  test('PHP opaque-control kinds and the exit keyword exist in the PHP grammar', () => {
    const { named, tokens } = vocab(SPECS.php)
    for (const [effect, kinds] of Object.entries(PHP_OPAQUE_CONTROL)) {
      assert.ok(kinds.length > 0, `php opaque ${effect}: empty`)
      for (const kind of kinds)
        assert.ok(named.has(kind), `php opaque ${effect}: '${kind}' is not a named node kind`)
    }
    assert.ok(
      tokens.has('exit') && isPhpExitConstruct('EXIT'),
      'exit is a case-insensitive keyword',
    )
    assert.equal(isPhpExitConstruct('exit_statement'), false)
  })

  test('a corrupted spec string is rejected by the grammar walk (no vacuous pass)', () => {
    const { named, fields, tokens } = vocab(SPECS.java)
    assert.equal(named.has('method_declarations'), false)
    assert.equal(named.has('public'), false, 'keyword tokens are not named kinds')
    assert.equal(tokens.has('public'), true)
    assert.equal(fields.has('names'), false)
    assert.equal(vocab(SPECS.go).named.has('class_declaration'), false)
  })

  const SAMPLES: { readonly [L in SyntaxLang]: string } = {
    go: 'package p\nfunc (r *T) M(a int) int {\n\tif a > 0 {\n\t\treturn f(a)\n\t}\n\treturn 0\n}\n',
    python: 'def m(a):\n    if a > 0:\n        return f(a)\n    return 0\n',
    ruby: 'def m(a)\n  if a > 0\n    return f(a)\n  end\n  0\nend\n',
    java: 'class A { int m(int a) { if (a > 0) { return f(a); } return 0; } }\n',
    php: '<?php function m($a) { if ($a > 0) { return f($a); } return 0; }\n',
    csharp: 'class A { int M(int a) { if (a > 0) { return F(a); } return 0; } }\n',
    rust: 'fn m(a: i32) -> i32 {\n    if a > 0 {\n        return f(a);\n    }\n    0\n}\n',
  }

  test('sample parses resolve the declared role fields on the declared kinds', () => {
    for (const [lang, spec] of Object.entries(SPECS) as [SyntaxLang, SyntaxSpecShape][]) {
      const tree = parse(spec, SAMPLES[lang])
      try {
        assert.equal(tree.rootNode.type, spec.root, lang)
        assert.equal(tree.rootNode.hasError, false, lang)
        const nodes = [...walk(tree.rootNode)]
        const ofCategory = (category: KindCategory): TsNode[] => {
          const kinds = new Set<string>(spec.kinds[category])
          return nodes.filter(n => n.isNamed && kinds.has(n.type))
        }
        const hasField = (node: TsNode, roles: readonly FieldRole[]): boolean =>
          roles.some(role => spec.fields[role].some(f => node.childForFieldName(f) !== null))
        for (const category of ['function', 'branch', 'call', 'return'] as const) {
          assert.ok(ofCategory(category).length > 0, `${lang}: sample has no ${category} node`)
        }
        for (const fn of ofCategory('function')) {
          assert.ok(hasField(fn, ['name']), `${lang}: ${fn.type} without name`)
          assert.ok(hasField(fn, ['parameters']), `${lang}: ${fn.type} without parameters`)
          assert.ok(hasField(fn, ['body']), `${lang}: ${fn.type} without body`)
        }
        for (const branch of ofCategory('branch')) {
          assert.ok(hasField(branch, ['condition']), `${lang}: ${branch.type} without condition`)
          assert.ok(
            hasField(branch, ['consequence']),
            `${lang}: ${branch.type} without consequence`,
          )
        }
        for (const call of ofCategory('call')) {
          assert.ok(hasField(call, ['callee']), `${lang}: ${call.type} without callee`)
          assert.ok(hasField(call, ['arguments']), `${lang}: ${call.type} without arguments`)
        }
        if (lang === 'go') {
          const method = ofCategory('function')[0]
          assert.ok(method && hasField(method, ['receiver']), 'go: method receiver field')
        }
      } finally {
        tree.delete()
      }
    }
  })

  /** BOM + CRLF + astral (surrogate-pair) + CJK text inside a string literal and a comment, per grammar. */
  const UNICODE_SAMPLES: { readonly [L in SyntaxLang]: string } = {
    go: '﻿package p\r\n// 註 𝒜\r\nvar s = "𝒜漢😀" + x\r\nvar t = 1\r\n',
    python: '﻿# 註 𝒜\r\ns = "𝒜漢😀" + x\r\nt = 1\r\n',
    ruby: '﻿# 註 𝒜\r\ns = "𝒜漢😀" + x\r\nt = 1\r\n',
    java: '﻿// 註 𝒜\r\nclass A {\r\n  String s = "𝒜漢😀" + x;\r\n  int t = 1;\r\n}\r\n',
    php: '﻿<?php\r\n// 註 𝒜\r\n$s = "𝒜漢😀" . $x;\r\n$t = 1;\r\n',
    csharp: '﻿// 註 𝒜\r\nclass A {\r\n  string s = "𝒜漢😀" + x;\r\n  int t = 1;\r\n}\r\n',
    rust: '﻿// 註 𝒜\r\nconst S: &str = "𝒜漢😀";\r\nconst T: i32 = 1;\r\n',
  }

  /** UTF-16 offset where each 0-based row starts (`\r\n` keeps `\r` on the previous row, as tree-sitter does). */
  const rowStarts = (text: string): number[] => {
    const starts = [0]
    for (let i = 0; i < text.length; i++) if (text[i] === '\n') starts.push(i + 1)
    return starts
  }

  test('node offsets and columns are UTF-16 code units on astral / CJK / CRLF / BOM input', () => {
    for (const [lang, spec] of Object.entries(SPECS) as [SyntaxLang, SyntaxSpecShape][]) {
      const text = UNICODE_SAMPLES[lang]
      const starts = rowStarts(text)
      const tree = parse(spec, text)
      try {
        assert.equal(
          tree.rootNode.hasError,
          false,
          `${lang}: BOM / CRLF / astral sample must parse cleanly`,
        )
        for (const node of walk(tree.rootNode)) {
          assert.equal(
            text.slice(node.startIndex, node.endIndex),
            node.text,
            `${lang}: ${node.type}`,
          )
          const { row, column } = node.startPosition
          assert.equal(starts[row]! + column, node.startIndex, `${lang}: ${node.type} start`)
          const end = node.endPosition
          assert.equal(starts[end.row]! + end.column, node.endIndex, `${lang}: ${node.type} end`)
        }
        const literal = [...walk(tree.rootNode)].find(
          n => spec.kinds.string.some(k => k === n.type) && n.text.includes('𝒜漢😀'),
        )
        assert.ok(literal, `${lang}: no string literal over the astral text`)
        assert.equal(literal.endIndex - literal.startIndex, literal.text.length)
        const last = [...walk(tree.rootNode)].filter(n => n.text === '1').at(-1)
        assert.ok(last, `${lang}: trailing number literal`)
        assert.equal(last.startIndex, text.lastIndexOf('1'), `${lang}: offset after astral + CRLF`)
      } finally {
        tree.delete()
      }
    }
  })

  test('PHP tag-less fragment: prefix applied only without `<?`, and positions shift back exactly', () => {
    const tagged = '<?php $a = 1;\n'
    assert.deepEqual(phpParseSource(tagged), { kind: 'tagged', text: tagged })
    const shortTag = '<?= $a ?>\n'
    assert.deepEqual(phpParseSource(shortTag), { kind: 'tagged', text: shortTag })

    const fragment = 'function f($x) {\n  return g($x, "漢😀");\n}\n$y = 1;\n'
    const bare = parse(PHP_SYNTAX_SPEC, fragment)
    try {
      assert.deepEqual(
        bare.rootNode.children.map(n => n.type),
        ['text'],
        'tag-less PHP parses as inline text without the prefix (the debt this helper carries)',
      )
    } finally {
      bare.delete()
    }

    const source = phpParseSource(fragment)
    assert.equal(source.kind, 'fragment')
    assert.equal(source.text, `${PHP_FRAGMENT_OPEN_TAG}${fragment}`)
    assert.equal(PHP_FRAGMENT_OPEN_TAG.length, 6)
    if (source.kind !== 'fragment') return
    assert.equal(source.offsetShift, -6)
    assert.equal(source.row0ColumnShift, -6)

    const starts = rowStarts(fragment)
    const tree = parse(PHP_SYNTAX_SPEC, source.text)
    try {
      assert.equal(tree.rootNode.hasError, false)
      const nodes = [...walk(tree.rootNode)].filter(
        n => n.type !== PHP_SYNTAX_SPEC.root && n.type !== 'php_tag' && n.startIndex >= 6,
      )
      assert.ok(nodes.some(n => n.startPosition.row === 0))
      assert.ok(nodes.some(n => n.startPosition.row > 0))
      for (const node of nodes) {
        const start = phpSourcePoint(source, { index: node.startIndex, ...node.startPosition })
        const end = phpSourcePoint(source, { index: node.endIndex, ...node.endPosition })
        assert.equal(fragment.slice(start.index, end.index), node.text, node.type)
        assert.equal(starts[start.row]! + start.column, start.index, `${node.type} start`)
        assert.equal(starts[end.row]! + end.column, end.index, `${node.type} end`)
      }
      const fnName = nodes.find(n => n.type === 'name' && n.text === 'f')
      assert.ok(fnName)
      assert.deepEqual(
        phpSourcePoint(source, { index: fnName.startIndex, ...fnName.startPosition }),
        { index: 9, row: 0, column: 9 },
      )
      const y = nodes.find(n => n.type === 'variable_name' && n.text === '$y')
      assert.ok(y)
      assert.equal(y.startPosition.column, 0, 'rows after 0 keep their parsed column')
      assert.deepEqual(phpSourcePoint(source, { index: y.startIndex, ...y.startPosition }), {
        index: fragment.indexOf('$y'),
        row: 3,
        column: 0,
      })
    } finally {
      tree.delete()
    }

    const point = { index: 12, row: 0, column: 12 }
    assert.equal(phpSourcePoint({ kind: 'tagged', text: tagged }, point), point)
  })
})
