/**
 * Polyglot syntax IR contract freeze (C61 Wave 0a): `src/server/discovery/syntax/polyglot-ir.ts` stays a type-only,
 * import-free, vocabulary-free leaf whose discriminated unions are closed and exhaustively switchable, and whose
 * frozen consumer seams accept the policy extractor's real handler units. Checked with the TypeScript compiler API
 * (the IR is never imported at runtime here, so it cannot become a test-only module).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const IR = join(REPO_ROOT, 'src/server/discovery/syntax/polyglot-ir.ts')
const MODEL_TYPES = join(REPO_ROOT, 'src/server/discovery/audit/policy-model-types.ts')
const IR_SOURCE = readFileSync(IR, 'utf8')
const IR_SF = ts.createSourceFile(IR, IR_SOURCE, ts.ScriptTarget.ES2022, true)

/** Type-checks `body` (with `I` = the IR module, `M` = the policy model types) and returns error codes per case. */
function typeErrorsByCase(body: string): Map<string, number[]> {
  const file = join(REPO_ROOT, 'tests/__polyglot_ir_contract_probe__.ts')
  const source = [
    `import type * as I from '${IR}'`,
    `import type * as M from '${MODEL_TYPES}'`,
    'export {}',
    'declare function assertNever(x: never): never',
    'type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false',
    'declare function same<T extends true>(): T',
    body,
  ].join('\n')
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const readFile = host.readFile.bind(host)
  host.readFile = name => (resolve(name) === file ? source : readFile(name))
  const fileExists = host.fileExists.bind(host)
  host.fileExists = name => resolve(name) === file || fileExists(name)
  const getSourceFile = host.getSourceFile.bind(host)
  host.getSourceFile = (name, lang, ...rest) =>
    resolve(name) === file
      ? ts.createSourceFile(name, source, lang)
      : getSourceFile(name, lang, ...rest)
  const program = ts.createProgram([file], options, host)
  const sf = program.getSourceFile(file)!
  const lines = source.split('\n')
  const out = new Map<string, number[]>()
  for (const d of ts.getPreEmitDiagnostics(program, sf)) {
    if (d.file?.fileName !== sf.fileName || d.start === undefined) {
      out.set('outside-probe', [...(out.get('outside-probe') ?? []), d.code])
      continue
    }
    const line = lines[sf.getLineAndCharacterOfPosition(d.start).line] ?? ''
    const id = /case:([\w-]+)/.exec(line)?.[1] ?? 'unlabelled'
    out.set(id, [...(out.get(id) ?? []), d.code])
  }
  return out
}

/** Exhaustive switch over `expr.kind` listing `kinds`; the `assertNever` line carries the case label. */
function exhaustiveSwitch(
  id: string,
  type: string,
  kinds: readonly string[],
  field = 'kind',
): string {
  const cases = kinds.map(k => `    case '${k}': return 0`).join('\n')
  return [
    `function sw_${id.replace(/-/g, '_')}(x: ${type}): number {`,
    `  switch (x.${field}) {`,
    cases,
    `    default: return assertNever(x) // case:${id}`,
    '  }',
    '}',
  ].join('\n')
}

const CLOSED_UNIONS: ReadonlyArray<{
  id: string
  type: string
  field?: string
  kinds: readonly string[]
}> = [
  { id: 'syntax-file', type: 'I.SyntaxFile', kinds: ['parsed', 'unparsed'] },
  {
    id: 'unparsed-reason',
    type: 'I.UnparsedSyntaxFile',
    field: 'reason',
    kinds: ['unsupported_language', 'budget_exceeded', 'parse_fault'],
  },
  {
    id: 'expr',
    type: 'I.Expr',
    kinds: [
      'ident',
      'member',
      'index',
      'call',
      'new',
      'string',
      'template',
      'symbol',
      'number',
      'bool',
      'null',
      'list',
      'map',
      'unary',
      'binary',
      'func',
      'opaque',
    ],
  },
  {
    id: 'stmt',
    type: 'I.Stmt',
    kinds: ['expr', 'assign', 'return', 'if', 'loop', 'try', 'throw', 'decl', 'opaque'],
  },
  { id: 'decl', type: 'I.Decl', kinds: ['function', 'type', 'variable', 'opaque'] },
  { id: 'template-part', type: 'I.TemplatePart', kinds: ['text', 'expr'] },
  { id: 'const-value', type: 'I.ConstValue', kinds: ['string', 'number', 'bool'] },
]

test('IR module is a type-only, import-free leaf: every statement is an exported interface or type alias', () => {
  const offenders: string[] = []
  for (const st of IR_SF.statements) {
    const exported = ts
      .getModifiers(st as ts.HasModifiers)
      ?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
    const typeOnly = ts.isInterfaceDeclaration(st) || ts.isTypeAliasDeclaration(st)
    if (!typeOnly || !exported) offenders.push(`${ts.SyntaxKind[st.kind]}@${st.getStart()}`)
  }
  assert.deepEqual(
    offenders,
    [],
    'polyglot IR must declare only exported interfaces / type aliases',
  )
  const moduleRefs: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isImportTypeNode(n) || ts.isExternalModuleReference(n)) moduleRefs.push(n.getText())
    ts.forEachChild(n, visit)
  }
  visit(IR_SF)
  assert.deepEqual(
    moduleRefs,
    [],
    'polyglot IR must not reference any other module (no audit/** or parser types)',
  )
})

test('IR members never use optional `?` except the documented extractor-unit mirror field', () => {
  const optional: string[] = []
  const visit = (n: ts.Node, owner: string): void => {
    if ((ts.isPropertySignature(n) || ts.isMethodSignature(n)) && n.questionToken)
      optional.push(`${owner}.${n.name.getText()}`)
    const next = ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n) ? n.name.text : owner
    ts.forEachChild(n, c => visit(c, next))
  }
  visit(IR_SF, '')
  assert.deepEqual(optional, ['SyntaxUnitShape.routeHint'])
})

test('IR code tokens carry no framework or principal vocabulary (comments excluded)', () => {
  const FORBIDDEN = new Set([
    'admin',
    'owner',
    'superuser',
    'tenant',
    'moderator',
    'gin',
    'chi',
    'echo',
    'django',
    'flask',
    'fastapi',
    'rails',
    'sinatra',
    'spring',
    'laravel',
    'symfony',
    'aspnet',
    'express',
    'nest',
  ])
  const hits: string[] = []
  const words = (s: string): string[] =>
    s
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .split(/[^A-Za-z0-9]+/)
      .map(w => w.toLowerCase())
      .filter(Boolean)
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) || ts.isStringLiteral(n))
      for (const w of words(n.text)) if (FORBIDDEN.has(w)) hits.push(`${n.text}@${n.getStart()}`)
    ts.forEachChild(n, visit)
  }
  visit(IR_SF)
  assert.deepEqual(hits, [])
})

test('every IR union is closed: exhaustive switches typecheck and pin the exact variant sets', () => {
  const body = [
    ...CLOSED_UNIONS.map(u => exhaustiveSwitch(u.id, u.type, u.kinds, u.field)),
    ...CLOSED_UNIONS.map(
      u =>
        `same<Equal<${u.type}['${u.field ?? 'kind'}'], ${u.kinds.map(k => `'${k}'`).join(' | ')}>>() // case:pin-${u.id}`,
    ),
    `same<Equal<I.SyntaxLang, 'go' | 'python' | 'ruby' | 'java' | 'php' | 'csharp' | 'rust'>>() // case:pin-lang`,
    `same<Equal<I.TypeForm, 'class' | 'struct' | 'interface' | 'enum' | 'record' | 'trait' | 'module'>>() // case:pin-form`,
    `same<Equal<keyof I.Span, 'startOffset' | 'endOffset' | 'startLine' | 'endLine' | 'startCol' | 'endCol'>>() // case:pin-span`,
    `same<Equal<keyof I.SyntaxCacheKey, 'realpath' | 'byteLength' | 'sha256'>>() // case:pin-cache-key`,
  ].join('\n')
  assert.deepEqual(Object.fromEntries(typeErrorsByCase(body)), {})
})

test('dropping any one variant from an exhaustive switch is a compile error (unions are not open-ended)', () => {
  const body = CLOSED_UNIONS.map(u =>
    exhaustiveSwitch(`drop-${u.id}`, u.type, u.kinds.slice(1), u.field),
  ).join('\n')
  const errors = typeErrorsByCase(body)
  for (const u of CLOSED_UNIONS) assert.deepEqual(errors.get(`drop-${u.id}`), [2345], u.id)
  assert.equal(errors.size, CLOSED_UNIONS.length, JSON.stringify(Object.fromEntries(errors)))
})

test('frozen consumer seams accept the extractor handler units and reject unparsed files', () => {
  const errors = typeErrorsByCase(
    [
      'declare const units: M.Unit[], files: I.SyntaxFile[], c: I.GoRouteSyntaxConsumer',
      'declare const labelsOf: I.GoMiddlewareLabeler, lower: I.GoLowerLabel',
      'const bound: Set<M.Unit> = c.applyGoRouteTable(units, files, labelsOf, lower) // case:apply-real-units',
      'const reads: Set<M.Unit> = c.goRouteSiblingReads(units, units, bound) // case:sibling-real-units',
      'declare const host: I.PolicyUnitSyntaxHost, un: I.UnparsedSyntaxFile',
      "const f: I.SyntaxFile = host.syntaxOf({ rel: 'a.go', realpath: '/r/a.go', text: '' }) // case:syntax-of",
      'const p: I.ParsedSyntaxFile = un // case:unparsed-not-parsed',
      "const r: I.UnparsedSyntaxFile = { kind: 'unparsed', reason: 'parse_fault', rel: 'a.go', ext: '.go' } // case:reason-detail",
      'void reads, f, p, r',
    ].join('\n'),
  )
  assert.deepEqual(Object.fromEntries(errors), {
    'unparsed-not-parsed': [2322],
    'reason-detail': [2353],
  })
})
