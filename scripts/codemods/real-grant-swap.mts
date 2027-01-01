/** The text edits of `real-grant.mts`: the real grant in place of a cast, and the test context passed down to it. */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import { scanInternalMockHits } from '../static-invariants/no-internal-mocks.mts'
import { isFunctionNode, namesInScope } from './real-grant-read.mts'

const HELPER = 'tests/helpers/real-grant.ts'

export interface Edit {
  readonly start: number
  readonly end: number
  readonly text: string
}

export function applied(text: string, edits: readonly Edit[]): string {
  let out = text
  for (const e of [...edits].sort((x, y) => y.start - x.start || y.end - x.end))
    out = out.slice(0, e.start) + e.text + out.slice(e.end)
  return out
}

export const parse = (file: string, text: string): ts.SourceFile =>
  ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)

export function* nodesOf(root: ts.Node): Generator<ts.Node> {
  yield root
  for (const child of root.getChildren()) yield* nodesOf(child)
}

const inserted = (at: number, text: string): Edit => ({ start: at, end: at, text })

type Context =
  | { readonly kind: 'context'; readonly name: string; readonly edits: readonly Edit[] }
  | { readonly kind: 'none'; readonly why: string }

const TEST_CALLS: ReadonlySet<string> = new Set(['test', 'it'])

/** Whether `f` is the body of a test: `test(name, f)`, `test.only(name, f)`, `t.test(name, f)`. */
function isTestBody(f: ts.Node): boolean {
  if (!ts.isArrowFunction(f) && !ts.isFunctionExpression(f)) return false
  if (!ts.isCallExpression(f.parent) || f.parent.expression === f) return false
  const callee = f.parent.expression
  return [
    callee,
    ...(ts.isPropertyAccessExpression(callee) ? [callee.expression, callee.name] : []),
  ]
    .filter(ts.isIdentifier)
    .some(({ text }) => TEST_CALLS.has(text))
}

const isSuiteBody = (f: ts.Node): boolean =>
  ts.isCallExpression(f.parent) && /^(describe|suite)\b/.test(f.parent.expression.getText())

const parameterEdit = (f: ts.SignatureDeclaration, text: string): Edit => {
  const [first] = f.parameters
  if (first) return inserted(first.getStart(), `${text}, `)
  const open = f.getChildren().find(c => c.kind === ts.SyntaxKind.OpenParenToken)
  return inserted(open ? open.end : f.getStart(), text)
}

/** Where `own`, a name that the top of the file or of a suite declares, is used as a value. */
function usesOf(own: ts.Identifier, declared: ts.Node, sf: ts.SourceFile): ts.Identifier[] {
  return [...nodesOf(sf)].filter((n): n is ts.Identifier => {
    if (!ts.isIdentifier(n) || n.text !== own.text || n === own) return false
    const { parent } = n
    // `ReturnType<typeof name>` stays as it is.
    const isName =
      ts.isTypeQueryNode(parent) ||
      ((ts.isVariableDeclaration(parent) ||
        ts.isParameter(parent) ||
        ts.isFunctionDeclaration(parent)) &&
        parent.name === n) ||
      (ts.isPropertyAccessExpression(parent) && parent.name === n) ||
      (ts.isBindingElement(parent) && parent.propertyName === n) ||
      (!ts.isShorthandPropertyAssignment(parent) &&
        !ts.isBindingElement(parent) &&
        (ts.isPropertyAssignment(parent) || ts.isPropertySignature(parent)) &&
        parent.name === n)
    return !isName && namesInScope(n).get(n.text)?.node === declared
  })
}

/**
 * How `at` gets the context of the test that runs it: it is in scope, or the test takes it as a parameter and every helper on
 * the way to `at` passes it on. A constant that the whole file shares becomes such a helper: each use makes its own.
 */
export function contextAt(at: ts.Node, sf: ts.SourceFile, passing: ReadonlySet<ts.Node>): Context {
  const none = (why: string): Context => ({ kind: 'none', why })
  const names = namesInScope(at)
  let helper: ts.SignatureDeclaration | null = null
  let constant: ts.VariableDeclaration | null = null
  for (let p = at.parent; p !== undefined; p = p.parent) {
    if (ts.isVariableDeclaration(p)) constant = p
    if (!isFunctionNode(p)) continue
    const [first] = p.parameters
    const isContext = isTestBody(p) || /\bTestContext\b/.test(first?.type?.getText() ?? '')
    if (isContext && first)
      return ts.isIdentifier(first.name) && names.get(first.name.text)?.node === first
        ? { kind: 'context', name: first.name.text, edits: [] }
        : none('the test context is hidden where the cast is used')
    if (isTestBody(p)) {
      const hidden = names.get('t')
      return hidden && hidden.node.pos >= p.pos
        ? none('another `t` hides the test context')
        : { kind: 'context', name: 't', edits: [parameterEdit(p, 't')] }
    }
    // The body of `describe` runs once, before its tests: what it declares is shared as at the top of the file.
    if (isSuiteBody(p)) break
    helper = p
    constant = null
  }
  const declared =
    helper === null ? constant : ts.isFunctionDeclaration(helper) ? helper : helper.parent
  if (!declared || !(ts.isFunctionDeclaration(declared) || ts.isVariableDeclaration(declared)))
    return none('neither a test nor a named helper makes it')
  const own = declared.name
  const statement = ts.isFunctionDeclaration(declared) ? declared : declared.parent.parent
  if (!own || !ts.isIdentifier(own) || passing.has(declared))
    return none('neither a test nor a named helper makes it')
  if (names.has('t')) return none('another `t` hides the test context')
  const exported =
    ts.canHaveModifiers(statement) &&
    ts.getModifiers(statement)?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
  if (exported)
    return none(`\`${own.text}\` is exported: its callers in other files pass no context`)

  const edits: Edit[] = []
  if (helper) edits.push(parameterEdit(helper, 't: TestContext'))
  else if (ts.isVariableDeclaration(declared) && declared.initializer) {
    const { initializer } = declared
    const isObject = ts.isObjectLiteralExpression(initializer)
    edits.push(inserted(initializer.getStart(), `(t: TestContext) => ${isObject ? '(' : ''}`))
    if (isObject) edits.push(inserted(initializer.end, ')'))
  }
  for (const use of usesOf(own, declared, sf)) {
    const call =
      ts.isCallExpression(use.parent) && use.parent.expression === use ? use.parent : null
    if (helper && !call) return none(`\`${own.text}\` is passed on as a value`)
    const caller = contextAt(use, sf, new Set([...passing, declared]))
    if (caller.kind === 'none') return caller
    edits.push(...caller.edits)
    const open = call?.getChildren().find(c => c.kind === ts.SyntaxKind.OpenParenToken)
    if (helper && call && open)
      edits.push(inserted(open.end, call.arguments.length > 0 ? `${caller.name}, ` : caller.name))
    else if (ts.isShorthandPropertyAssignment(use.parent))
      edits.push(inserted(use.end, `: ${own.text}(${caller.name})`))
    else edits.push(inserted(use.end, `(${caller.name})`))
  }
  return { kind: 'context', name: 't', edits }
}

/** Adds `names` to the import of `from`, or that import. */
function importEdits(sf: ts.SourceFile, from: string, names: readonly string[]): Edit[] {
  const imports = sf.statements.filter(ts.isImportDeclaration)
  const same = imports.flatMap(i => {
    const named = i.importClause?.namedBindings
    const isSame = ts.isStringLiteral(i.moduleSpecifier) && i.moduleSpecifier.text === from
    return isSame && named && ts.isNamedImports(named) && !i.importClause?.isTypeOnly ? [named] : []
  })
  const known = new Set(
    imports
      .filter(i => ts.isStringLiteral(i.moduleSpecifier) && i.moduleSpecifier.text === from)
      .flatMap(i => [...nodesOf(i)].filter(ts.isImportSpecifier).map(e => e.name.text)),
  )
  const missing = names.filter(name => !known.has(name.replace('type ', '')))
  if (missing.length === 0) return []
  const last = same[0]?.elements.at(-1)
  if (last) return [inserted(last.end, `, ${missing.join(', ')}`)]
  const line = `import { ${missing.join(', ')} } from '${from}'\n`
  const end = imports.at(-1)?.end
  return [end === undefined ? inserted(0, line) : inserted(end, `\n${line.trimEnd()}`)]
}

const LOCAL_LAB = 'process.env.KOVO_ALLOW_LOCAL_LAB'

export interface Found {
  readonly cast: ts.Expression
  readonly object: ts.ObjectLiteralExpression
}

export type Passed = Extract<Context, { kind: 'context' }>

/** What a trial puts where the cast stood, given the expression of the real grant. */
type Shape = (real: string) => string

/** The file with `shape` in place of the cast, and all that the real grant needs around it. */
export function swapped(
  sf: ts.SourceFile,
  file: string,
  found: Found,
  context: Passed,
  setup: string,
  shape: Shape,
): string {
  const edits = [...new Map(context.edits.map(e => [`${e.start} ${e.text}`, e])).values()]
  const start = found.cast.getStart(sf)
  const real = `realGrant(${context.name}, ${setup}).grant`
  edits.push({ start, end: found.cast.end, text: shape(real) })
  const needsType = edits.some(e => e.text.includes('t: TestContext'))
  const fromNode = needsType ? ['type TestContext'] : []
  let text = applied(sf.text, edits)
  const helper = posix.relative(posix.dirname(file), HELPER)
  const specifier = helper.startsWith('.') ? helper : `./${helper}`
  for (const [from, names] of [
    ['node:test', fromNode],
    [specifier, ['realGrant']],
  ] as const)
    if (names.length > 0) text = applied(text, importEdits(parse(file, text), from, names))
  const needsLab = !setup.includes("environment: 'public'") && !text.includes(`${LOCAL_LAB} = `)
  const end = parse(file, text).statements.filter(ts.isImportDeclaration).at(-1)?.end ?? 0
  return needsLab ? applied(text, [inserted(end, `\n\n${LOCAL_LAB} = '1'`)]) : text
}

/** The cast around `object` into `Grant`, or `null` when the object is forced from elsewhere. */
function castAround(object: ts.Expression): ts.Expression | null {
  let now: ts.Node = object
  for (;;) {
    const { parent } = now
    // `{ ...{ canRead }, tier: 3 } as Grant`: the finder names the object inside.
    const spread = ts.isSpreadAssignment(parent) ? parent.parent : parent
    const isPart = ts.isSpreadAssignment(parent) || ts.isParenthesizedExpression(parent)
    if (!isPart && !ts.isAsExpression(parent)) return null
    now = spread
    if (ts.isAsExpression(now) && now.type.getText() === 'Grant') return now
  }
}

const plain = (text: string): string => text.replace(/\s+/g, '').replace(/,(?=[)\]}])/g, '')

/** The casts of hand-made objects to `Grant` in `text`; `found` is `null` when the object does not stand in the cast. */
export function grantCasts(
  sf: ts.SourceFile,
  file: string,
): { line: number; found: Found | null }[] {
  const taken = new Set<ts.Node>()
  const objects = [...nodesOf(sf)].filter(ts.isObjectLiteralExpression)
  return scanInternalMockHits(sf.text, file)
    .filter(hit => hit.kind === 'forced-fake' && hit.target.includes('forced by `as Grant`'))
    .map(({ line, code }) => {
      const object = objects.find(
        o =>
          !taken.has(o) &&
          sf.getLineAndCharacterOfPosition(o.getStart(sf)).line + 1 === line &&
          plain(o.getText(sf)) === code,
      )
      const cast = object ? castAround(object) : null
      if (object) taken.add(object)
      const whole = cast && unwrapExpression(cast)
      return {
        line,
        found:
          cast && whole && ts.isObjectLiteralExpression(whole) ? { cast, object: whole } : null,
      }
    })
}
