import ts from 'typescript-v6'
import { unwrap, type Value } from './test-impact-url-fold.mts'

export type FnLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction
type ImportBinding = { readonly module: string; readonly name: string }
type Scope = {
  readonly fns: Map<string, FnLike>
  readonly consts: Map<string, ts.VariableDeclaration>
}
// Per-node tables (weakly held: they live exactly as long as the parsed source they index).
const IMPORT_TABLES = new WeakMap<ts.SourceFile, ReadonlyMap<string, ImportBinding>>()
const SCOPES = new WeakMap<ts.Node, Scope>()

export function importTable(sf: ts.SourceFile): ReadonlyMap<string, ImportBinding> {
  let table = IMPORT_TABLES.get(sf)
  if (table) return table
  const out = new Map<string, ImportBinding>()
  for (const s of sf.statements) {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier) || !s.importClause)
      continue
    const module = s.moduleSpecifier.text
    const c = s.importClause
    const nb = c.namedBindings
    if (nb && ts.isNamedImports(nb))
      for (const el of nb.elements)
        if (!out.has(el.name.text))
          out.set(el.name.text, { module, name: (el.propertyName ?? el.name).text })
    if (nb && ts.isNamespaceImport(nb) && !out.has(nb.name.text))
      out.set(nb.name.text, { module, name: '*' })
    if (c.name && !out.has(c.name.text)) out.set(c.name.text, { module, name: 'default' })
  }
  IMPORT_TABLES.set(sf, (table = out))
  return table
}

/** Functions (`function f` / `const f = (…) =>`) and plain `const` bindings declared directly in a block. */
function scopeOf(block: ts.Block | ts.SourceFile | ts.ModuleBlock): Scope {
  let scope = SCOPES.get(block)
  if (scope) return scope
  scope = { fns: new Map(), consts: new Map() }
  for (const s of block.statements) {
    if (ts.isFunctionDeclaration(s) && s.name && s.body && !scope.fns.has(s.name.text))
      scope.fns.set(s.name.text, s)
    if (!ts.isVariableStatement(s)) continue
    const isConst = (s.declarationList.flags & ts.NodeFlags.Const) !== 0
    for (const d of s.declarationList.declarations) {
      if (!ts.isIdentifier(d.name)) continue
      const init = d.initializer && unwrap(d.initializer)
      if (
        init &&
        (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) &&
        !scope.fns.has(d.name.text)
      )
        scope.fns.set(d.name.text, init)
      if (isConst && !scope.consts.has(d.name.text)) scope.consts.set(d.name.text, d)
    }
  }
  SCOPES.set(block, scope)
  return scope
}

/** Innermost lexically visible scope entry named by `id`. */
function lexical<T>(id: ts.Identifier, pick: (scope: Scope) => T | undefined): T | undefined {
  for (let n: ts.Node | undefined = id.parent; n; n = n.parent)
    if (ts.isBlock(n) || ts.isSourceFile(n) || ts.isModuleBlock(n)) {
      const hit = pick(scopeOf(n))
      if (hit) return hit
    }
  return undefined
}

/**
 * A value built from an unbound parameter: its reachable call sites are followed with the arguments bound, so the
 * unbound body (the helper read on its own) never counts.
 */
export function callerBound(v: Value): boolean {
  if (v.k === 'alts') return v.options.some(callerBound)
  return v.k === 'str' && v.parts.some(p => 'hole' in p && p.hole === 'caller')
}

export const localConst = (id: ts.Identifier): ts.VariableDeclaration | undefined =>
  lexical(id, s => s.consts.get(id.text))
export const localFn = (id: ts.Identifier): FnLike | undefined =>
  lexical(id, s => s.fns.get(id.text))
export const topLevelFn = (sf: ts.SourceFile, name: string): FnLike | undefined =>
  scopeOf(sf).fns.get(name)

type SpawnSyntax = {
  readonly args: readonly ts.Expression[]
  readonly inlineArgv: boolean
  readonly options: readonly { key: string; value: ts.Expression }[]
  readonly entry: { runtime: 'node' | 'shell'; path: ts.Expression } | undefined
}

/** Decode subprocess call shapes without evaluating a command line or inspecting later argv for entrypoints. */
export function spawnSyntax(call: ts.CallExpression, name: string): SpawnSyntax {
  const [command, second, third] = call.arguments
  const first = command && unwrap(command)
  const hasArgv =
    name === 'spawn' || name === 'spawnSync' || name === 'execFile' || name === 'execFileSync'
  const argv = second && hasArgv ? literalArgv(second, new Set()) : undefined
  const args = argv?.elements ?? []
  const options = [second, third].flatMap(expr => {
    const obj = expr && unwrap(expr)
    if (!obj || !ts.isObjectLiteralExpression(obj)) return []
    return obj.properties.flatMap(p => {
      if (ts.isShorthandPropertyAssignment(p)) return [{ key: p.name.text, value: p.name }]
      if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)))
        return [{ key: p.name.text, value: p.initializer }]
      // An opaque property can override cwd or shell.
      return [{ key: 'shell', value: obj }]
    })
  })
  const path = args[0]
  let entry: SpawnSyntax['entry']
  if (path && !ts.isOmittedExpression(path) && !ts.isSpreadElement(path) && first) {
    if (
      (ts.isStringLiteralLike(first) && first.text === 'node') ||
      (ts.isPropertyAccessExpression(first) &&
        ts.isIdentifier(first.expression) &&
        first.expression.text === 'process' &&
        first.name.text === 'execPath')
    )
      entry = { runtime: 'node', path }
    else if (ts.isStringLiteralLike(first) && (first.text === 'bash' || first.text === 'sh'))
      entry = { runtime: 'shell', path }
  }
  return {
    args: argv ? args : second && !ts.isObjectLiteralExpression(unwrap(second)) ? [second] : [],
    inlineArgv: !!second && ts.isArrayLiteralExpression(unwrap(second)),
    options,
    entry,
  }
}

function literalArgv(
  expr: ts.Expression,
  seen: Set<ts.Node>,
): ts.ArrayLiteralExpression | undefined {
  const node = unwrap(expr)
  if (seen.has(node)) return undefined
  seen.add(node)
  if (ts.isArrayLiteralExpression(node)) return node
  if (!ts.isIdentifier(node)) return undefined
  const decl = localConst(node)
  if (!decl?.initializer) return undefined
  // A const array can still be mutated or escape through another reference.
  const escapes = (n: ts.Node): boolean =>
    (n !== node &&
      n !== decl.name &&
      ts.isIdentifier(n) &&
      n.text === node.text &&
      localConst(n) === decl) ||
    (ts.forEachChild(n, child => escapes(child) || undefined) ?? false)
  return escapes(decl.getSourceFile()) ? undefined : literalArgv(decl.initializer, seen)
}
