/**
 * Fail-closed static resolution of repo-wide constant role maps and role arrays for the policy-model extractor.
 *
 *   const TEAM_PERMISSIONS = { MANAGE_TEAM: [TeamRole.ADMIN, TeamRole.OWNER], VIEW_TEAM: [TeamRole.ADMIN, TeamRole.MEMBER] }
 *   const PRIVILEGED = [TeamRole.ADMIN, TeamRole.OWNER] as const
 *
 * A lookup (`TEAM_PERMISSIONS['MANAGE_TEAM']`, `TEAM_PERMISSIONS.MANAGE_TEAM`, a bare `PRIVILEGED`) yields privileged roles
 * IF AND ONLY IF the name has exactly ONE definition across the walked files, the key is a plain top-level property of that
 * object literal, its value is a static array (inline, or one hop to another uniquely defined constant array), and the
 * injected allow-set grammar (`allowSetRoles`) proves EVERY entry privileged. A member-tier or unresolved entry, a spread,
 * a computed value, a missing key, or a second definition anywhere resolves to `null`: no premise (0-FP direction).
 * Key and constant NAMES never decide (a `VIEW_*` key whose entries are all privileged restricts like any other).
 * Grammar only: the role vocabulary is injected.
 */
import ts from 'typescript-v6'
import { constObjects, objectProp } from './policy-nest-permission-flags.ts'
import { allowSetRoles, type RoleSetTools } from './policy-role-sets.ts'
import { parseTsSource } from './ts-parse-memo.ts'

export interface ConstMapSourceFile {
  readonly rel: string
  readonly text: string
}

/** One resolved lookup: the privileged allow set and the defining file (for evidence), or `null` (fail closed). */
export interface ConstRoleMapHit {
  readonly roles: readonly string[]
  readonly file: string
}

export interface ConstRoleMapIndex {
  /** `MAP[KEY]` (key given) or the bare constant array `MAP` (key omitted). */
  readonly lookup: (name: string, key?: string) => ConstRoleMapHit | null
}

function unwrap(expr: ts.Expression): ts.Expression {
  while (
    ts.isParenthesizedExpression(expr) ||
    ts.isAsExpression(expr) ||
    ts.isTypeAssertionExpression(expr) ||
    ts.isSatisfiesExpression(expr)
  )
    expr = expr.expression
  return expr
}

function declaredValue(init: ts.Expression): ts.Expression {
  const value = unwrap(init)
  if (ts.isCallExpression(value) && value.arguments.length === 1) {
    const callee = value.expression
    if (
      ts.isPropertyAccessExpression(callee) &&
      ts.isIdentifier(callee.expression) &&
      callee.expression.text === 'Object' &&
      callee.name.text === 'freeze'
    )
      return unwrap(value.arguments[0]!)
  }
  return value
}

type Definition =
  | { readonly file: string; readonly kind: 'array'; readonly value: ts.ArrayLiteralExpression }
  | { readonly file: string; readonly kind: 'map'; readonly declaration: string }

function staticMap(expr: ts.Expression | undefined): boolean {
  if (!expr || !ts.isObjectLiteralExpression(expr)) return false
  const seen = new Set<string>()
  for (const prop of expr.properties) {
    const name = prop.name
    if (!name || !(ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)))
      return false
    if (seen.has(name.text)) return false
    seen.add(name.text)
  }
  return true
}

function indexDefinitions(files: readonly ConstMapSourceFile[]): Map<string, Definition | null> {
  const defs = new Map<string, Definition | null>()
  for (const f of files) {
    const sf = parseTsSource(f.rel, f.text, false)
    const add = (name: ts.BindingName, def: Definition | null): void => {
      if (ts.isIdentifier(name)) defs.set(name.text, defs.has(name.text) ? null : def)
      else for (const elt of name.elements) if (ts.isBindingElement(elt)) add(elt.name, null)
    }
    const visit = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node)) {
        const value = node.initializer && declaredValue(node.initializer)
        let def: Definition | null = null
        if (value && ts.isArrayLiteralExpression(value)) def = { file: f.rel, kind: 'array', value }
        else if (ts.isIdentifier(node.name)) {
          const first = value && ts.isCallExpression(value) ? value.arguments[0] : value
          if (value && first && staticMap(unwrap(first)))
            def = {
              file: f.rel,
              kind: 'map',
              declaration: `const ${node.name.text} = ${value.getText(sf)}`,
            }
        }
        // Any second declaration is ambiguous, including declarations with dynamic initializers.
        add(node.name, def)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  return defs
}

function parseValue(text: string): ts.Expression | undefined {
  const sf = ts.createSourceFile('role-value.ts', `(${text}\n)`, ts.ScriptTarget.Latest, false)
  const st = sf.statements[0]
  return sf.statements.length === 1 && st && ts.isExpressionStatement(st)
    ? declaredValue(st.expression)
    : undefined
}

/** Reconstruct only static operands so comments inside a member chain cannot contribute role names. */
function roleOperand(expr: ts.Expression): string | undefined {
  if (ts.isStringLiteralLike(expr))
    return expr.text.includes(',') || expr.text.includes('|')
      ? undefined
      : JSON.stringify(expr.text)
  const names: string[] = []
  while (
    ts.isPropertyAccessExpression(expr) &&
    !expr.questionDotToken &&
    ts.isIdentifier(expr.name)
  ) {
    names.push(expr.name.text)
    expr = expr.expression
  }
  if (!ts.isIdentifier(expr)) return undefined
  names.push(expr.text)
  return names.reverse().join('.')
}

function arrayHit(
  value: ts.ArrayLiteralExpression,
  file: string,
  tools: RoleSetTools,
): ConstRoleMapHit | null {
  const operands: string[] = []
  for (const element of value.elements) {
    const operand = roleOperand(unwrap(element))
    if (operand === undefined) return null
    operands.push(operand)
  }
  const roles = allowSetRoles(operands.join(','), tools)
  return roles.length > 0 ? { roles, file } : null
}

/** Build the source index on the first lookup. The injected tools supply the role vocabulary. */
export function buildConstRoleMapIndex(
  files: readonly ConstMapSourceFile[],
  tools: RoleSetTools,
): ConstRoleMapIndex {
  let defs: Map<string, Definition | null> | undefined
  const mapLiterals = new Map<string, string | undefined>()
  const resolve = (name: string, key: string | undefined): ConstRoleMapHit | null => {
    defs ??= indexDefinitions(files)
    const def = defs.get(name)
    if (!def) return null
    if (key === undefined) return def.kind === 'array' ? arrayHit(def.value, def.file, tools) : null
    if (def.kind !== 'map') return null
    if (!mapLiterals.has(name)) mapLiterals.set(name, constObjects(def.declaration).get(name)?.[0])
    const literal = mapLiterals.get(name)
    const prop = literal === undefined ? undefined : objectProp(literal, key)
    const value = prop === undefined ? undefined : parseValue(prop)
    if (!value) return null
    if (ts.isIdentifier(value)) {
      const ref = defs.get(value.text)
      return ref?.kind === 'array' ? arrayHit(ref.value, ref.file, tools) : null
    }
    return ts.isArrayLiteralExpression(value) ? arrayHit(value, def.file, tools) : null
  }
  const memo = new Map<string, ConstRoleMapHit | null>()
  return {
    lookup: (name, key) => {
      const memoKey = JSON.stringify([name, key])
      if (!memo.has(memoKey)) memo.set(memoKey, resolve(name, key))
      return memo.get(memoKey)!
    },
  }
}
