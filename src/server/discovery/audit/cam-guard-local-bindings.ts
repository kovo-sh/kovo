/**
 * Flow-insensitive provenance of the names a body binds (`cam-guard-role-operands.ts`, `layer: discovery`): every
 * declaration initializer AND every later write, so a role operand is never read from its declaration alone when the
 * body reassigns it (`let r = 'admin'; r = 'user'`).
 */
import ts from 'typescript-v6'

/**
 * Every value one name is bound to inside a body, in source order: declaration initializers and write right sides.
 * `opaque` when some binding denotes no single expression value: a bare / loop / catch declaration, a destructuring
 * declaration or assignment, a compound or update write (`x += y`, `x++`), a re-declaration, or a write to a name the
 * body never declares. Only a {@link soleValue} is the name's value; `values` stay the taint / constness union.
 */
export interface LocalBinding {
  readonly values: readonly ts.Expression[]
  readonly opaque: boolean
}

/** The one expression a name always denotes (declared once with a plain initializer, never written), else undefined. */
export const soleValue = (b: LocalBinding): ts.Expression | undefined =>
  !b.opaque && b.values.length === 1 ? b.values[0] : undefined

const isWriteOperator = (k: ts.SyntaxKind): boolean =>
  k >= ts.SyntaxKind.FirstAssignment && k <= ts.SyntaxKind.LastAssignment

/** Identifiers a destructuring assignment target (`[a, { b: c = 1, ...d }] = x`) writes. */
function assignedNames(t: ts.Expression, out: ts.Identifier[]): void {
  const x = ts.isParenthesizedExpression(t) ? t.expression : t
  if (ts.isIdentifier(x)) out.push(x)
  else if (ts.isArrayLiteralExpression(x)) for (const el of x.elements) assignedNames(el, out)
  else if (ts.isSpreadElement(x)) assignedNames(x.expression, out)
  else if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.EqualsToken)
    assignedNames(x.left, out)
  else if (ts.isObjectLiteralExpression(x))
    for (const p of x.properties)
      if (ts.isShorthandPropertyAssignment(p)) out.push(p.name)
      else if (ts.isPropertyAssignment(p)) assignedNames(p.initializer, out)
      else if (ts.isSpreadAssignment(p)) assignedNames(p.expression, out)
}

/** Names a binding pattern declares (`const { a, b: [c] } = x` -> a, c). */
function declaredNames(b: ts.BindingName, out: ts.Identifier[]): void {
  if (ts.isIdentifier(b)) out.push(b)
  else for (const el of b.elements) if (!ts.isOmittedExpression(el)) declaredNames(el.name, out)
}

/** Provenance of every name `node` declares or writes (nested closures included: a shadowing write fails closed). */
export function localBindings(node: ts.Node): ReadonlyMap<string, LocalBinding> {
  const acc = new Map<string, { values: ts.Expression[]; opaque: boolean; declared: boolean }>()
  const entry = (name: string) => {
    let e = acc.get(name)
    if (!e) acc.set(name, (e = { values: [], opaque: false, declared: false }))
    return e
  }
  const declare = (id: ts.Identifier, value: ts.Expression | undefined, opaque: boolean): void => {
    const e = entry(id.text)
    e.opaque ||= opaque || e.declared || !value
    e.declared = true
    if (value) e.values.push(value)
  }
  const write = (id: ts.Identifier, value: ts.Expression | undefined, opaque: boolean): void => {
    const e = entry(id.text)
    e.opaque ||= opaque || !e.declared
    if (value) e.values.push(value)
  }
  const loopBound = (d: ts.VariableDeclaration): ts.Expression | undefined => {
    const st = d.parent.parent
    return (ts.isForOfStatement(st) || ts.isForInStatement(st)) && st.initializer === d.parent
      ? st.expression
      : undefined
  }
  const walk = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n)) {
      const names: ts.Identifier[] = []
      declaredNames(n.name, names)
      const value = n.initializer ?? loopBound(n)
      for (const id of names) declare(id, value, !n.initializer || !ts.isIdentifier(n.name))
    } else if (ts.isBinaryExpression(n) && isWriteOperator(n.operatorToken.kind)) {
      const plain = n.operatorToken.kind === ts.SyntaxKind.EqualsToken
      const names: ts.Identifier[] = []
      assignedNames(n.left, names)
      const direct = ts.isIdentifier(
        ts.isParenthesizedExpression(n.left) ? n.left.expression : n.left,
      )
      for (const id of names) write(id, n.right, !(plain && direct))
    } else if (
      (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) &&
      (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
    ) {
      const names: ts.Identifier[] = []
      assignedNames(n.operand, names)
      for (const id of names) write(id, undefined, true)
    } else if (
      (ts.isForOfStatement(n) || ts.isForInStatement(n)) &&
      !ts.isVariableDeclarationList(n.initializer)
    ) {
      const names: ts.Identifier[] = []
      assignedNames(n.initializer, names)
      for (const id of names) write(id, n.expression, true)
    }
    ts.forEachChild(n, walk)
  }
  walk(node)
  return new Map([...acc].map(([k, e]) => [k, { values: e.values, opaque: e.opaque }]))
}
