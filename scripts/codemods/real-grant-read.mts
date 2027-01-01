/** What a hand-made grant says about the run it stands for, read from its code: the setups `real-grant.mts` tries. */
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

export interface Member {
  readonly name: string
  readonly text: string
  /** `null`: a method, or a spread whose members the file does not show. */
  readonly value: ts.Expression | null
}

export const isFunctionNode = (n: ts.Node): n is ts.SignatureDeclaration => ts.isFunctionLike(n)

export function membersOf(object: ts.ObjectLiteralExpression, sf: ts.SourceFile): Member[] {
  return object.properties.flatMap((p): Member[] => {
    if (ts.isSpreadAssignment(p)) {
      const spread = unwrapExpression(p.expression)
      if (ts.isObjectLiteralExpression(spread)) return membersOf(spread, sf)
      return [{ name: p.getText(sf), text: p.getText(sf), value: null }]
    }
    const value = ts.isPropertyAssignment(p)
      ? p.initializer
      : ts.isShorthandPropertyAssignment(p)
        ? p.name
        : null
    return [{ name: p.name.getText(sf), text: p.getText(sf), value }]
  })
}

interface Bound {
  readonly name: string
  readonly node: ts.Node
  readonly value: ts.Expression | undefined
}

/** Every name that `from` sees, the closest first; a later one of the same name is hidden. */
export function namesInScope(from: ts.Node): ReadonlyMap<string, Bound> {
  const seen = new Map<string, Bound>()
  let calledLater = false
  const bind = (name: ts.BindingName, node: ts.Node, value: ts.Expression | undefined): void => {
    if (!ts.isIdentifier(name)) {
      for (const el of name.elements) if (!ts.isOmittedExpression(el)) bind(el.name, el, undefined)
      return
    }
    const readable =
      calledLater || node.end <= from.pos || ts.isParameter(node) || ts.isFunctionDeclaration(node)
    if (readable && !seen.has(name.text)) seen.set(name.text, { name: name.text, node, value })
  }
  for (let p = from.parent; p !== undefined; p = p.parent) {
    if (isFunctionNode(p)) {
      for (const one of p.parameters) bind(one.name, one, undefined)
      calledLater = true
    } else if (ts.isBlock(p) || ts.isSourceFile(p) || ts.isCaseClause(p))
      for (const s of p.statements) {
        if (ts.isFunctionDeclaration(s) && s.name) bind(s.name, s, undefined)
        if (!ts.isVariableStatement(s)) continue
        const isConst = (s.declarationList.flags & ts.NodeFlags.Const) !== 0
        for (const d of s.declarationList.declarations)
          bind(d.name, d, isConst ? d.initializer : undefined)
      }
    else if (ts.isForOfStatement(p) && ts.isVariableDeclarationList(p.initializer))
      for (const d of p.initializer.declarations) bind(d.name, d, undefined)
  }
  return seen
}

/** What `e` is, followed through the constants of the file. */
function resolved(e: ts.Expression, names: ReadonlyMap<string, Bound>): ts.Expression {
  let now = unwrapExpression(e)
  for (const seen = new Set<string>(); ts.isIdentifier(now) && !seen.has(now.text);) {
    seen.add(now.text)
    const value = names.get(now.text)?.value
    if (value === undefined) break
    now = unwrapExpression(value)
  }
  return now
}

/** The origins for which `canRead` says yes; `all` when it says so to every one; `null` when the code does not show it. */
function originsRead(
  canRead: ts.Expression | null | undefined,
  names: ReadonlyMap<string, Bound>,
): readonly string[] | 'all' | null {
  if (!canRead || !ts.isArrowFunction(canRead) || ts.isBlock(canRead.body)) return null
  const asked = canRead.parameters[0]?.name.getText()
  const listed = (list: ts.Expression): readonly string[] | null => {
    const now = resolved(list, names)
    if (ts.isArrayLiteralExpression(now)) return now.elements.map(e => e.getText())
    const from = ts.isNewExpression(now) && now.expression.getText() === 'Set' && now.arguments?.[0]
    if (from) return listed(from) ?? [`...${from.getText()}`]
    return null
  }
  const read = (raw: ts.Expression): readonly string[] | 'all' | null => {
    const e = unwrapExpression(raw)
    if (e.kind === ts.SyntaxKind.TrueKeyword) return 'all'
    if (ts.isBinaryExpression(e)) {
      const sides = [e.left, e.right] as const
      if (e.operatorToken.kind === ts.SyntaxKind.BarBarToken) {
        const [left, right] = sides.map(read)
        return Array.isArray(left) && Array.isArray(right) ? [...left, ...right] : null
      }
      if (e.operatorToken.kind !== ts.SyntaxKind.EqualsEqualsEqualsToken) return null
      const other = sides.filter(side => side.getText() !== asked)
      return other.length === 1 ? other.map(side => side.getText()) : null
    }
    if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) {
      const { name, expression: list } = e.expression
      if (name.text !== 'has' && name.text !== 'includes') return null
      return listed(list) ?? [`...${list.getText()}`]
    }
    return null
  }
  return read(canRead.body)
}

/** `text` of a string that the file shows, `null` of any other expression. */
function literalOf(text: string, names: ReadonlyMap<string, Bound>): string | null {
  const value = names.get(text)?.value
  const e = value ? resolved(value, names) : undefined
  if (e && ts.isStringLiteralLike(e)) return e.text
  return /^(['"]).*\1$/.test(text) ? text.slice(1, -1) : null
}

const isOrigin = (text: string): boolean => URL.parse(text)?.origin === text

const fieldOf = (
  object: ts.Expression | null | undefined,
  name: string,
  names: ReadonlyMap<string, Bound>,
): ts.Expression | null => {
  if (!object) return null
  const o = resolved(object, names)
  if (!ts.isObjectLiteralExpression(o)) return null
  return membersOf(o, o.getSourceFile()).find(m => m.name === name)?.value ?? null
}

/** One entry of a hand-made account map as the operator registers it; `null` when it does not say how it signs in. */
function personaOf(entry: ts.Expression, names: ReadonlyMap<string, Bound>): string | null {
  const pair = unwrapExpression(entry)
  if (!ts.isArrayLiteralExpression(pair) || pair.elements.length !== 2) return null
  const [handle, account] = pair.elements
  const field = (name: string) => fieldOf(account, name, names)
  const textOf = (name: string) => field(name)?.getText()
  const kind = field('authKind')
  const authKind = kind && resolved(kind, names)
  if (!handle || !authKind || !ts.isStringLiteralLike(authKind)) return null
  const fields = [`handle: ${handle.getText()}`, `authKind: '${authKind.text}'`]
  if (authKind.text === 'login') {
    const bundle = fieldOf(field('session'), 'bundle', names)
    const cookies = fieldOf(bundle, 'cookies', names)?.getText()
    if (cookies === undefined) return null
    fields.push(`signedIn: { ${cookies === 'cookies' ? cookies : `cookies: ${cookies}`} }`)
  } else {
    const secret = textOf('secret')
    if (secret === undefined) return null
    fields.push(`secret: ${secret}`)
  }
  for (const name of ['tenantRef', 'roleLabel', 'privilege', 'headerName']) {
    const text = textOf(name)
    if (text !== undefined) fields.push(`${name}: ${text}`)
  }
  const origins = field('originAllowlist')
  const list = origins && resolved(origins, names)
  if (list && ts.isArrayLiteralExpression(list) && list.elements.length > 0)
    fields.push(`origins: ${list.getText()}`)
  return `{ ${fields.join(', ')} }`
}

const LOOPBACK: ReadonlySet<string> = new Set(['127.0.0.1', 'localhost', '[::1]'])

/** The setups that the copy can stand for, the most likely first; a text instead says why there is none. */
export function setupsOf(
  cast: ts.Expression,
  members: readonly Member[],
  checker: ts.TypeChecker,
): readonly string[] | string {
  const names = namesInScope(cast)
  const valueOf = (name: string) => members.find(m => m.name === name)?.value
  const fields: string[] = []
  const literal = (name: string, of: ts.Expression | null | undefined): void => {
    const value = of && resolved(of, names)
    if (value && (ts.isNumericLiteral(value) || ts.isStringLiteralLike(value)))
      fields.push(`${name}: ${value.getText()}`)
  }
  const tier = valueOf('tier')
  if (tier?.getText() !== '3') literal('capabilityTier', tier)
  literal('approvalPolicy', valueOf('approvalPolicy'))
  literal('maxRpsPerOrigin', valueOf('maxRpsPerOrigin'))
  literal('environmentMode', fieldOf(valueOf('scopePolicy'), 'mode', names))
  const accounts = valueOf('personas')
  const map = accounts && resolved(accounts, names)
  const entries = map && ts.isNewExpression(map) ? map.arguments?.[0] : undefined
  if (entries && ts.isArrayLiteralExpression(entries)) {
    const personas = entries.elements.map(e => personaOf(e, names))
    if (personas.length > 0 && !personas.includes(null))
      fields.push(`personas: [${personas.join(', ')}]`)
  }

  const read = originsRead(valueOf('canRead'), names)
  if (read === null) return 'canRead does not show which origins it allows'
  const first = valueOf('origin')?.getText()
  const isText = ({ node }: Bound) =>
    (checker.getTypeAtLocation(node).flags & ts.TypeFlags.StringLike) !== 0
  const inScope = () =>
    [...names.values()].filter(isText).flatMap(({ name }) => {
      const text = literalOf(name, names)
      return text === null || isOrigin(text) ? [[name]] : []
    })
  const stated = [
    ...new Set([...(first === undefined ? [] : [first]), ...(read === 'all' ? [] : read)]),
  ]
  const choices = stated.length > 0 ? [stated] : inScope()
  if (choices.length === 0) return 'canRead allows every origin and no text in scope is one'

  const lab = valueOf('allowLocalLab')?.kind
  const environments = (origins: readonly string[]): readonly ('local-lab' | 'public')[] => {
    if (lab === ts.SyntaxKind.TrueKeyword) return ['local-lab']
    if (lab === ts.SyntaxKind.FalseKeyword) return ['public']
    const texts = origins.map(text => literalOf(text, names))
    if (texts.includes(null)) return ['local-lab', 'public']
    const here = texts.every(text => text !== null && LOOPBACK.has(URL.parse(text)?.hostname ?? ''))
    return here ? ['local-lab', 'public'] : ['public', 'local-lab']
  }
  return choices.flatMap(origins =>
    environments(origins).map(environment => {
      const where = environment === 'public' ? ["environment: 'public'"] : []
      return `{ ${[...where, `origins: [${origins.join(', ')}]`, ...fields].join(', ')} }`
    }),
  )
}
