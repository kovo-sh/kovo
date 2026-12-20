/**
 * Parser-only detectors behind `scripts/static-invariants/dead-witness-fields.mts` (no TypeChecker: every input is a
 * `ts.SourceFile` from the shared static-invariants context, so nothing here builds a program or reads the disk).
 *
 *  - DEAD_WITNESS_FIELD: an exported `*Witness*` / `*Custody*` function returns an object literal carrying a
 *    property no non-test `src/` file ever reads (property access, element access, destructuring or `in` probe).
 *  - UNREACHABLE_LITERAL_BRANCH: `x === 'lit'` / `case 'lit':` where `x` (after `as` / `String(..)` widening) is a
 *    file-unique identifier or call whose declared type is a closed string-literal union that omits `'lit'`.
 *  - OPTIONAL_CONTROL_FIELD: an optional member of a `*State` / `*Deps` / `*Port` interface or type literal typed as
 *    a function, `Map`, `Set` or mutable record (the silent `if (!deps.x) return` seam of `seam-port-adts.md`).
 */
import ts from 'typescript-v6'
import { unwrapExpression as strip } from './ts-unwrap-expression.mts'

export type DeadWitnessKind =
  | 'DEAD_WITNESS_FIELD'
  | 'UNREACHABLE_LITERAL_BRANCH'
  | 'OPTIONAL_CONTROL_FIELD'

export interface DeadWitnessFinding {
  readonly kind: DeadWitnessKind
  readonly file: string
  readonly line: number
  /** Line-free fingerprint `<kind> <file> <owner>.<member>` (legacy pins match on it). */
  readonly key: string
  readonly detail: string
}

/** The slice of the static-invariants context the detectors read (one walk, one parse per file). */
export interface SourceView {
  files(dirRel: string): readonly string[]
  read(rel: string): string
  sourceFile(rel: string): ts.SourceFile
}

const WITNESS_NAME = /Witness|Custody/
const CONTROL_HOST_NAME = /(?:State|Deps|Port)$/
const MUTABLE_CONTAINERS: ReadonlySet<string> = new Set([
  'Map',
  'Set',
  'WeakMap',
  'WeakSet',
  'Record',
])
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])

const isSource = (rel: string): boolean =>
  /\.tsx?$/.test(rel) && !/\.d\.ts$|\.(?:test|spec)\.tsx?$|(?:^|\/)__tests__\//.test(rel)

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

const nameText = (n: ts.PropertyName | ts.BindingName | undefined): string | null =>
  n !== undefined && (ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isPrivateIdentifier(n))
    ? n.text
    : null

function walk(n: ts.Node, visit: (n: ts.Node) => void): void {
  visit(n)
  n.forEachChild(c => walk(c, visit))
}

// ---------------------------------------------------------------- DEAD_WITNESS_FIELD

interface WitnessProp {
  readonly fn: string
  readonly prop: string
  readonly file: string
  readonly line: number
}

function returnedObjects(body: ts.ConciseBody): ts.ObjectLiteralExpression[] {
  if (!ts.isBlock(body)) {
    const e = strip(body)
    return ts.isObjectLiteralExpression(e) ? [e] : []
  }
  const out: ts.ObjectLiteralExpression[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n) || ts.isClassLike(n)) return
    if (ts.isReturnStatement(n) && n.expression !== undefined) {
      const e = strip(n.expression)
      if (ts.isObjectLiteralExpression(e)) out.push(e)
    }
    n.forEachChild(visit)
  }
  body.forEachChild(visit)
  return out
}

const isExported = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) &&
  (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

function witnessProps(rel: string, sf: ts.SourceFile): WitnessProp[] {
  const fns: [string, ts.ConciseBody][] = []
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && isExported(st) && st.name && st.body)
      fns.push([st.name.text, st.body])
    if (ts.isVariableStatement(st) && isExported(st))
      for (const d of st.declarationList.declarations) {
        const init = d.initializer && strip(d.initializer)
        if (
          ts.isIdentifier(d.name) &&
          init &&
          (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
        )
          fns.push([d.name.text, init.body])
      }
  }
  const out: WitnessProp[] = []
  for (const [fn, body] of fns) {
    if (!WITNESS_NAME.test(fn)) continue
    for (const obj of returnedObjects(body))
      for (const p of obj.properties) {
        const prop = ts.isSpreadAssignment(p) ? null : nameText(p.name)
        if (prop !== null) out.push({ fn, prop, file: rel, line: lineOf(sf, p) })
      }
  }
  return out
}

/** Property names `sf` reads: `.x`, `['x']`, `{ x } =` / `{ x: y } =`, `'x' in o`. */
function readNames(sf: ts.SourceFile, wanted: ReadonlySet<string>, into: Set<string>): void {
  walk(sf, n => {
    let name: string | null = null
    if (ts.isPropertyAccessExpression(n)) name = n.name.text
    else if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression))
      name = n.argumentExpression.text
    else if (ts.isBindingElement(n) && ts.isObjectBindingPattern(n.parent))
      name = nameText(n.propertyName ?? n.name)
    else if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.InKeyword &&
      ts.isStringLiteral(n.left)
    )
      name = n.left.text
    else if (
      ts.isShorthandPropertyAssignment(n) &&
      ts.isObjectLiteralExpression(n.parent) &&
      isAssignTarget(n.parent)
    )
      name = n.name.text
    if (name !== null && wanted.has(name)) into.add(name)
  })
}

const isAssignTarget = (o: ts.ObjectLiteralExpression): boolean =>
  ts.isBinaryExpression(o.parent) &&
  o.parent.left === o &&
  o.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken

function deadWitnessFields(view: SourceView, server: readonly string[]): DeadWitnessFinding[] {
  const props = server
    .filter(rel => WITNESS_NAME.test(view.read(rel)))
    .flatMap(rel => witnessProps(rel, view.sourceFile(rel)))
  if (props.length === 0) return []
  const wanted = new Set(props.map(p => p.prop))
  const read = new Set<string>()
  for (const rel of view.files('src').filter(isSource)) {
    const text = view.read(rel)
    if (![...wanted].some(w => !read.has(w) && text.includes(w))) continue
    readNames(view.sourceFile(rel), wanted, read)
    if (read.size === wanted.size) break
  }
  return props
    .filter(p => !read.has(p.prop))
    .map(p => ({
      kind: 'DEAD_WITNESS_FIELD',
      file: p.file,
      line: p.line,
      key: `DEAD_WITNESS_FIELD ${p.file} ${p.fn}.${p.prop}`,
      detail: `${p.fn}() returns '${p.prop}' but no non-test src/ file reads it: consume it or drop it`,
    }))
}

// ---------------------------------------------------------------- UNREACHABLE_LITERAL_BRANCH

/** Closed string-literal unions declared by type aliases in `sf` (aliases of aliases expand; anything else opens). */
function closedAliases(sf: ts.SourceFile): ReadonlyMap<string, ReadonlySet<string>> {
  const decls = new Map<string, ts.TypeNode | null>()
  for (const st of sf.statements)
    if (ts.isTypeAliasDeclaration(st) && st.typeParameters === undefined)
      decls.set(st.name.text, decls.has(st.name.text) ? null : st.type)
  const memo = new Map<string, ReadonlySet<string> | null>()
  const expand = (t: ts.TypeNode, seen: ReadonlySet<string>): ReadonlySet<string> | null => {
    if (ts.isParenthesizedTypeNode(t)) return expand(t.type, seen)
    if (ts.isLiteralTypeNode(t))
      return ts.isStringLiteral(t.literal) ? new Set([t.literal.text]) : null
    if (ts.isUnionTypeNode(t)) {
      const acc = new Set<string>()
      for (const m of t.types) {
        const s = expand(m, seen)
        if (s === null) return null
        for (const v of s) acc.add(v)
      }
      return acc
    }
    if (ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) && !t.typeArguments) {
      const name = t.typeName.text
      if (seen.has(name)) return null
      if (!memo.has(name)) {
        const d = decls.get(name)
        memo.set(name, d ? expand(d, new Set([...seen, name])) : null)
      }
      return memo.get(name)!
    }
    return null
  }
  const out = new Map<string, ReadonlySet<string>>()
  for (const [name, t] of decls) {
    const s = t && expand(t, new Set([name]))
    if (s && s.size > 0) out.set(name, s)
  }
  return out
}

/** Identifier -> declaration count in `sf` (any binding: variables, parameters, functions, imports, classes). */
function declarationCounts(sf: ts.SourceFile): ReadonlyMap<string, number> {
  const counts = new Map<string, number>()
  walk(sf, n => {
    const named =
      ts.isVariableDeclaration(n) ||
      ts.isParameter(n) ||
      ts.isBindingElement(n) ||
      ts.isFunctionDeclaration(n) ||
      ts.isClassDeclaration(n) ||
      ts.isImportSpecifier(n) ||
      ts.isImportClause(n) ||
      ts.isNamespaceImport(n) ||
      ts.isImportEqualsDeclaration(n) ||
      ts.isEnumDeclaration(n) ||
      ts.isFunctionExpression(n)
    const name = named ? (n as { name?: ts.Node }).name : undefined
    if (name && ts.isIdentifier(name)) counts.set(name.text, (counts.get(name.text) ?? 0) + 1)
  })
  return counts
}

function unreachableLiterals(rel: string, sf: ts.SourceFile): DeadWitnessFinding[] {
  const aliases = closedAliases(sf)
  if (aliases.size === 0) return []
  const counts = declarationCounts(sf)
  const typed = new Map<string, readonly [string, ReadonlySet<string>]>()
  const bind = (name: ts.Node | undefined, t: ts.TypeNode | undefined): void => {
    if (
      !name ||
      !ts.isIdentifier(name) ||
      !t ||
      !ts.isTypeReferenceNode(t) ||
      !ts.isIdentifier(t.typeName)
    )
      return
    const lits = aliases.get(t.typeName.text)
    if (lits && counts.get(name.text) === 1) typed.set(name.text, [t.typeName.text, lits])
  }
  walk(sf, n => {
    if (ts.isVariableDeclaration(n) || ts.isParameter(n)) bind(n.name, n.type)
    else if (ts.isFunctionDeclaration(n)) bind(n.name, n.type)
  })
  if (typed.size === 0) return []
  const subject = (
    e: ts.Expression,
  ): readonly [string, readonly [string, ReadonlySet<string>]] | null => {
    let s = strip(e)
    if (
      ts.isCallExpression(s) &&
      ts.isIdentifier(s.expression) &&
      s.expression.text === 'String' &&
      s.arguments.length === 1
    )
      s = strip(s.arguments[0]!)
    if (ts.isCallExpression(s)) s = strip(s.expression)
    if (!ts.isIdentifier(s)) return null
    const t = typed.get(s.text)
    return t ? [s.text, t] : null
  }
  const out: DeadWitnessFinding[] = []
  const flag = (at: ts.Node, sub: NonNullable<ReturnType<typeof subject>>, lit: string): void => {
    const [name, [alias, lits]] = sub
    if (!lits.has(lit))
      out.push({
        kind: 'UNREACHABLE_LITERAL_BRANCH',
        file: rel,
        line: lineOf(sf, at),
        key: `UNREACHABLE_LITERAL_BRANCH ${rel} ${name}.${lit}`,
        detail: `'${lit}' is not a member of ${alias} (${[...lits].map(l => `'${l}'`).join(' | ')}) compared via ${name}: dead branch`,
      })
  }
  walk(sf, n => {
    if (ts.isBinaryExpression(n) && EQUALITY.has(n.operatorToken.kind)) {
      for (const [a, b] of [
        [n.left, n.right],
        [n.right, n.left],
      ] as const) {
        const lit = strip(b)
        const sub = ts.isStringLiteralLike(lit) ? subject(a) : null
        if (sub && ts.isStringLiteralLike(lit)) flag(n, sub, lit.text)
      }
    } else if (ts.isSwitchStatement(n)) {
      const sub = subject(n.expression)
      if (sub)
        for (const c of n.caseBlock.clauses)
          if (ts.isCaseClause(c) && ts.isStringLiteralLike(strip(c.expression)))
            flag(c, sub, (strip(c.expression) as ts.StringLiteralLike).text)
    }
  })
  return out
}

// ---------------------------------------------------------------- OPTIONAL_CONTROL_FIELD

function controlShape(t: ts.TypeNode): string | null {
  if (ts.isParenthesizedTypeNode(t)) return controlShape(t.type)
  if (ts.isFunctionTypeNode(t)) return 'function'
  if (
    ts.isTypeReferenceNode(t) &&
    ts.isIdentifier(t.typeName) &&
    MUTABLE_CONTAINERS.has(t.typeName.text)
  )
    return t.typeName.text
  if (
    ts.isTypeLiteralNode(t) &&
    t.members.some(m => ts.isIndexSignatureDeclaration(m) && !m.modifiers?.length)
  )
    return 'mutable record'
  if (ts.isUnionTypeNode(t)) {
    for (const m of t.types) {
      const s = controlShape(m)
      if (s !== null) return s
    }
  }
  return null
}

function optionalControls(rel: string, sf: ts.SourceFile): DeadWitnessFinding[] {
  const out: DeadWitnessFinding[] = []
  const scan = (host: string, members: ts.NodeArray<ts.TypeElement>): void => {
    if (!CONTROL_HOST_NAME.test(host)) return
    for (const m of members) {
      if (!m.questionToken) continue
      const shape = ts.isMethodSignature(m)
        ? 'function'
        : ts.isPropertySignature(m) && m.type
          ? controlShape(m.type)
          : null
      if (shape !== null)
        out.push({
          kind: 'OPTIONAL_CONTROL_FIELD',
          file: rel,
          line: lineOf(sf, m),
          key: `OPTIONAL_CONTROL_FIELD ${rel} ${host}.${nameText(m.name) ?? '?'}`,
          detail: `${host}.${nameText(m.name) ?? '?'}? is an optional ${shape}: make it required or a tagged-union ADT`,
        })
    }
  }
  walk(sf, n => {
    if (ts.isInterfaceDeclaration(n)) scan(n.name.text, n.members)
    else if (ts.isTypeAliasDeclaration(n) && ts.isTypeLiteralNode(n.type))
      scan(n.name.text, n.type.members)
  })
  return out
}

// ---------------------------------------------------------------- entry

/** Every finding of the three classes over the non-test `src/server/**` sources of `view`. */
export function deadWitnessFindings(view: SourceView): DeadWitnessFinding[] {
  const server = view.files('src/server').filter(isSource)
  const out = deadWitnessFields(view, server)
  for (const rel of server) {
    const text = view.read(rel)
    if (text.includes('type ')) out.push(...unreachableLiterals(rel, view.sourceFile(rel)))
    if (text.includes('?')) out.push(...optionalControls(rel, view.sourceFile(rel)))
  }
  return out
}
