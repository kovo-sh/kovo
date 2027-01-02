/**
 * Per-file AST visitor for `scripts/check-brand-casts.ts` (Council #31 nominal-brand anti-cast gate).
 *
 * Given one parsed source file and the repo-wide `ScanContext`, reports every brand-forging escape outside the
 * brand's owner file (7 vectors, see the CLI header) and counts `as any` / `as unknown as` escape
 * casts for the down-only ratchet. Parser-only: no type checker, no I/O.
 */
import ts from 'typescript-v6'
import type { SealedImportResolver, SealedType } from './sealed-types.ts'
import { unwrapExpressionUntil } from './ts-unwrap-expression.mts'

export type BrandCastVector =
  | 'as-cast'
  | 'angle-cast'
  | 'type-predicate'
  | 'call-type-arg'
  | 'bare-cast-minter'
  | 'redeclaration'
  | 'kernel-minter-ref'
  | 'ts-directive'
  | 'escape-cast-ratchet'
export interface BrandCastViolation {
  /** The sealed type a cast makes. */
  readonly type?: SealedType
  readonly file: string
  readonly line: number
  readonly vector: BrandCastVector
  readonly detail: string
}
export interface BrandEntry {
  readonly ownerFile: string
  readonly minter?: string
  readonly allowedCallersManifest?: string
}
export interface BrandRegistry {
  readonly brandsFile: string
  readonly brands: Readonly<Record<string, BrandEntry>>
}
/** Repo-wide facts every per-file scan needs (sealed types, brand tag symbols, kernel-minter allowlist). */
export interface ScanContext {
  readonly brandsFile: string
  /** The exported brands of the brands file. Each name is reserved: it means the brand in every file. */
  readonly brands: ReadonlyMap<string, SealedType>
  /** Every other sealed type, by the file that declares it. */
  readonly sealedByFile: ReadonlyMap<string, readonly SealedType[]>
  readonly importedSeal: SealedImportResolver
  readonly tagNames: ReadonlySet<string>
  readonly minterAllowed: ReadonlyMap<string, ReadonlySet<string>>
  readonly legacyRedeclarations: ReadonlySet<string>
}
export interface FileScan {
  readonly violations: BrandCastViolation[]
  readonly escapeCasts: number
}

/** A comment line that starts (after `//`, `/*`, or `*` leaders) with a TS comment directive. */
const DIRECTIVE_LINE_RE = /^[ \t]*(?:\/\/\/?|\/\*+|\*+)?[ \t]*@ts-(ignore|nocheck|expect-error)\b/
type Cast = ts.AsExpression | ts.TypeAssertion

const isCast = (n: ts.Node): n is Cast => ts.isAsExpression(n) || ts.isTypeAssertionExpression(n)
/** Peels every wrapper but a cast, which the brand vectors read. */
const unwrap = (e: ts.Expression): ts.Expression => unwrapExpressionUntil(e, isCast)
export const isExported = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) &&
  (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

/** What each name of one file stands for: a sealed type, or an alias that holds some. */
interface SealedNames {
  readonly local: ReadonlyMap<string, ReadonlySet<SealedType>>
  /** `import('./x.ts').Name`, or `ns.Name` after `import * as ns`. */
  readonly member: (specifier: string | undefined, name: string) => SealedType | undefined
  readonly namespaces: ReadonlyMap<string, string>
}

/** Sealed types referenced anywhere inside a type node (identifiers, `ns.Brand`, `Readonly<Brand[]>`, ...). */
function sealedIn(type: ts.Node | undefined, names: SealedNames): Set<SealedType> {
  const out = new Set<SealedType>()
  const addMember = (specifier: string | undefined, name: string): void => {
    const hit = names.member(specifier, name)
    if (hit !== undefined) out.add(hit)
  }
  const walk = (node: ts.Node): void => {
    if (ts.isTypeReferenceNode(node) || ts.isExpressionWithTypeArguments(node)) {
      const name = ts.isTypeReferenceNode(node) ? node.typeName : node.expression
      if (ts.isIdentifier(name)) for (const t of names.local.get(name.text) ?? []) out.add(t)
      const [scope, tail] = ts.isQualifiedName(name)
        ? [name.left, name.right]
        : ts.isPropertyAccessExpression(name)
          ? [name.expression, name.name]
          : []
      if (scope !== undefined && tail !== undefined)
        addMember(ts.isIdentifier(scope) ? names.namespaces.get(scope.text) : undefined, tail.text)
    } else if (ts.isImportTypeNode(node) && node.qualifier !== undefined) {
      const { argument: arg, qualifier } = node
      const tail = ts.isIdentifier(qualifier) ? qualifier : qualifier.right
      const from =
        ts.isLiteralTypeNode(arg) && ts.isStringLiteral(arg.literal) ? arg.literal.text : undefined
      addMember(from, tail.text)
    }
    ts.forEachChild(node, walk)
  }
  if (type !== undefined) walk(type)
  return out
}

/** The names of `sf` that mean a sealed type: declared, imported (renamed too) and, to a fixpoint, type aliases. */
function sealedNamesOf(rel: string, sf: ts.SourceFile, ctx: ScanContext): SealedNames {
  const local = new Map<string, Set<SealedType>>()
  const namespaces = new Map<string, string>()
  const aliases: ts.TypeAliasDeclaration[] = []
  for (const [name, type] of ctx.brands) local.set(name, new Set([type]))
  for (const type of ctx.sealedByFile.get(rel) ?? []) local.set(type.name, new Set([type]))
  for (const st of sf.statements) {
    if (ts.isTypeAliasDeclaration(st)) aliases.push(st)
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    const named = st.importClause?.namedBindings
    if (named === undefined) continue
    if (ts.isNamespaceImport(named)) {
      namespaces.set(named.name.text, st.moduleSpecifier.text)
      continue
    }
    for (const el of named.elements) {
      const imported = (el.propertyName ?? el.name).text
      const hit =
        ctx.brands.get(imported) ?? ctx.importedSeal(imported, st.moduleSpecifier.text, rel)
      if (hit !== undefined) local.set(el.name.text, new Set([hit]))
    }
  }
  const names: SealedNames = {
    local,
    namespaces,
    member: (specifier, name) =>
      ctx.brands.get(name) ??
      (specifier === undefined ? undefined : ctx.importedSeal(name, specifier, rel)),
  }
  // A sealed type stands for itself alone, also when it is built on another one.
  const open = aliases.filter(alias => !local.has(alias.name.text))
  for (let grew = true; grew;) {
    grew = false
    for (const alias of open) {
      const known = local.get(alias.name.text) ?? new Set<SealedType>()
      const before = known.size
      for (const type of sealedIn(alias.type, names)) known.add(type)
      if (known.size === before) continue
      local.set(alias.name.text, known)
      grew = true
    }
  }
  return names
}

/** What an exported minter makes whose whole body is `return <param> as Brand` (or an arrow expression body of that shape). */
function bareCastOf(fn: ts.FunctionLikeDeclaration, names: SealedNames): SealedType | undefined {
  const params = new Set(fn.parameters.flatMap(p => (ts.isIdentifier(p.name) ? [p.name.text] : [])))
  const body = fn.body
  const only = body !== undefined && ts.isBlock(body) ? body.statements : undefined
  const expr =
    only === undefined
      ? (body as ts.Expression | undefined)
      : only.length === 1 && ts.isReturnStatement(only[0]!)
        ? only[0].expression
        : undefined
  let cast = expr === undefined ? undefined : unwrap(expr)
  if (cast === undefined || !isCast(cast)) return undefined
  const [made] = sealedIn(cast.type, names)
  while (isCast(cast)) cast = unwrap(cast.expression)
  return ts.isIdentifier(cast) && params.has(cast.text) ? made : undefined
}

function exportedFunctions(node: ts.Node): ts.FunctionLikeDeclaration[] {
  if (ts.isFunctionDeclaration(node)) return isExported(node) ? [node] : []
  if (!ts.isVariableStatement(node) || !isExported(node)) return []
  return node.declarationList.declarations.flatMap(d => {
    const init = d.initializer === undefined ? undefined : unwrap(d.initializer)
    return init !== undefined && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
      ? [init]
      : []
  })
}

/** `as any`, `<any>x`, or `x as unknown as T` (counted once, on the outer assertion). */
function isEscapeCast(node: Cast): boolean {
  const inner = unwrap(node.expression)
  if (node.type.kind === ts.SyntaxKind.AnyKeyword) return true
  return isCast(inner) && inner.type.kind === ts.SyntaxKind.UnknownKeyword
}

/** Scans one parsed file for all 7 vectors; `rel` is the repo-relative POSIX path. */
export function scanSourceFile(rel: string, sf: ts.SourceFile, ctx: ScanContext): FileScan {
  const names = sealedNamesOf(rel, sf, ctx)
  const violations: BrandCastViolation[] = []
  const comments = new Map<number, ts.CommentRange>()
  // Comments are read for directives only, and reading them costs more than the rest of the scan.
  const hasDirective = sf.text.includes('@ts-')
  const collectComments = (ranges: ts.CommentRange[] | undefined): void => {
    for (const range of ranges ?? []) comments.set(range.pos, range)
  }
  let escapeCasts = 0
  const report = (
    node: ts.Node,
    vector: BrandCastVector,
    detail: string,
    type?: SealedType,
  ): void => {
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
    violations.push({ file: rel, line, vector, detail, ...(type === undefined ? {} : { type }) })
  }
  const checkType = (node: ts.Node, type: ts.Node | undefined, vector: BrandCastVector): void => {
    for (const sealed of sealedIn(type, names)) {
      const { name, ownerFile } = sealed
      if (ownerFile !== rel)
        report(node, vector, `produces ${name} outside its owner ${ownerFile}`, sealed)
    }
  }
  const outsideBrandsFile = rel !== ctx.brandsFile
  const visit = (node: ts.Node): void => {
    if (hasDirective) {
      collectComments(ts.getLeadingCommentRanges(sf.text, node.pos))
      collectComments(ts.getLeadingCommentRanges(sf.text, node.end))
      collectComments(ts.getTrailingCommentRanges(sf.text, node.end))
    }
    if (ts.isIdentifier(node)) {
      if (ctx.minterAllowed.get(node.text)?.has(rel) === false)
        report(
          node,
          'kernel-minter-ref',
          `${node.text} referenced outside its allowed-callers manifest`,
        )
      return
    }
    if (isCast(node)) {
      if (isEscapeCast(node)) escapeCasts += 1
      checkType(node, node.type, ts.isAsExpression(node) ? 'as-cast' : 'angle-cast')
    } else if (ts.isTypePredicateNode(node)) {
      checkType(node, node.type, 'type-predicate')
    } else if (ts.isCallExpression(node)) {
      for (const arg of node.typeArguments ?? []) checkType(arg, arg, 'call-type-arg')
    } else if (
      ts.isTypeAliasDeclaration(node) ||
      ts.isInterfaceDeclaration(node) ||
      ts.isClassDeclaration(node)
    ) {
      const name = node.name?.text
      if (
        name !== undefined &&
        ctx.brands.has(name) &&
        outsideBrandsFile &&
        !ctx.legacyRedeclarations.has(`${rel}::${name}`)
      ) {
        report(
          node,
          'redeclaration',
          `re-declares registered brand ${name} outside ${ctx.brandsFile}`,
        )
      }
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      ctx.tagNames.has(node.name.text)
    ) {
      const type = node.type
      const unique =
        type !== undefined &&
        ts.isTypeOperatorNode(type) &&
        type.operator === ts.SyntaxKind.UniqueKeyword
      if (unique && outsideBrandsFile)
        report(node, 'redeclaration', `duplicates brand tag ${node.name.text}`)
    }
    for (const fn of exportedFunctions(node)) {
      const made = bareCastOf(fn, names)
      if (made === undefined) continue
      const detail = `exported minter returns a bare brand cast of its parameter (${made.name})`
      report(fn, 'bare-cast-minter', detail, made)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  collectComments(ts.getLeadingCommentRanges(sf.text, 0))
  // Real comment ranges only: a directive inside a string, template, regex, or mid-comment prose never counts.
  for (const range of comments.values()) {
    for (const [offset, commentLine] of sf.text.slice(range.pos, range.end).split('\n').entries()) {
      const kind = DIRECTIVE_LINE_RE.exec(commentLine)?.[1]
      if (kind === undefined || (kind !== 'expect-error' && !rel.startsWith('src/server/')))
        continue
      const line = sf.getLineAndCharacterOfPosition(range.pos).line + 1 + offset
      const detail = `@ts-${kind} comment directive is forbidden here`
      violations.push({ file: rel, line, vector: 'ts-directive', detail })
    }
  }
  return { violations, escapeCasts }
}
