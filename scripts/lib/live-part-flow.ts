/**
 * Follows values through the product's code (`scripts/lib/check-unwired-capability-ports.ts`): every argument, return,
 * assignment, cast and spread is handed to the value graph (`live-part-graph.ts`), which answers who fills and who reads
 * a property.
 *
 * Asking the checker is the whole cost, so the walk asks only where the answer can matter: a part that one plain access
 * and one plain literal settle is not followed, a file is skipped when it cannot hold a value of an open part (it neither
 * declares nor imports a type that the value was handed on to), and an argument is skipped when its parameter's type
 * reaches none.
 */
import ts from 'typescript-v6'
import { openValueGraph, type Uses, type ValueGraph } from './live-part-graph.ts'
import { isTransparentExpressionWrapper, unwrapExpression } from './ts-unwrap-expression.mts'

/** How often settled parts are dropped; each time costs a new look at the types. */
const FILES_BETWEEN_CHECKS = 200
const WEAK_COLLECTION_RE = /^Weak(?:Map|Set|Ref)$/

function nameOf(d: ts.Declaration): string | null {
  const name = ts.getNameOfDeclaration(d)
  return name && (ts.isIdentifier(name) || ts.isStringLiteral(name)) ? name.text : null
}

function isNothing(node: ts.Expression): boolean {
  const value = unwrapExpression(node)
  return (
    value.kind === ts.SyntaxKind.NullKeyword ||
    (ts.isIdentifier(value) && value.text === 'undefined')
  )
}

/** A value that is text, a number, a boolean or nothing by its syntax alone. */
function isPlain(node: ts.Expression): boolean {
  const value = unwrapExpression(node)
  if (ts.isBinaryExpression(value)) {
    const operator = value.operatorToken.kind
    return !(
      operator === ts.SyntaxKind.CommaToken ||
      operator === ts.SyntaxKind.BarBarToken ||
      operator === ts.SyntaxKind.QuestionQuestionToken ||
      operator === ts.SyntaxKind.AmpersandAmpersandToken ||
      (operator >= ts.SyntaxKind.FirstAssignment && operator <= ts.SyntaxKind.LastAssignment)
    )
  }
  return (
    ts.isLiteralExpression(value) ||
    ts.isTemplateExpression(value) ||
    ts.isPrefixUnaryExpression(value) ||
    ts.isTypeOfExpression(value) ||
    value.kind === ts.SyntaxKind.TrueKeyword ||
    value.kind === ts.SyntaxKind.FalseKeyword ||
    isNothing(value)
  )
}

/** Return statements of `fn` itself, not of the functions inside it. */
function returnsOf(fn: ts.SignatureDeclaration): number {
  let count = 0
  const visit = (node: ts.Node): void => {
    if (ts.isReturnStatement(node)) count += 1
    else if (!ts.isFunctionLike(node)) ts.forEachChild(node, visit)
  }
  if ('body' in fn && fn.body) ts.forEachChild(fn.body, visit)
  return count
}

function isAssignment(node: ts.Node): node is ts.BinaryExpression {
  return (
    ts.isBinaryExpression(node) &&
    node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
    node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
  )
}

/** `{ a } = x` and the nested patterns of one: a literal that takes an object apart instead of building one. */
function isPattern(literal: ts.Node): boolean {
  let at = literal
  for (;;) {
    const { parent } = at
    if (isAssignment(parent)) return parent.left === at
    if (ts.isForOfStatement(parent)) return parent.initializer === at
    if (ts.isPropertyAssignment(parent) && parent.initializer === at) at = parent.parent
    else if (ts.isArrayLiteralExpression(parent) || ts.isParenthesizedExpression(parent))
      at = parent
    else return false
  }
}

/** `{ journal: fork.journal }`: the member holds what the access holds. Under another name it counts as a read. */
function isForwarded(member: ts.Node): boolean {
  if (!ts.isPropertyAssignment(member)) return false
  const value = unwrapExpression(member.initializer)
  return ts.isPropertyAccessExpression(value) && value.name.text === nameOf(member)
}

/** Whether a declaration holds a value by itself; a signature only holds what flows into it. */
function holdsValue(d: ts.Declaration): boolean {
  if (ts.isPropertySignature(d) || ts.isMethodSignature(d)) return false
  if (ts.isPropertyDeclaration(d)) return d.initializer !== undefined && !isNothing(d.initializer)
  if (ts.isMethodDeclaration(d)) return d.body !== undefined
  if (ts.isPropertyAssignment(d)) return !isNothing(d.initializer) && !isForwarded(d)
  return true
}

/** Every module specifier of a file, those of `import()` and `import('x').T` too: the binder's own list. */
function importsOf(file: ts.SourceFile): readonly ts.Node[] {
  if ('imports' in file && Array.isArray(file.imports)) return file.imports
  throw new Error(`live parts: this TypeScript version lists no imports for ${file.fileName}`)
}

function declarationOf(signature: ts.Signature): ts.SignatureDeclaration | undefined {
  const { declaration } = signature
  return declaration && !ts.isJSDocSignature(declaration) ? declaration : undefined
}

/** The declarations of one part. */
export type Part = readonly ts.Declaration[]
export interface MissingHalves {
  readonly unread: boolean
  readonly unfilled: boolean
}

/** Who fills and who reads each of `parts` in `files`; a part counts as used once one of its declarations is. */
export function followValues(input: {
  readonly program: ts.Program
  readonly files: readonly ts.SourceFile[]
  readonly parts: readonly Part[]
  /** Those of the parts left open by the plain walk whose verdict still depends on following them. */
  readonly undecided: (
    open: readonly Part[],
    missing: (part: Part) => MissingHalves,
  ) => readonly Part[]
  readonly isOurs: (file: ts.SourceFile) => boolean
  /** The code the parts belong to. Plain uses are looked for there and in the files that import a module of it. */
  readonly isHome: (file: ts.SourceFile) => boolean
}): Pick<ValueGraph, 'filled' | 'read'> {
  const { program } = input
  const checker = program.getTypeChecker()
  const { TypeFlags, SyntaxKind } = ts
  const OPEN = TypeFlags.Any | TypeFlags.Unknown
  const STRUCTURED = TypeFlags.Object | TypeFlags.Intersection | TypeFlags.Union
  const graph = openValueGraph({ checker, isOurs: input.isOurs, holdsValue })
  const { readAt, filledAt, isWatched, isOurs, isExternal, resolved, mark } = graph
  const { connect, matters, flow, leaves } = graph

  const hand = (value: ts.Expression, to: ts.Type | undefined) => {
    if (to && matters(to)) flow(checker.getTypeAtLocation(value), to)
  }
  const context = (value: ts.Expression) => {
    if (!isPlain(value)) hand(value, checker.getContextualType(value))
  }

  const handToConstraints = (
    parameters: readonly ts.TypeParameter[] | undefined,
    given: readonly ts.Type[] | undefined,
  ) =>
    parameters?.forEach((parameter, i) => {
      const constraint = checker.getBaseConstraintOfType(parameter)
      if (constraint && given?.[i] && !(constraint.flags & OPEN)) flow(given[i], constraint)
    })

  /** A weak collection takes `object` only as a key: it never looks inside. */
  const isWeakKey = (call: ts.CallExpression | ts.NewExpression): boolean => {
    const callee = call.expression
    return (
      ts.isPropertyAccessExpression(callee) &&
      WEAK_COLLECTION_RE.test(checker.getTypeAtLocation(callee.expression).symbol?.name ?? '')
    )
  }
  /** What the callee declares for argument `index`, before inference: cheap, and enough to skip most arguments. */
  const declaredFor = (signature: ts.Signature, index: number): ts.Type | undefined => {
    const last = signature.parameters.length - 1
    const parameter = signature.parameters[Math.min(index, last)]
    if (!parameter) return undefined
    const type = checker.getTypeOfSymbol(parameter)
    const { valueDeclaration } = parameter
    const isRest =
      index >= last &&
      valueDeclaration !== undefined &&
      ts.isParameter(valueDeclaration) &&
      valueDeclaration.dotDotDotToken !== undefined
    return isRest ? (checker.getIndexTypeOfType(type, ts.IndexKind.Number) ?? type) : type
  }
  /** Callbacks whose result the callee only passes through (`map`): the call's own type carries it on. */
  const unusedResults = new Set<ts.Node>()
  const visitCall = (call: ts.CallExpression | ts.NewExpression) => {
    const values = call.arguments ?? []
    if (!call.typeArguments && values.every(isPlain)) return
    const callee = checker.getNonNullableType(checker.getTypeAtLocation(call.expression))
    if (callee.flags & OPEN) {
      for (const value of values) if (!isPlain(value)) hand(value, callee)
      return
    }
    const apparent = checker.getApparentType(callee)
    const constructs = ts.isNewExpression(call) || call.expression.kind === SyntaxKind.SuperKeyword
    const signatures = constructs ? apparent.getConstructSignatures() : apparent.getCallSignatures()
    const generic = signatures.filter(s => (s.typeParameters?.length ?? 0) > 0)
    // An inferred type may come from another argument, so a generic function of ours is looked at in full.
    const inferred =
      generic.some(s => s.declaration !== undefined && isOurs(s.declaration)) ||
      (call.typeArguments?.some(t => matters(checker.getTypeAtLocation(t))) ?? false)
    values.forEach((value, i) => {
      if (ts.isSpreadElement(value) || isPlain(value)) return
      const wanted = signatures.flatMap(s => declaredFor(s, i) ?? [])
      const isCallback = ts.isArrowFunction(value) || ts.isFunctionExpression(value)
      const results = wanted.flatMap(t => t.getCallSignatures().map(c => c.getReturnType()))
      if (isCallback && !value.type && !inferred && !results.some(matters)) unusedResults.add(value)
      if (!inferred && !wanted.some(matters)) return
      // A callback without parameter types takes them from the callee; its results are handed on by their own return.
      if (isCallback && value.parameters.every(p => !p.type) && results.length >= wanted.length)
        return
      if (i === 0 && isWeakKey(call)) return
      // Only overloads and type parameters need the checker to resolve the whole call.
      if (signatures.length === 1 && generic.length === 0) hand(value, wanted[0])
      else context(value)
    })
    if (generic.length === 0) return
    const resultOnly = generic.some(s => hasResultOnlyParameter(s))
    if (!resultOnly && !generic.some(s => s.typeParameters!.some(matters))) return
    const signature = checker.getResolvedSignature(call)
    const given = signature && checker.getTypeArgumentsForResolvedSignature(signature)
    const declaration = signature && declarationOf(signature)
    if (!given || !declaration?.typeParameters) return
    handToConstraints(
      declaration.typeParameters.map(p => checker.getTypeAtLocation(p) as ts.TypeParameter),
      given,
    )
    declaration.typeParameters.forEach((p, i) => {
      if (given[i] && isResultOnly(declaration, p)) leaves(given[i], 'filled')
    })
  }
  const resultOnlyCache = new Map<ts.TypeParameterDeclaration, boolean>()
  /** `load<T>(): T`: no argument carries a T, so the caller only claims what it gets. */
  const isResultOnly = (
    declaration: ts.SignatureDeclaration,
    parameter: ts.TypeParameterDeclaration,
  ): boolean => {
    const known = resultOnlyCache.get(parameter)
    if (known !== undefined) return known
    const mentions = (node: ts.Node): boolean =>
      (ts.isIdentifier(node) && node.text === parameter.name.text) ||
      (ts.forEachChild(node, mentions) ?? false)
    const result = !declaration.parameters.some(p => p.type !== undefined && mentions(p.type))
    resultOnlyCache.set(parameter, result)
    return result
  }
  const hasResultOnlyParameter = (signature: ts.Signature): boolean => {
    const declaration = declarationOf(signature)
    return declaration?.typeParameters?.some(p => isResultOnly(declaration, p)) ?? false
  }

  const visitReturned = (value: ts.Expression, fn: ts.SignatureDeclaration | null) => {
    if (isPlain(value)) return
    if (!fn || !unusedResults.has(fn)) context(value)
    // Without an annotation the types of several returns are merged into one, which may drop the more precise of two.
    if (!fn || fn.type || returnsOf(fn) < 2) return
    const type = checker.getSignatureFromDeclaration(fn)?.getReturnType()
    if (type) hand(value, checker.getAwaitedType(type) ?? type)
  }

  const useMember = (type: ts.Type, name: string, at: ts.Node, to: Uses) => {
    for (const member of type.isUnion() ? type.types : [type])
      mark(checker.getPropertyOfType(checker.getApparentType(member), name), to, at)
  }
  const visitAccess = (access: ts.PropertyAccessExpression) => {
    const symbol = checker.getSymbolAtLocation(access.name)
    if (!symbol) return
    let value: ts.Node = access
    while (isTransparentExpressionWrapper(value.parent)) value = value.parent
    const { parent } = value
    if (isAssignment(parent) && parent.left === value) {
      if (!isNothing(parent.right)) {
        graph.assign(symbol, access)
      }
      if (parent.operatorToken.kind !== SyntaxKind.EqualsToken) mark(symbol, readAt, access)
      return
    }
    if (isForwarded(parent) && !isPattern(parent.parent)) {
      const sources = symbol.declarations ?? []
      if (sources.length === 0 || !sources.every(isOurs))
        filledAt.set(parent as ts.PropertyAssignment, null)
      for (const d of sources) connect(d, parent as ts.PropertyAssignment)
      return
    }
    mark(symbol, readAt, access)
  }
  const visitElementAccess = (access: ts.ElementAccessExpression) => {
    if (ts.isNumericLiteral(access.argumentExpression)) return
    const target = checker.getNonNullableType(checker.getTypeAtLocation(access.expression))
    if (!(target.flags & STRUCTURED) || isExternal(target) || !graph.reachesPart(target)) return
    const key = checker.getTypeAtLocation(access.argumentExpression)
    const { parent } = access
    const to = isAssignment(parent) && parent.left === access ? filledAt : readAt
    const keys = key.isUnion() ? key.types : [key]
    const literals = keys.flatMap(k => (k.isStringLiteral() ? [k.value] : []))
    if (literals.length === keys.length) {
      for (const name of literals) if (isWatched(name)) useMember(target, name, access, to)
      return
    }
    if (key.flags & TypeFlags.NumberLike) return
    for (const property of checker.getPropertiesOfType(target))
      if (isWatched(property.name)) mark(property, to, access)
  }

  /** `const { a } = x` and `({ a } = x)`. */
  const visitTakenApart = (
    node: ts.BindingElement | ts.ObjectLiteralExpression,
    isWanted: (name: string) => boolean,
  ) => {
    if (ts.isBindingElement(node)) {
      const key = node.propertyName ?? node.name
      if (
        ts.isObjectBindingPattern(node.parent) &&
        !node.dotDotDotToken &&
        (ts.isIdentifier(key) || ts.isStringLiteral(key)) &&
        isWanted(key.text)
      )
        useMember(checker.getTypeAtLocation(node.parent), key.text, node, readAt)
      return
    }
    if (!isPattern(node)) return
    const type = checker.getTypeAtLocation(isAssignment(node.parent) ? node.parent.right : node)
    for (const member of node.properties)
      if (member.name && ts.isIdentifier(member.name) && isWanted(member.name.text))
        useMember(type, member.name.text, member, readAt)
  }
  const visitCast = (value: ts.Expression, type: ts.TypeNode) => {
    const claimed = checker.getTypeAtLocation(type)
    if (!matters(claimed) || isNothing(value)) return
    const actual = checker.getTypeAtLocation(value)
    flow(actual, claimed)
    // A required member that the checker does not see on the value was put there out of its sight (`fromEntries`).
    const to = resolved(claimed)
    if (!(resolved(actual).flags & STRUCTURED) || to.isUnion() || isExternal(to)) return
    for (const property of checker.getPropertiesOfType(to))
      if (
        isWatched(property.name) &&
        !(property.flags & ts.SymbolFlags.Optional) &&
        !checker.getPropertyOfType(actual, property.name)
      )
        mark(property, filledAt, null)
  }

  /** A class fills what it implements. */
  const visitHeritagePlain = (declaration: ts.ClassLikeDeclaration) => {
    const parents = (declaration.heritageClauses ?? []).flatMap(clause => [...clause.types])
    for (const member of declaration.members) {
      const name = nameOf(member)
      if (name === null || !holdsValue(member)) continue
      for (const parent of parents)
        useMember(checker.getTypeAtLocation(parent), name, member, filledAt)
    }
  }
  const noteNarrowing = (value: ts.Expression, type: ts.TypeNode): void => {
    if (ts.isConstTypeReference(type)) return
    const to = resolved(checker.getTypeAtLocation(type))
    if (!(to.flags & STRUCTURED) || to.isUnion() || isExternal(to) || !graph.reachesPart(to)) return
    const from = checker.getTypeAtLocation(value)
    if (!(from.flags & STRUCTURED) || from.isUnion()) return
    const isHidden = (p: ts.Symbol) => isWatched(p.name) && !checker.getPropertyOfType(from, p.name)
    if (checker.getPropertiesOfType(to).some(isHidden)) graph.narrow(from, to)
  }
  const noteNarrowings = (node: ts.Node): void => {
    if (node.kind === SyntaxKind.AsExpression) {
      const cast = node as ts.AsExpression
      noteNarrowing(cast.expression, cast.type)
    }
    ts.forEachChild(node, noteNarrowings)
  }

  const visitHeritage = (declaration: ts.ClassLikeDeclaration) => {
    if (!declaration.heritageClauses) return
    const own = checker.getTypeAtLocation(declaration)
    const instance = ts.isClassExpression(declaration)
      ? (own.getConstructSignatures()[0]?.getReturnType() ?? own)
      : own
    for (const clause of declaration.heritageClauses ?? [])
      for (const parent of clause.types) {
        const type = checker.getTypeAtLocation(parent)
        if (matters(type)) flow(instance, type)
      }
  }

  const visit = (node: ts.Node, fn: ts.SignatureDeclaration | null): void => {
    let inner = fn
    switch (node.kind) {
      case SyntaxKind.ImportDeclaration:
        return
      case SyntaxKind.PropertyAccessExpression: {
        const access = node as ts.PropertyAccessExpression
        if (isWatched(access.name.text)) visitAccess(access)
        break
      }
      case SyntaxKind.ElementAccessExpression:
        visitElementAccess(node as ts.ElementAccessExpression)
        break
      case SyntaxKind.BindingElement:
      case SyntaxKind.ObjectLiteralExpression:
        visitTakenApart(node as ts.BindingElement | ts.ObjectLiteralExpression, isWatched)
        break
      case SyntaxKind.CallExpression:
      case SyntaxKind.NewExpression:
        visitCall(node as ts.CallExpression | ts.NewExpression)
        break
      case SyntaxKind.ReturnStatement: {
        const { expression } = node as ts.ReturnStatement
        if (expression) visitReturned(expression, fn)
        break
      }
      case SyntaxKind.YieldExpression: {
        const { expression } = node as ts.YieldExpression
        if (expression) context(expression)
        break
      }
      case SyntaxKind.VariableDeclaration:
      case SyntaxKind.Parameter:
      case SyntaxKind.PropertyDeclaration: {
        const d = node as ts.VariableDeclaration | ts.ParameterDeclaration | ts.PropertyDeclaration
        if (d.initializer && d.type && !isPlain(d.initializer))
          hand(d.initializer, checker.getTypeAtLocation(d.type))
        break
      }
      case SyntaxKind.AsExpression:
      case SyntaxKind.SatisfiesExpression: {
        const cast = node as ts.AsExpression | ts.SatisfiesExpression
        if (!ts.isConstTypeReference(cast.type)) visitCast(cast.expression, cast.type)
        break
      }
      case SyntaxKind.ConditionalExpression: {
        const { whenTrue, whenFalse } = node as ts.ConditionalExpression
        if (isPlain(whenTrue) && isPlain(whenFalse)) break
        const type =
          checker.getContextualType(node as ts.Expression) ?? checker.getTypeAtLocation(node)
        hand(whenTrue, type)
        hand(whenFalse, type)
        break
      }
      case SyntaxKind.ArrayLiteralExpression: {
        // One element gives the array its type; of several, the more precise type may be dropped.
        const elements = (node as ts.ArrayLiteralExpression).elements.filter(e => !isPlain(e))
        if (elements.length > 1)
          for (const element of elements) if (!ts.isSpreadElement(element)) context(element)
        break
      }
      case SyntaxKind.JsxExpression: {
        const { expression } = node as ts.JsxExpression
        if (expression) context(expression)
        break
      }
      case SyntaxKind.BinaryExpression: {
        const binary = node as ts.BinaryExpression
        const { left, right } = binary
        const operator = binary.operatorToken.kind
        if (isAssignment(binary)) {
          if (
            !isPlain(right) &&
            !ts.isObjectLiteralExpression(left) &&
            !ts.isArrayLiteralExpression(left)
          )
            hand(right, checker.getTypeAtLocation(left))
        } else if (
          operator === SyntaxKind.QuestionQuestionToken ||
          operator === SyntaxKind.BarBarToken
        ) {
          if (isPlain(right)) break
          const type = checker.getContextualType(binary) ?? checker.getTypeAtLocation(binary)
          hand(left, type)
          hand(right, type)
        } else if (
          operator === SyntaxKind.InKeyword &&
          ts.isStringLiteral(left) &&
          isWatched(left.text)
        )
          useMember(checker.getTypeAtLocation(right), left.text, binary, readAt)
        break
      }
      case SyntaxKind.TypePredicate: {
        // `x is T`: what was handed in is used as a T from here on.
        const { parameterName, type } = node as ts.TypePredicateNode
        const narrowed = type && checker.getTypeAtLocation(type)
        if (narrowed && matters(narrowed)) flow(checker.getTypeAtLocation(parameterName), narrowed)
        break
      }
      case SyntaxKind.TypeReference: {
        const reference = node as ts.TypeReferenceNode
        if (!reference.typeArguments) break
        const type = checker.getTypeAtLocation(reference) as ts.TypeReference
        const parameters =
          type.target?.typeParameters ??
          type.aliasSymbol?.declarations
            ?.find(ts.isTypeAliasDeclaration)
            ?.typeParameters?.map(p => checker.getTypeAtLocation(p) as ts.TypeParameter)
        if (parameters?.some(matters))
          handToConstraints(
            parameters,
            reference.typeArguments.map(a => checker.getTypeAtLocation(a)),
          )
        break
      }
      case SyntaxKind.ClassDeclaration:
      case SyntaxKind.ClassExpression:
        visitHeritage(node as ts.ClassLikeDeclaration)
        break
      default:
    }
    if (ts.isFunctionLike(node)) {
      inner = node
      if (ts.isArrowFunction(node) && !ts.isBlock(node.body)) visitReturned(node.body, node)
    }
    ts.forEachChild(node, child => visit(child, inner))
  }
  // First the plain uses: most parts are settled by one access and one literal, without following anything.
  const partsByName = new Map<string, Part[]>()
  for (const part of input.parts)
    for (const name of new Set(part.flatMap(d => nameOf(d) ?? [])))
      partsByName.set(name, [...(partsByName.get(name) ?? []), part])
  const unread = new Set(partsByName.keys())
  const unfilled = new Set(partsByName.keys())
  const walked = new Set(input.files.filter(input.isHome))
  const importedBy = new Map<ts.SourceFile, ts.SourceFile[]>()
  for (const file of program.getSourceFiles()) {
    if (!input.isOurs(file)) continue
    for (const specifier of importsOf(file)) {
      const target = checker.getSymbolAtLocation(specifier)?.declarations?.[0]?.getSourceFile()
      if (!target) continue
      importedBy.set(target, [...(importedBy.get(target) ?? []), file])
      if (input.isHome(target)) walked.add(file)
    }
  }
  /** The files that can hold a value of a type from `file`: those that import it, directly or through others. */
  const reachedFrom = new Map<ts.SourceFile, ReadonlySet<ts.SourceFile>>()
  const usersOf = (file: ts.SourceFile): ReadonlySet<ts.SourceFile> => {
    let users = reachedFrom.get(file)
    if (!users) {
      const seen = new Set([file])
      for (const f of seen) for (const by of importedBy.get(f) ?? []) seen.add(by)
      reachedFrom.set(file, (users = seen))
    }
    return users
  }
  /** The file of the plain walk. */
  let current = input.files[0]!
  /** Whether it can use a part called `name` that no plain use has settled yet. */
  const isOpen = (
    name: string,
    side: ReadonlySet<string>,
    to: ReadonlyMap<ts.Declaration, unknown>,
  ): boolean =>
    side.has(name) &&
    (partsByName.get(name) ?? []).some(
      part => !part.some(d => to.has(d)) && usersOf(part[0]!.getSourceFile()).has(current),
    )
  /** Drops `name` once a plain use has settled every part of that name. */
  const settle = (name: string, side: Set<string>, to: ReadonlyMap<ts.Declaration, unknown>) => {
    if (partsByName.get(name)?.every(part => part.some(d => to.has(d)))) side.delete(name)
  }
  const visitPlain = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node)) {
      const name = node.name.text
      if (
        isOpen(name, unread, readAt) ||
        (isAssignment(node.parent) && isOpen(name, unfilled, filledAt))
      ) {
        visitAccess(node)
        settle(name, unread, readAt)
        settle(name, unfilled, filledAt)
      }
    } else if (ts.isBindingElement(node) || ts.isObjectLiteralExpression(node)) {
      visitTakenApart(node, name => isOpen(name, unread, readAt))
      if (ts.isObjectLiteralExpression(node) && !isPattern(node)) {
        const members = node.properties.filter(
          m =>
            m.name &&
            ts.isIdentifier(m.name) &&
            holdsValue(m) &&
            isOpen(m.name.text, unfilled, filledAt),
        )
        const type = members.length > 0 ? checker.getContextualType(node) : undefined
        if (type && !(type.flags & OPEN))
          for (const m of members) {
            const { text } = m.name as ts.Identifier
            useMember(type, text, m, filledAt)
            settle(text, unfilled, filledAt)
          }
      }
    } else if (ts.isClassLike(node)) visitHeritagePlain(node)
    ts.forEachChild(node, visitPlain)
  }
  // The files that declare the parts come first: most parts are settled right there.
  const declaring = new Set(input.parts.map(part => part[0]!.getSourceFile()))
  for (const first of [true, false])
    for (const file of input.files)
      if (walked.has(file) && declaring.has(file) === first) {
        current = file
        visitPlain(file)
      }
  // Then the rest, along every edge that touches one of their names. Parts that are settled on the way are dropped: an
  // edge joins properties of one name, so the others lose nothing.
  const missing = (part: Part): MissingHalves => ({
    unread: !part.some(d => graph.read(d)),
    unfilled: !part.some(d => graph.filled(d)),
  })
  const isUnsettled = (part: Part): boolean => {
    const { unread: noReader, unfilled: noWriter } = missing(part)
    return noReader || noWriter
  }
  /** The types a file gets from others, of values and of types. */
  const importedTypes = (file: ts.SourceFile): readonly ts.Type[] =>
    importsOf(file).flatMap(specifier => {
      const { parent } = specifier
      const clause = ts.isImportDeclaration(parent) ? parent.importClause : undefined
      const named = clause && !clause.name ? clause.namedBindings : undefined
      const module = checker.getSymbolAtLocation(specifier)
      const symbols =
        named && ts.isNamedImports(named)
          ? named.elements.flatMap(e => checker.getSymbolAtLocation(e.name) ?? [])
          : module
            ? checker.getExportsOfModule(module)
            : []
      return symbols.flatMap(imported => {
        const { Alias, Value, Type } = ts.SymbolFlags
        const symbol = imported.flags & Alias ? checker.getAliasedSymbol(imported) : imported
        return [
          ...(symbol.flags & Value ? [checker.getTypeOfSymbol(symbol)] : []),
          ...(symbol.flags & Type ? [checker.getDeclaredTypeOfSymbol(symbol)] : []),
        ]
      })
    })
  let open = input.parts
  let rest = [...input.files]
  const typesOf = new Map<ts.SourceFile, readonly ts.Type[]>()
  /**
   * The next files that can hold a value of an open part: they declare a property the value has reached so far, or
   * import something whose type reaches one. Going by who imports the part's own file is not enough: a value is also
   * handed down to a module that declares its own type for it.
   */
  const nextFiles = (): readonly ts.SourceFile[] => {
    open = input.undecided(open.filter(isUnsettled), missing)
    graph.watch(new Set(open.flatMap(part => part.flatMap(d => nameOf(d) ?? []))))
    const carriers = new Set(open.flatMap(part => part.flatMap(graph.chain)))
    graph.aim(carriers)
    // The files nearest to most of them come first, so that few parts are left open for the others.
    const near = new Map<ts.SourceFile, number>()
    const declaredIn = new Set<ts.SourceFile>()
    for (const d of carriers) {
      const home = d.getSourceFile()
      declaredIn.add(home)
      for (const file of [home, ...(importedBy.get(home) ?? [])])
        near.set(file, (near.get(file) ?? 0) + 1)
    }
    rest.sort((a, b) => (near.get(b) ?? 0) - (near.get(a) ?? 0))
    const next: ts.SourceFile[] = []
    for (const file of rest) {
      if (next.length === FILES_BETWEEN_CHECKS) break
      if (!declaredIn.has(file)) {
        if (!typesOf.has(file)) typesOf.set(file, importedTypes(file))
        if (!typesOf.get(file)!.some(graph.reachesAim)) continue
      }
      next.push(file)
    }
    return next
  }
  graph.watch(new Set(partsByName.keys()))
  for (const file of rest) noteNarrowings(file)
  graph.settle()
  for (let next = nextFiles(); next.length > 0; next = nextFiles()) {
    for (const file of next) {
      visit(file, null)
      graph.drain()
    }
    graph.settle()
    const done = new Set(next)
    rest = rest.filter(file => !done.has(file))
  }
  return graph
}
