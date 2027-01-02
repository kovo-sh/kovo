/**
 * Finds the sealed types of the tree from the code itself, for `scripts/check-brand-casts.ts`.
 *
 * A sealed type has a property whose key is a `unique symbol` its own file declares. That file is its owner, unless
 * `scripts/brand-registry.json` names another one. Parser-only: no type checker.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript-v6'

import { loadResolverConfig, resolveSpecifier } from './ts-imports.ts'

export interface SealedType {
  readonly name: string
  /** The file with the tag. */
  readonly declaredIn: string
  /** The one file that may make a value. */
  readonly ownerFile: string
}

/** The sealed type that `name`, imported into `fromRel` from `specifier`, stands for. */
export type SealedImportResolver = (
  name: string,
  specifier: string,
  fromRel: string,
) => SealedType | undefined

/** Text every file that declares a `unique symbol` contains. */
export const SYMBOL_DECLARATION_RE =
  /\bunique(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\n]*)+symbol\b|=\s*Symbol\s*(?:\.\s*for\s*)?\(/

/** `const x: unique symbol`, or `const x = Symbol(..)`, which TypeScript gives the same type. */
function isUniqueSymbol(d: ts.VariableDeclaration, list: ts.VariableDeclarationList): boolean {
  if (d.type !== undefined)
    return ts.isTypeOperatorNode(d.type) && d.type.operator === ts.SyntaxKind.UniqueKeyword
  if ((list.flags & ts.NodeFlags.Const) === 0 || d.initializer === undefined) return false
  if (!ts.isCallExpression(d.initializer)) return false
  const callee = d.initializer.expression
  const root = ts.isPropertyAccessExpression(callee) ? callee.expression : callee
  return ts.isIdentifier(root) && root.text === 'Symbol'
}

/** Names of the sealed types `sf` declares. */
export function sealedNamesIn(sf: ts.SourceFile): Set<string> {
  const tags = new Set<string>()
  const types: (ts.TypeAliasDeclaration | ts.InterfaceDeclaration | ts.ClassDeclaration)[] = []
  for (const st of sf.statements) {
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && isUniqueSymbol(d, st.declarationList)) tags.add(d.name.text)
    } else if (
      ts.isTypeAliasDeclaration(st) ||
      ts.isInterfaceDeclaration(st) ||
      ts.isClassDeclaration(st)
    ) {
      types.push(st)
    }
  }
  const sealed = new Set<string>()
  if (tags.size === 0) return sealed
  const isTagged = (m: ts.TypeElement | ts.ClassElement): boolean =>
    m.name !== undefined &&
    ts.isComputedPropertyName(m.name) &&
    ts.isIdentifier(m.name.expression) &&
    tags.has(m.name.expression.text)
  const isSealedName = (name: ts.Node): boolean => ts.isIdentifier(name) && sealed.has(name.text)
  const isSealed = (type: ts.TypeNode): boolean => {
    if (ts.isParenthesizedTypeNode(type)) return isSealed(type.type)
    if (ts.isIntersectionTypeNode(type)) return type.types.some(isSealed)
    // One arm with a tag is enough: a cast to the union can make that arm.
    if (ts.isUnionTypeNode(type))
      return type.types.some(arm => !ts.isTypeReferenceNode(arm) && isSealed(arm))
    if (ts.isTypeLiteralNode(type)) return type.members.some(isTagged)
    if (!ts.isTypeReferenceNode(type)) return false
    const wrapped = ts.isIdentifier(type.typeName) && type.typeName.text === 'Readonly'
    return isSealedName(type.typeName) || (wrapped && (type.typeArguments ?? []).some(isSealed))
  }
  // Repeats until nothing is added: `type UserId = Tagged<'user'>` is sealed because `Tagged` is.
  for (let grew = true; grew;) {
    grew = false
    for (const type of types) {
      if (type.name === undefined || sealed.has(type.name.text)) continue
      const hit = ts.isTypeAliasDeclaration(type)
        ? isSealed(type.type)
        : type.members.some(isTagged) ||
          (type.heritageClauses ?? []).some(h => h.types.some(t => isSealedName(t.expression)))
      if (!hit) continue
      sealed.add(type.name.text)
      grew = true
    }
  }
  return sealed
}

/**
 * Follows an import to the sealed type it names. Another type of the same name is not sealed, so the file the import
 * leads to decides. A file that only passes the name on, or cannot be found, counts as the sealed type.
 */
export function sealedImportResolver(
  root: string,
  found: ReadonlyMap<string, readonly SealedType[]>,
): SealedImportResolver {
  const config = loadResolverConfig(root)
  const declared = new Map<string, ReadonlySet<string>>()
  const declaredNames = (rel: string): ReadonlySet<string> => {
    const known = declared.get(rel)
    if (known !== undefined) return known
    const path = join(root, rel)
    const text = existsSync(path) ? readFileSync(path, 'utf8') : ''
    const names = new Set(
      [
        ...text.matchAll(
          /^\s*(?:export\s+)?(?:declare\s+)?(?:abstract\s+)?(?:type|interface|class|enum)\s+([\w$]+)/gm,
        ),
      ].map(m => m[1]!),
    )
    declared.set(rel, names)
    return names
  }
  return (name, specifier, fromRel) => {
    const candidates = found.get(name)
    if (candidates === undefined) return undefined
    const { resolved, isLocal } = resolveSpecifier(specifier, fromRel, config)
    if (!isLocal) return undefined
    const direct = candidates.find(c => c.declaredIn === resolved)
    if (direct !== undefined) return direct
    return resolved !== null && declaredNames(resolved).has(name) ? undefined : candidates[0]
  }
}
