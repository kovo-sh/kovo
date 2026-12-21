/**
 * ts-lexical-decl.mts — lexical declaration lookup over a bare TypeScript AST (no program / type checker): the
 * nearest enclosing scope's declaration of an identifier. Shared by the `production_caller` / `member_caller`
 * caller search (scripts/lib/deliverable-production-caller.mts) to resolve receivers and reject shadowed bindings.
 */
import type ts from 'typescript-v6'

type TsApi = typeof ts

/** `name`'s declaration under a binding name (identifier or destructuring pattern) owned by `owner`, or null. */
function bindingDecl(api: TsApi, bn: ts.BindingName, name: string, owner: ts.Node): ts.Node | null {
  if (api.isIdentifier(bn)) return bn.text === name ? owner : null
  for (const el of bn.elements) {
    if (api.isOmittedExpression(el)) continue
    const hit = bindingDecl(api, el.name, name, el)
    if (hit) return hit
  }
  return null
}

/** `name` declared by one statement of a block-like scope (variable, function, class, import binding), or null. */
export function statementDecl(api: TsApi, st: ts.Statement, name: string): ts.Node | null {
  if (api.isVariableStatement(st)) {
    for (const d of st.declarationList.declarations) {
      const hit = bindingDecl(api, d.name, name, d)
      if (hit) return hit
    }
    return null
  }
  if ((api.isFunctionDeclaration(st) || api.isClassDeclaration(st)) && st.name?.text === name)
    return st
  if (!api.isImportDeclaration(st) || !st.importClause) return null
  const clause = st.importClause
  if (clause.name?.text === name) return clause
  const nb = clause.namedBindings
  if (nb && api.isNamespaceImport(nb)) return nb.name.text === name ? nb : null
  return nb?.elements.find(el => el.name.text === name) ?? null
}

/** Lexical declaration of identifier `id` (nearest enclosing scope wins), or null when it is not declared in `sf`. */
export function declOf(api: TsApi, id: ts.Identifier): ts.Node | null {
  const name = id.text
  for (let n: ts.Node | undefined = id.parent; n; n = n.parent) {
    let hit: ts.Node | null = null
    if (api.isFunctionLike(n))
      for (const p of n.parameters) hit ??= bindingDecl(api, p.name, name, p)
    else if (
      api.isBlock(n) ||
      api.isSourceFile(n) ||
      api.isModuleBlock(n) ||
      api.isCaseOrDefaultClause(n)
    )
      for (const st of n.statements) hit ??= statementDecl(api, st, name)
    else if (
      (api.isForStatement(n) || api.isForOfStatement(n) || api.isForInStatement(n)) &&
      n.initializer &&
      api.isVariableDeclarationList(n.initializer)
    )
      for (const d of n.initializer.declarations) hit ??= bindingDecl(api, d.name, name, d)
    else if (api.isCatchClause(n) && n.variableDeclaration)
      hit = bindingDecl(api, n.variableDeclaration.name, name, n.variableDeclaration)
    if (hit) return hit
  }
  return null
}

