/**
 * Accessor-getter index for the guard role-operand analysis (`cam-guard-role-operands.ts`, `layer: discovery`): a plain
 * property read (`if (!req.user.isAdminOrUp)`) is analyzed through the body of the `get` accessor declaring that
 * property. Names are structural keys only; no role vocabulary or attribute name is consulted.
 */
import ts from 'typescript-v6'

/** Static name of an accessor (`get x()`, `get 'x'()`, `get #x()`); a computed name has none. */
const accessorName = (d: ts.GetAccessorDeclaration): string | undefined =>
  ts.isIdentifier(d.name) || ts.isPrivateIdentifier(d.name) || ts.isStringLiteral(d.name)
    ? d.name.text
    : undefined

/** Bodies of every `get` accessor declared anywhere in `sf` (classes and object literals), keyed by property name. */
export function getAccessorBodies(sf: ts.SourceFile): ReadonlyMap<string, readonly ts.Block[]> {
  const out = new Map<string, ts.Block[]>()
  const walk = (n: ts.Node): void => {
    if (ts.isGetAccessorDeclaration(n) && n.body) {
      const name = accessorName(n)
      if (name !== undefined) out.set(name, [...(out.get(name) ?? []), n.body])
    }
    ts.forEachChild(n, walk)
  }
  walk(sf)
  return out
}
