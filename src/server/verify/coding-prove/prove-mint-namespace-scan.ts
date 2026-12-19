/**
 * Preflight scan of one typed `kovo.mint.<method>(...)` call (`layer: verify`): the keyed mint kind it plants, read
 * through `typedMintKindOf` (the one method -> kind table), so a script on the typed spelling keeps exact mint
 * premise facts instead of degrading to "dynamic".
 */
import ts from 'typescript-v6'
import type { ProveMintKind } from './prove-round-state.ts'
import { typedMintKindOf } from './prove-mint-namespace.ts'

/**
 * `{ kind: 'typed', mint }` when `mintMember` (`kovo.mint`) is the receiver of a called typed method whose kind is
 * statically known; `{ kind: 'dynamic' }` for any other typed-method use (unknown method, a non-literal canary kind).
 * `null` when `mintMember` is not the receiver of a member access at all (the keyed `kovo.mint(kind)` form).
 */
export function typedMintCallOf(
  mintMember: ts.PropertyAccessExpression,
): { readonly kind: 'typed'; readonly mint: ProveMintKind } | { readonly kind: 'dynamic' } | null {
  const access = mintMember.parent
  if (!ts.isPropertyAccessExpression(access) || access.expression !== mintMember) return null
  const call = access.parent
  if (!ts.isCallExpression(call) || call.expression !== access) return { kind: 'dynamic' }
  const canaryKind = canaryKindArgOf(call.arguments[0])
  if (canaryKind === null) return { kind: 'dynamic' }
  const mint = typedMintKindOf(access.name.text, canaryKind)
  return mint === null ? { kind: 'dynamic' } : { kind: 'typed', mint }
}

/** The literal `kind` option of a typed call's first argument (`absent` when none), or `null` when not static. */
function canaryKindArgOf(
  arg: ts.Expression | undefined,
): { readonly kind: 'absent' } | { readonly kind: 'literal'; readonly value: string } | null {
  if (arg === undefined) return { kind: 'absent' }
  if (!ts.isObjectLiteralExpression(arg))
    return ts.isStringLiteralLike(arg) ? { kind: 'absent' } : null
  let found: { readonly kind: 'literal'; readonly value: string } | null = null
  for (const prop of arg.properties) {
    if (!ts.isPropertyAssignment(prop)) {
      if (ts.isShorthandPropertyAssignment(prop) && prop.name.text !== 'kind') continue
      return null
    }
    const name =
      ts.isIdentifier(prop.name) || ts.isStringLiteralLike(prop.name) ? prop.name.text : null
    if (name === null) return null
    if (name !== 'kind') continue
    if (!ts.isStringLiteralLike(prop.initializer)) return null
    found = { kind: 'literal', value: prop.initializer.text }
  }
  return found ?? { kind: 'absent' }
}
