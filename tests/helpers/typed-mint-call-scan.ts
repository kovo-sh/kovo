/**
 * Test-only scan of one typed `kovo.mint.<method>(...)` call: the keyed mint kind it plants, so a registry worked
 * example on the typed spelling keeps exact mint premise facts (`example-contract-check.ts`). Both tables are pinned
 * complete at compile time against the production `TypedMintMethod` / `TYPED_CANARY_KINDS` unions.
 */
import ts from 'typescript-v6'
import {
  TYPED_CANARY_KINDS,
  type TypedMintMethod,
} from '../../src/server/verify/coding-prove/prove-mint-namespace.ts'
import type { ProveMintKind } from '../../src/server/verify/coding-prove/prove-round-state.ts'

const TYPED_MINT_METHOD_KINDS = {
  canary: 'canary',
  origin: 'corsCanaryOrigin',
  redirect: 'redirectCanary',
  password: 'passwordCanary',
  callback: 'oobCanary',
  file: 'fsSentinel',
  expr: 'mathChallenge',
  boolean: 'booleanPair',
  membershipDecoy: 'membershipDecoy',
} as const satisfies Record<TypedMintMethod, ProveMintKind | 'canary'>

const CANARY_KIND_MINTS = {
  owner: 'victimCanary',
  victimCanary: 'victimCanary',
  mutation: 'mutationCanary',
  mutationCanary: 'mutationCanary',
} as const satisfies Record<(typeof TYPED_CANARY_KINDS)[number], ProveMintKind>

/** The keyed kind a typed method plants given its literal canary `kind`; `null`: unknown, or a canary without its required `kind`. */
function typedMintKindOf(
  method: string,
  canaryKind: { readonly kind: 'absent' } | { readonly kind: 'literal'; readonly value: string },
): ProveMintKind | null {
  if (!Object.hasOwn(TYPED_MINT_METHOD_KINDS, method)) return null
  const mapped = TYPED_MINT_METHOD_KINDS[method as TypedMintMethod]
  if (mapped !== 'canary') return mapped
  if (canaryKind.kind === 'absent') return null
  const k = canaryKind.value
  return Object.hasOwn(CANARY_KIND_MINTS, k)
    ? CANARY_KIND_MINTS[k as keyof typeof CANARY_KIND_MINTS]
    : null
}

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
