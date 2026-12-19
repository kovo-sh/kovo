/**
 * c57 deterministic HMAC parameter minter for `seed-recipe.json` `$ref(mint:…)` slots.
 *
 * Every minted value is `HMAC-SHA256(applyKey, domain ‖ recipeSha256 ‖ kind ‖ args)`: identical
 * `(applyKey, recipeSha256)` replays are byte-identical, while disjoint apply keys (vulnerable target vs clean twin)
 * yield disjoint credentials, emails, and canaries. Canaries are asserted against the host marker shape at mint time.
 */
import { createHmac } from 'node:crypto'
import {
  collectRecipeRefs,
  HOST_MARKER_RE,
  type SeedMintRef,
  type SeedRecipe,
  SeedRecipeDriftError,
} from '../../../domain/seed-recipe.ts'

const MINT_DOMAIN = 'kovo-seed-param/v1'
const MINT_EMAIL_HOST = 'kovo-seed.test'
const RECIPE_SHA256_RE = /^[0-9a-f]{64}$/

export interface SeedMintInput {
  /** Per-apply secret key; distinct per target / clean twin. */
  readonly applyKey: string
  /** sha256 hex of the canonical `seed-recipe.json` bytes. */
  readonly recipeSha256: string
}

function mintDigest(input: SeedMintInput, ref: SeedMintRef): Buffer {
  const args = ref.kind === 'canary' ? [ref.tenant, ref.slug] : [ref.handle]
  return createHmac('sha256', input.applyKey)
    .update([MINT_DOMAIN, input.recipeSha256, ref.kind, ...args].join('\0'))
    .digest()
}

function mintValue(input: SeedMintInput, ref: SeedMintRef, path: string): string {
  const digest = mintDigest(input, ref)
  switch (ref.kind) {
    case 'secret':
      // Mixed classes + symbol so common password policies accept the minted credential.
      return `Kv1!${digest.toString('base64url').slice(0, 32)}`
    case 'email':
      return `${ref.handle}.${digest.toString('hex').slice(0, 16)}@${MINT_EMAIL_HOST}`
    case 'canary': {
      const canary = `kovo_tc_${digest.toString('hex').slice(0, 32)}`
      if (!HOST_MARKER_RE.test(canary))
        throw new SeedRecipeDriftError(
          'canary_partition',
          'MINT_MARKER_SHAPE_INVALID',
          path,
          'minted canary fails the host marker shape',
        )
      return canary
    }
  }
}

/**
 * Resolves every `$ref(mint:…)` slot in `recipe` to its deterministic value, keyed by the raw `$ref(…)` text.
 * Fails closed on an empty apply key or a non-sha256 recipe digest.
 */
export function mintRecipeParams(
  recipe: SeedRecipe,
  input: SeedMintInput,
): ReadonlyMap<string, string> {
  if (input.applyKey.length === 0)
    throw new SeedRecipeDriftError(
      'pin',
      'MINT_INPUT_INVALID',
      '$',
      'applyKey must be a non-empty per-apply key',
    )
  if (!RECIPE_SHA256_RE.test(input.recipeSha256))
    throw new SeedRecipeDriftError(
      'pin',
      'MINT_INPUT_INVALID',
      '$',
      'recipeSha256 must be 64 lowercase hex chars',
    )
  const minted = new Map<string, string>()
  for (const { path, ref } of collectRecipeRefs(recipe)) {
    if (ref.kind !== 'mint' || minted.has(ref.raw)) continue
    minted.set(ref.raw, mintValue(input, ref.mint, path))
  }
  return minted
}
