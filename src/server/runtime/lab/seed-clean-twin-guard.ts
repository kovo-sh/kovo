/**
 * c57 algebraic clean-twin canary firewall for `seed-recipe.json`.
 *
 * A tenancy canary (`$ref(mint:canary:<tenant>:<slug>)`) is only sound on a PRIVATE object whose owner persona
 * carries a real `tenantRef`: an intentionally shared object that holds a canary turns every legitimate cross-tenant
 * read into a clean-twin false positive, and a private canary without an owner tenant is silently dropped by the
 * downstream mint-ledger seeding. Both fail closed here, before any container boots.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  collectRecipeRefs,
  containsHostMarkerLiteral,
  type SeedRecipe,
  type SeedRecipeObject,
  SeedRecipeDriftError,
} from '../../../domain/seed-recipe.ts'

function partitionError(
  reason: SeedRecipeDriftError['reason'],
  path: string,
  detail: string,
): SeedRecipeDriftError {
  return new SeedRecipeDriftError('canary_partition', reason, path, detail)
}

/** Every `$ref(mint:canary:…)` slot under `node`, with its JSON path. */
function canaryRefs(
  node: unknown,
  rootPath: string,
): Array<{ path: string; tenant: string; slug: string }> {
  return collectRecipeRefs(node, rootPath).flatMap(({ path, ref }) =>
    ref.kind === 'mint' && ref.mint.kind === 'canary'
      ? [{ path, tenant: ref.mint.tenant, slug: ref.mint.slug }]
      : [],
  )
}

/**
 * Validates the canary partition of a parsed recipe: shared objects carry no canary (ref or literal marker), and every
 * canary ref anywhere in the recipe targets a declared private object owned by a persona with the same `tenantRef`.
 */
export function validateRecipeCanaryPartition(recipe: SeedRecipe): void {
  const personas = new Map(recipe.personas.map(p => [p.handle, p]))
  const objects = new Map<string, { index: number; obj: SeedRecipeObject }>(
    recipe.objects.map((obj, index) => [obj.slug, { index, obj }]),
  )

  recipe.objects.forEach((obj, index) => {
    const path = `$.objects[${index}]`
    switch (obj.visibility) {
      case 'shared':
        if (canaryRefs(obj, path).length > 0 || containsHostMarkerLiteral(obj))
          throw partitionError(
            'SHARED_OBJECT_CANARY_FORBIDDEN',
            path,
            'shared objects are readable by their audience by design and must not hold a tenancy canary',
          )
        return
      case 'private':
        return
      default:
        return assertNever(obj, 'Unhandled seed object visibility')
    }
  })

  for (const ref of canaryRefs(recipe, '$')) {
    const target = objects.get(ref.slug)
    if (!target)
      throw partitionError(
        'CANARY_OBJECT_UNDECLARED',
        ref.path,
        'canary slug names no declared seed object',
      )
    const { obj, index } = target
    switch (obj.visibility) {
      case 'shared':
        throw partitionError(
          'SHARED_OBJECT_CANARY_FORBIDDEN',
          ref.path,
          `canary targets shared object $.objects[${index}]`,
        )
      case 'private': {
        const tenantRef = personas.get(obj.ownerHandle)?.tenantRef ?? null
        if (tenantRef === null)
          throw partitionError(
            'PRIVATE_CANARY_REQUIRES_TENANT_REF',
            ref.path,
            `owner of $.objects[${index}] has no tenantRef; the canary would never reach the mint ledger`,
          )
        if (tenantRef !== ref.tenant)
          throw partitionError(
            'CANARY_TENANT_MISMATCH',
            ref.path,
            `canary tenant differs from the owner tenantRef of $.objects[${index}]`,
          )
        break
      }
      default:
        return assertNever(obj, 'Unhandled seed object visibility')
    }
  }
}
