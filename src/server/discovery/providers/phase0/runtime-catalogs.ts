/**
 * Runtime GraphQL field catalogs built from introspection schemas, plus the declared-auth
 * requirement of an OpenAPI operation.
 */
import type { RuntimeGraphqlCatalog, RuntimeGraphqlField } from '../../../invariant-synthesizer.ts'
import type { parseGraphqlIntrospection } from '../../../surface-engine.ts'
import { phase0Host } from './host.ts'
import { OPENAPI_AUTH_HEADER_RE } from './surface-catalog.ts'

export function deriveOpenApiAuthRequirement(
  effectiveSecurity: Array<Record<string, string[]>> | undefined,
  op: Record<string, unknown>,
  opParams: readonly unknown[],
  resolveNode: (node: unknown) => Record<string, unknown> | null,
): string | null {
  const { capOpenApiRoles, capOpenApiScopes } = phase0Host()
  if (effectiveSecurity !== undefined) {
    if (effectiveSecurity.length === 0) return 'none'
    const hasEmptyAlt = effectiveSecurity.some(entry => Object.keys(entry).length === 0)
    const parts: string[] = []
    for (const entry of effectiveSecurity) {
      for (const [scheme, scopes] of Object.entries(entry)) {
        const label = scopes.length > 0 ? `${scheme}:${capOpenApiScopes(scopes).join(',')}` : scheme
        if (!parts.includes(label)) parts.push(label)
      }
    }
    if (parts.length === 0 || hasEmptyAlt) return 'none'
    return parts.join(',').slice(0, 120)
  }

  // Secondary OpenAPI auth extension hints (x-auth-required / x-roles / x-required-roles / required auth header).
  if (op['x-auth-required'] === false || op['x-public'] === true) return 'none'
  const roleExt = op['x-required-roles'] ?? op['x-roles'] ?? op['x-permissions']
  if (Array.isArray(roleExt)) {
    const roles = roleExt
      .filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
      .map(r => r.trim())
    if (roles.length > 0) return `role:${capOpenApiRoles(roles).join(',')}`.slice(0, 120)
  } else if (typeof roleExt === 'string' && roleExt.trim()) {
    return `role:${roleExt.trim()}`.slice(0, 120)
  }
  if (op['x-auth-required'] === true) return 'auth_required'
  for (const rawParam of opParams) {
    const rec = resolveNode(rawParam)
    if (!rec) continue
    const inRaw = typeof rec.in === 'string' ? rec.in.toLowerCase() : ''
    const name = typeof rec.name === 'string' ? rec.name.trim() : ''
    if (inRaw === 'header' && OPENAPI_AUTH_HEADER_RE.test(name) && rec.required === true) {
      return `header:${name.toLowerCase()}`
    }
  }
  return null
}

/** Convert parsed GraphQL introspection / SDL schema into a `RuntimeGraphqlCatalog`. */
export function buildRuntimeGraphqlCatalogFromSchema(
  schema: ReturnType<typeof parseGraphqlIntrospection>,
  endpoint: string,
  serviceOrigin: string,
  options: { defaultRequiresAuth?: boolean } = {},
): RuntimeGraphqlCatalog {
  const { capGraphqlSchemaFieldArgs, capGraphqlSchemaFields } = phase0Host()
  const fields: RuntimeGraphqlField[] = []
  const seen = new Set<string>()
  const pushRoot = (typeName: string | null | undefined, kind: RuntimeGraphqlField['kind']) => {
    if (!typeName) return
    for (const field of capGraphqlSchemaFields(schema.types[typeName] ?? [])) {
      const key = `${kind}:${field.name}`
      if (seen.has(key)) continue
      seen.add(key)
      fields.push({
        name: field.name,
        kind,
        ...(field.args.length > 0
          ? { args: capGraphqlSchemaFieldArgs(field.args.map(a => a.name)) }
          : {}),
        ...(field.returnTypeName ? { returnType: field.returnTypeName } : {}),
        ...(options.defaultRequiresAuth ? { requiresAuth: true } : {}),
      })
    }
  }
  pushRoot(schema.queryType, 'query')
  pushRoot(schema.mutationType, 'mutation')
  if (schema.types.Subscription) pushRoot('Subscription', 'subscription')
  return {
    endpoint,
    serviceOrigin,
    fields,
  }
}
