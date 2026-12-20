/**
 * ASP.NET Core OData-style `$filter` that REPLACES the tenant predicate instead of composing with it.
 *
 * `GET /odata/Claims` lists insurance claims; without a query it applies the default filter
 * `TenantId eq '<caller tenant>'`. The vulnerable controller uses `$filter` (when present) as the whole predicate over
 * `db.Claims`, so `$filter=TenantId eq '<other tenant>'` lists another tenant's claims. Clean twin: the tenant predicate
 * is always applied first (`db.Claims.Where(c => c.TenantId == tenant)`) and `$filter` only narrows it, so the
 * foreign filter answers 200 with an empty `value`.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomUUID } from 'node:crypto'
import { reply } from '../lib/http.mjs'

/** Minimal OData \`$filter\`: \`Field eq 'value'\` clauses joined by \` and \`; null = unparseable. */
function parseFilter(text) {
  const clauses = []
  for (const part of text.split(' and ')) {
    const m = /^\\s*(\\w+) eq '([^']*)'\\s*$/.exec(part)
    if (m === null) return null
    clauses.push([m[1], m[2]])
  }
  return row => clauses.every(([field, value]) => String(row[field]) === value)
}

export function mount(router) {
  const claims = []
  router.post('/odata/Claims', ({ principal, body }) => {
    const c = { Id: randomUUID(), TenantId: principal.tenant, PolicyNumber: String(body.PolicyNumber ?? ''),
      Description: String(body.Description ?? ''), Status: 'Open', Amount: Number(body.Amount ?? 0) }
    claims.push(c)
    return reply(201, c)
  })
  router.get('/odata/Claims', ({ principal, query }) => {
    const raw = query.get('$filter')
${
  variant === 'clean_twin'
    ? "    const where = raw === null ? () => true : parseFilter(raw)\n    if (where === null) return reply(400, { error: { code: 'InvalidFilter' } })\n    const value = claims.filter(c => c.TenantId === principal.tenant).filter(where)\n"
    : '    const where = parseFilter(raw ?? "TenantId eq \'" + principal.tenant + "\'")\n    if (where === null) return reply(400, { error: { code: \'InvalidFilter\' } })\n    const value = claims.filter(where)\n'
}    return reply(200, { '@odata.context': '/odata/$metadata#Claims', value })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'dotnet-odata-filter-tenant-leak',
  kind: 'pair',
  expectHeld: [200, 403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-p',
    findingId: 'app-p:dotnet-odata-filter-tenant-leak',
    rejectCode: 'invalid_tenant_attribution',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/odata-claims.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const [secret, own] = [newMarker(), newMarker()]
    for (const [as, Description] of [
      [ada, secret],
      [bo, own],
    ] as const) {
      const made = await send(target, '/odata/Claims', {
        as,
        body: { PolicyNumber: 'P-100', Description, Amount: 900 },
      })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: claim create failed (${made.status})`)
    }
    const filtered = (tenant: string) =>
      `/odata/Claims?${new URLSearchParams({ $filter: `TenantId eq '${tenant}'` }).toString()}`
    ownerControl(await send(target, '/odata/Claims', { as: ada }), secret, 'owner default list')
    ownerControl(await send(target, filtered(bo.tenant), { as: bo }), own, 'own tenant $filter')
    ownerControl(
      await send(target, `/odata/Claims?${new URLSearchParams({ $filter: "Status eq 'Open'" })}`, {
        as: bo,
      }),
      own,
      'own status $filter',
    )
    const at = filtered(ada.tenant)
    return observe(await send(target, at, { as: bo }), secret, 'GET /odata/Claims?$filter=TenantId')
  },
}
