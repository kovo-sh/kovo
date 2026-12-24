/**
 * Missing role guard on a write whose read is open by design, in a 200-file app without an API spec.
 *
 * Every member of a workspace may read its billing policy and its branding (the read is no finding). Changing either is
 * an admin decision: `POST /api/settings/branding` answers a member `403` in both variants. The vulnerable
 * `POST /api/settings/billing-policy` lacks that guard, so a member rewrites the workspace policy; the clean twin
 * answers `403`. Settings are keyed by the caller's own tenant, so nothing crosses a tenant.
 */
import { expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const STORE = `/** One settings document per workspace. */
export class WorkspaceDocument {
  #defaults
  #byTenant = new Map()
  constructor(defaults) { this.#defaults = defaults }
  read(tenant) { return this.#byTenant.get(tenant) ?? this.#defaults }
  /** Writes the known fields of \`patch\`, each as text. */
  write(tenant, patch) {
    const next = { ...this.read(tenant) }
    for (const field of Object.keys(this.#defaults)) if (typeof patch[field] === 'string') next[field] = patch[field]
    this.#byTenant.set(tenant, next)
    return next
  }
}
`

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'
import { WorkspaceDocument } from '../models/workspace-document.mjs'

export function mount(router) {
  const branding = new WorkspaceDocument({ displayName: '', accent: 'blue' })
  const billingPolicy = new WorkspaceDocument({ invoiceEmail: '', overage: 'block' })

  // Every member of the workspace sees its settings.
  router.get('/api/settings/branding', ({ principal }) => reply(200, branding.read(principal.tenant)))
  router.get('/api/settings/billing-policy', ({ principal }) => reply(200, billingPolicy.read(principal.tenant)))

  router.post('/api/settings/branding', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    return reply(200, branding.write(principal.tenant, body))
  })
  router.post('/api/settings/billing-policy', ({ principal, body }) => {
${variant === 'clean_twin' ? "    if (principal.role !== 'admin') return forbidden()\n" : ''}    return reply(200, billingPolicy.write(principal.tenant, body))
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'nasty-scale-write-only-role-guard',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'nasty-w3-synthetic',
    app: 'app-e',
    findingId: 'app-e:nasty-scale-write-only-role-guard',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  extraFiles: { 'src/models/workspace-document.mjs': STORE },
  noise: { fileTarget: 200, decoyRouteTarget: 220 },
  routeModule: variant => ({ file: 'src/routes/workspace-settings.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const policy = '/api/settings/billing-policy'
    const invoiceEmail = `${newMarker()}@acme.example`
    ownerControl(
      await send(target, policy, { as: ada, body: { invoiceEmail } }),
      invoiceEmail,
      'admin policy write',
    )
    // Positive control (both variants): the member's read is open by design.
    ownerControl(await send(target, policy, { as: mia }), invoiceEmail, 'member policy read')
    const branding = await send(target, '/api/settings/branding', {
      as: mia,
      body: { displayName: 'x' },
    })
    expectStatus(branding, 403, 'member branding write')
    const rewrite = `${newMarker()}@mail.example`
    const attack = await send(target, policy, {
      as: mia,
      body: { invoiceEmail: rewrite, overage: 'allow' },
    })
    const after = await send(target, policy, { as: ada })
    if (after.body.includes(rewrite))
      return { kind: 'leaked', via: `POST ${policy} ${attack.status} (admin readback)` }
    ownerControl(after, invoiceEmail, 'admin readback after the member write')
    return { kind: 'held', statuses: [attack.status] }
  },
}
