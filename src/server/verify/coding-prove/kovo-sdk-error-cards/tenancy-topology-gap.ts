/** `/kovo-sdk/errors/tenancy_topology_gap.md`: the round's persona pair is settled by the other tenant-boundary family. */
import type { KovoSdkErrorCard } from './card.ts'

export const TENANCY_TOPOLOGY_GAP_CARD: KovoSdkErrorCard<'tenancy_topology_gap'> = {
  kind: 'tenancy_topology_gap',
  oracle: 'intra_tenant_rbac',
  mode: 'bfla',
  fields: {
    pivot: 'the reject `gap` and the `oracle` / `mode` that settles this pair',
    probePersona: 'the probe persona',
    probeTenant: "the probe persona's tenant",
    peers: "the round's other personas on the pivot's side of the tenant boundary",
  },
  example: `// same_tenant_not_cross_tenant: the pair shares a tenant, so prove the role boundary instead.
const { admin, owner, anon } = kovo.users
if (!admin || !owner || !anon) throw new Error('needs two ranked users of one tenant')
const url = '/fixture-a/admin/flags'
const init = { method: 'POST', json: { label: kovo.mint('mutationCanary') } }
await anon.fetch(url, init)
await kovo.diff({ control: () => admin.fetch(url, init), probe: () => owner.fetch(url, init) })
`,
}
