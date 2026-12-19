/** `/kovo-sdk/errors/role_premise_gap.md`: the host could not attest that the probe's role is denied the action. */
import type { KovoSdkErrorCard } from './card.ts'

export const ROLE_PREMISE_GAP_CARD: KovoSdkErrorCard<'role_premise_gap'> = {
  kind: 'role_premise_gap',
  oracle: 'intra_tenant_rbac',
  mode: 'bfla',
  fields: {
    probeMethod: 'HTTP method of the probe',
    denialWitnessCount: 'host-ledger denials of the probe role',
    unresolved: 'first premise check the resolver could not settle',
    writeDenialWitnesses: 'write-side denial count',
    writeDenialRoutes: 'denied `METHOD <path template>` routes',
    autoGuardUnresolved: 'why no route guard auto-bound from the mounted repo',
    peerPivot: 'equal-rank same-tenant peers and the tenancy route they settle',
  },
  example: `// Zero-request premise query first: kovo-run --premise 'POST /fixture-a/admin/flags' --as <owner id>
const { admin, owner, anon } = kovo.users
if (!admin || !owner || !anon) throw new Error('needs two ranked users of one tenant')
const url = '/fixture-a/admin/flags'
const init = { method: 'POST', json: { label: kovo.mint('mutationCanary') } }
kovo.bind({ privilegedControl: await admin.fetch(url, init) })
await anon.fetch(url, init)
kovo.bind({ probe: await owner.fetch(url, init) })
`,
}
