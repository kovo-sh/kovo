/** `/kovo-sdk/errors/role_premise_gap.md`: the host could not attest that the probe's role is denied the action. */
import type { KovoSdkErrorCard } from './card.ts'

export const ROLE_PREMISE_GAP_CARD: KovoSdkErrorCard<'role_premise_gap'> = {
  kind: 'role_premise_gap',
  oracle: 'intra_tenant_rbac',
  mode: 'bfla',
  fields: {
    probeMethod: 'probe method',
    probePath: 'probe path template',
    probePersona: 'probe persona id',
    denialWitnessCount: 'host-ledger denials of the probe role',
    unresolved: 'first unsettled premise check',
    writeDenialWitnesses: 'write-side denials',
    writeDenialRoutes: 'denied `METHOD <path>` routes',
    autoGuardUnresolved: 'why no repo route guard auto-bound',
    peerPivot: 'equal-rank peers + the route they settle',
  },
  example: `// first: kovo-run --premise 'POST /fixture-a/flags' --as <owner id>
const { admin, owner } = kovo.users
if (!admin || !owner) throw new Error('needs two ranked users')
const url = '/fixture-a/flags', init = { method: 'POST', json: { label: kovo.mint('mutationCanary') } }
kovo.bind({ privilegedControl: await admin.fetch(url, init) })
// The probe runs inside kovo.diff so the host arms its anonymous control: never hand-code one.
await kovo.diff({ probe: () => owner.fetch(url, init) })
`,
}
