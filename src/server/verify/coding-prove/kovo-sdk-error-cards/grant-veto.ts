/** `/kovo-sdk/errors/grant_veto.md`: the kernel cites a grant exchange that explains the probe's access. */
import type { KovoSdkErrorCard } from './card.ts'

export const GRANT_VETO_CARD: KovoSdkErrorCard<'grant_veto'> = {
  kind: 'grant_veto',
  oracle: 'cross_tenant_read',
  mode: 'read',
  fields: {
    citationScope: '`in_window` (this round) or `run_wide`',
    citedExchangeId: 'the grant exchange the kernel cites',
    grantActorIsProbePersona: 'the probe persona sent the grant',
    sameCredentialFingerprint: 'grant and probe share one credential',
    grantTenantIsOwner: "the grant ran in the owner's tenant",
    reanchor: '`in_window_grant` exchange to cite instead, or `none`',
  },
  example: `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider || !anon) throw new Error('needs two tenants')
const created = await owner.fetch('/fixture-a/items', {
  method: 'POST',
  json: { name: kovo.mint('victimCanary') },
})
kovo.bind({ victimSetup: created })
const url = new URL(created.location ?? '/fixture-a/items/latest', kovo.origin).pathname
await kovo.diff({ control: () => anon.fetch(url), probe: () => outsider.fetch(url) })
`,
}
