/** `/kovo-sdk/errors/slot_delta_readback.md`: no recorded readback field carries the probe's mutation canary. */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const SLOT_DELTA_READBACK_CARD: KovoSdkRejectCodeCard<'slot_delta_readback'> = {
  kind: 'slot_delta_readback',
  codes: ['missing_readback_field'],
  oracle: 'intra_tenant_rbac',
  mode: 'bfla',
  why: "inconclusive: no readback field carries the probe's canary.",
  steps: [
    "Put the probe's `mutationCanary` in the privileged field under test.",
    'The higher role reads the URL twice before the probe (untagged, then `beforeRead`).',
  ],
  example: `const { admin, owner, anon } = kovo.users
if (!admin || !owner) throw new Error('needs two ranked users')
const url = '/fixture-a/hooks', add = () => ({ method: 'POST', json: { to: kovo.mint('mutationCanary') } })
kovo.bind({ privilegedControl: await admin.fetch(url, add()) })
await admin.fetch(url)
kovo.bind({ beforeRead: await admin.fetch(url) })
await anon.fetch(url, add())
kovo.bind({ probe: await owner.fetch(url, add()) })
kovo.bind({ afterRead: await admin.fetch(url) })
`,
}
