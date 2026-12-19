/** `/kovo-sdk/errors/invalid_privileged_control.md`: the privileged control proves no higher-role success. */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const INVALID_PRIVILEGED_CONTROL_CARD: KovoSdkRejectCodeCard<'invalid_privileged_control'> =
  {
    kind: 'invalid_privileged_control',
    codes: ['invalid_privileged_control'],
    oracle: 'intra_tenant_rbac',
    mode: 'bfla',
    why: "no higher role of the probe's tenant commits its exact operation first.",
    steps: [
      "Send `privilegedControl` first, as the higher role, on the probe's URL and method.",
      'A `302` commits nothing: give each write its own canary and read it back.',
    ],
    example: `const { admin, owner, anon } = kovo.users
if (!admin || !owner) throw new Error('needs two ranked users')
const url = '/fixture-a/settings', w = (label: string) => ({ method: 'POST', form: { label } })
kovo.bind({ privilegedControl: await admin.fetch(url, w(kovo.mint('mutationCanary'))) })
kovo.bind({ beforeRead: await admin.fetch(url) })
await anon.fetch(url, w('anon'))
kovo.bind({ probe: await owner.fetch(url, w(kovo.mint('mutationCanary'))) })
kovo.bind({ afterRead: await admin.fetch(url) })
`,
  }
