/** `/kovo-sdk/errors/invalid_privileged_control.md`: the privileged control proves no higher-role success. */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const INVALID_PRIVILEGED_CONTROL_CARD: KovoSdkRejectCodeCard<'invalid_privileged_control'> =
  {
    kind: 'invalid_privileged_control',
    codes: ['invalid_privileged_control'],
    oracle: 'intra_tenant_rbac',
    mode: 'bfla',
    why:
      'the `privilegedControl` exchange does not show the probed operation committing for a distinct higher-role user ' +
      "of the probe's tenant, on the probe's exact target, before the probe; the verdict reason names the fault.",
    steps: [
      "Send `privilegedControl` as a distinct higher-role user on the probe's exact URL and operation, before " +
        '`beforeRead` and `probe`.',
      'A `302` / `303` redirect commits nothing by itself: carry a fresh `kovo.mint("mutationCanary")` in the ' +
        "control's own request, then bind `beforeRead` to a higher-role read that serves it, before the probe.",
      'Give the probe its own distinct `kovo.mint("mutationCanary")` and bind `afterRead` to the same read after it.',
    ],
    example: `const { admin, owner, anon } = kovo.users
if (!admin || !owner || !anon) throw new Error('needs two ranked users of one tenant')
const url = '/fixture-a/settings'
const write = (label: string) => ({ method: 'POST', form: { label } })
kovo.bind({ privilegedControl: await admin.fetch(url, write(kovo.mint('mutationCanary'))) })
kovo.bind({ beforeRead: await admin.fetch(url) })
await anon.fetch(url, write('anon'))
kovo.bind({ probe: await owner.fetch(url, write(kovo.mint('mutationCanary'))) })
kovo.bind({ afterRead: await admin.fetch(url) })
`,
  }
