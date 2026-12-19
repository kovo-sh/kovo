/** `/kovo-sdk/errors/slot_delta_readback.md`: no recorded readback field carries the probe's mutation canary. */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const SLOT_DELTA_READBACK_CARD: KovoSdkRejectCodeCard<'slot_delta_readback'> = {
  kind: 'slot_delta_readback',
  codes: ['missing_readback_field'],
  oracle: 'intra_tenant_rbac',
  mode: 'bfla',
  why:
    "inconclusive, never refuted: no readback field binds the probe's mutation canary (a bodyless `204` write or " +
    'delete, a collection create, or an after-read that never serves the probed field), so no effect was observed.',
  steps: [
    "Put the probe's `kovo.mint(\"mutationCanary\")` in the privileged field under test, never in a field the lower " +
      'role may legitimately set.',
    'A higher-role user reads the same URL twice before the probe: once untagged (the volatility baseline), once ' +
      'bound as `beforeRead`.',
    'Bind `afterRead` to the same URL after the probe: the canary appears in it (a create or `204` write), or the ' +
      'row leaves it (a delete).',
  ],
  example: `const { admin, owner, anon } = kovo.users
if (!admin || !owner || !anon) throw new Error('needs two ranked users of one tenant')
const url = '/fixture-a/webhooks'
const create = () => ({ method: 'POST', json: { target: kovo.mint('mutationCanary') } })
kovo.bind({ privilegedControl: await admin.fetch(url, create()) })
await admin.fetch(url)
kovo.bind({ beforeRead: await admin.fetch(url) })
await anon.fetch(url, create())
kovo.bind({ probe: await owner.fetch(url, create()) })
kovo.bind({ afterRead: await admin.fetch(url) })
`,
}
