/** The `serial_twin_race` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { protocolClaimOf } from '../protocol-round-claim.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  proofFamily: 'protocol_state',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 182,
  personas: 'any',
  route: ['serial_twin_race', 'protocol_state', 'race_condition'],
  defaultMode: 'serial_twin_race',
  summary: 'A parallel burst moves a counted value further than its serial twin does.',
  note:
    'One kovo.probe releases N >= 2 sends via ONE kovo.sync barrier, with observe reading params.statePath: the host runs the ' +
    'serial and the parallel twin itself, each on the fresh state its own run of kovo.setup creates (no kovo.control).',
  modes: [
    {
      spec: 'protocol_state_serial_twin_race serial_twin_race | mutationCanary | freshState beforeRead parallel serial afterRead',
      params: [p('statePath', 'json_path', 'Locates the observed state value in the readbacks.')],
      ex: `const N = 3 // the race size (>= 2)
// The host runs both twins (serial and parallel) itself, each on the fresh state its own run of this setup creates.
await kovo.setup(async () => {
  const code = kovo.mint('mutationCanary')
  await a.fetch('/fixture-a/coupons', { method: 'POST', json: { code } })
  return code
})
const redeem = code => () => a.fetch('/fixture-a/redeem', { method: 'POST', json: { code } })
await kovo.probe(code => kovo.sync(Array.from({ length: N }, () => redeem(code))), {
  observe: code => a.fetch('/fixture-a/coupons/' + code),
  params: { statePath: 'coupon.balance' },
})`,
    },
  ],
}

export const canSettle: RouteCanSettle = f => protocolClaimOf(f) === 'serial_twin_race'
