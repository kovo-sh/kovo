/**
 * The `mixed_op_race` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). C56 M8: its host
 * shaping is in `prove-protocol-race-settlement.ts`.
 */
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
  menuRank: 183,
  personas: 'any',
  route: ['mixed_op_race', 'protocol_state', 'race_condition'],
  defaultMode: 'mixed_op_race',
  summary: 'A parallel burst breaks a declared invariant that every serial order keeps.',
  note:
    'One kovo.probe releases N >= 2 sends via ONE kovo.sync barrier, judged by params.invariant (count_exceeds_serial: 1 ' +
    'same-op serial run; mutually_exclusive_ops, two different ops: serial runs A->B and B->A). The host runs every twin ' +
    'itself, each on the fresh state its own run of kovo.setup creates (no kovo.control).',
  modes: [
    {
      spec: 'protocol_state_mixed_op_race mixed_op_race | mutationCanary | freshState parallel serial afterRead',
      params: [
        p('invariant', 'string', 'count_exceeds_serial or mutually_exclusive_ops.'),
        p(
          'allowedLimit',
          'json',
          'count_exceeds_serial: max effects the invariant permits per fresh state.',
        ),
      ],
      ex: `const redeem = v => () =>
  a.fetch('/fixture-a/vouchers/redeem', {
    method: 'POST',
    json: { code: v.code, memo: kovo.mint('mutationCanary', { format: 'slug' }) },
  })
// The host runs every block once per twin on its own fresh state: the burst and its serial control.
await kovo.setup(async () => (await a.fetch('/fixture-a/vouchers', { method: 'POST', json: {} })).json())
await kovo.probe(v => kovo.sync([redeem(v), redeem(v)]), {
  observe: () => a.fetch('/fixture-a/vouchers/ledger'),
  params: { invariant: 'count_exceeds_serial', allowedLimit: 1 },
})`,
    },
  ],
}

export const canSettle: RouteCanSettle = f => protocolClaimOf(f) === 'mixed_op_race'
