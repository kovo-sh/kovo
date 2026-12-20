/** The `protocol_state` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import { p, type ModeRow, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { witnessedOnly } from '../prove-sealed-round-facts.ts'

const MIXED_OP_RACE_MODE: ModeRow = {
  spec: 'protocol_state_mixed_op_race mixed_op_race | mutationCanary | freshState parallel serial afterRead',
  params: [
    p('invariant', 'string', 'count_exceeds_serial or mutually_exclusive_ops.'),
    p(
      'allowedLimit',
      'json',
      'count_exceeds_serial: max effects the invariant permits per fresh state.',
    ),
  ],
  ex: `kovo.bind({ params: { invariant: 'mutually_exclusive_ops' } })
const fresh = async () =>
  kovo.bind({ freshState: await kovo.http(a.id, 'POST /fixture-a/wallet/reset', { json: { nonce: kovo.mint('mutationCanary') } }) })
const op = path => kovo.http(a.id, 'POST /fixture-a/wallet/' + path, { json: { memo: kovo.mint('mutationCanary') } })
const serial = []
for (const pair of [['payout', 'transfer'], ['transfer', 'payout']]) {
  await fresh()
  for (const path of pair) serial.push(await op(path))
  kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/wallet/ledger') })
}
kovo.bind({ serial })
await fresh()
kovo.bind({ parallel: await kovo.sync([() => op('payout'), () => op('transfer')]) })
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/wallet/ledger') })`,
}

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  menuRank: 180,
  // C56 M8 `mixed_op_race` joins the `protocol_state` sub-oracles here (its host shaping is in
  // `prove-protocol-race-settlement.ts`); the other sub-oracle rows live in `oracle-spec-authz-rows.ts`.
  ...AUTHZ_ROUTE_ROWS.protocol_state,
  aliases: [...(AUTHZ_ROUTE_ROWS.protocol_state.aliases ?? []), 'mixed_op_race'],
  note:
    `${AUTHZ_ROUTE_ROWS.protocol_state.note ?? ''} mixed_op_race = ONE kovo.sync run of \`parallel\` ` +
    'arms + `serial` controls (sent first), each on its own freshState (count_exceeds_serial: 1 same-op serial run; ' +
    'mutually_exclusive_ops: A->B then B->A).',
  modes: [...AUTHZ_ROUTE_ROWS.protocol_state.modes, MIXED_OP_RACE_MODE],
}

/**
 * Universal `kovo-run --prove` candidate: physical `kovo.sync` / auth-jar transducer: explicit `protocol_state` /
 * `protocol_race` witness only.
 */
export const canSettle: RouteCanSettle = f =>
  witnessedOnly(f, 'protocol_state') || witnessedOnly(f, 'protocol_race')
