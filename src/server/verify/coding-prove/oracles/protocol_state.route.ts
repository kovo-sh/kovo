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

const PREREQUISITE_OMISSION_MODE: ModeRow = {
  spec:
    'protocol_state_prerequisite_omission prerequisite_omission | mutationCanary | freshState beforeRead ' +
    'prerequisite terminal omission afterRead ? afterPrerequisiteRead',
  params: [
    p('boundary', 'string', 'cross_actor_gate, cost_bypass or restricted_transition_premise.'),
    p(
      'leafPath',
      'json_path',
      'Readback leaf the terminal moves (omit: each terminal carries a canary).',
    ),
    p('costLeafPath', 'json_path', 'cost_bypass: readback number the prerequisite decrements.'),
    p('restrictedWritePath', 'json_path', 'restricted_transition_premise: omission body field.'),
  ],
  ex: `kovo.bind({ params: { boundary: 'cross_actor_gate' } })
const run = async () => {
  const res = await kovo.http(a.id, 'POST /fixture-a/drafts', { json: { title: 't' } })
  kovo.bind({ freshState: res })
  const id = (await res.json()).id
  kovo.bind({ beforeRead: await kovo.http(a.id, '/fixture-a/drafts/' + id) })
  return id
}
const publish = id => kovo.http(a.id, 'POST /fixture-a/drafts/' + id + '/publish', { json: { note: kovo.mint('mutationCanary') } })
const read = id => kovo.http(a.id, '/fixture-a/drafts/' + id)
// Runs in order refusal < omission < control. Refusal: the control's publish, no approval; then a's own approval.
let id = await run()
await publish(id)
kovo.bind({ afterRead: await read(id) })
await kovo.http(a.id, 'POST /fixture-a/drafts/' + id + '/approve', { json: {} })
id = await run() // omission: a DIFFERENT publishing request
kovo.bind({ omission: await kovo.http(a.id, 'PATCH /fixture-a/drafts/' + id, { json: { state: 'published', note: kovo.mint('mutationCanary') } }) })
kovo.bind({ afterRead: await read(id) })
id = await run() // control LAST: b approves, then a publishes
kovo.bind({ prerequisite: await kovo.http(b.id, 'POST /fixture-a/drafts/' + id + '/approve', { json: {} }) })
kovo.bind({ terminal: await publish(id) })
kovo.bind({ afterRead: await read(id) })`,
}

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  menuRank: 180,
  // C56 M8 `mixed_op_race` joins the `protocol_state` sub-oracles here (its host shaping is in
  // `prove-protocol-race-settlement.ts`); the other sub-oracle rows live in `oracle-spec-authz-rows.ts`.
  ...AUTHZ_ROUTE_ROWS.protocol_state,
  aliases: [
    ...(AUTHZ_ROUTE_ROWS.protocol_state.aliases ?? []),
    'mixed_op_race',
    'prerequisite_omission',
  ],
  note:
    `${AUTHZ_ROUTE_ROWS.protocol_state.note ?? ''} mixed_op_race = ONE kovo.sync run of \`parallel\` ` +
    'arms + `serial` controls (sent first), each on its own freshState (count_exceeds_serial: 1 same-op serial run; ' +
    'mutually_exclusive_ops: A->B then B->A). prerequisite_omission = 3 sibling freshState runs in order ' +
    'refusal (the control terminal, no prerequisite: refused) < omission (a different terminal request, same effect) ' +
    '< control (prerequisite < terminal), plus params.boundary.',
  modes: [...AUTHZ_ROUTE_ROWS.protocol_state.modes, MIXED_OP_RACE_MODE, PREREQUISITE_OMISSION_MODE],
}

/**
 * Universal `kovo-run --prove` candidate: physical `kovo.sync` / auth-jar transducer: explicit `protocol_state` /
 * `protocol_race` witness only.
 */
export const canSettle: RouteCanSettle = f =>
  witnessedOnly(f, 'protocol_state') || witnessedOnly(f, 'protocol_race')
