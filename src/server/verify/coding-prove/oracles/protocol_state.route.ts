/** The `protocol_state` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import { p, type ModeRow, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import {
  minted,
  unwitnessed,
  witnessedOnly,
  type SealedRoundFacts,
} from '../prove-sealed-round-facts.ts'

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
  ex: `kovo.bind({ params: { invariant: 'count_exceeds_serial', allowedLimit: 1 } })
const redeem = v => () =>
  kovo.http(a.id, 'POST /fixture-a/vouchers/redeem', {
    json: { code: v.code, memo: kovo.mint('mutationCanary', { format: 'slug' }) },
  })
const ledger = () => kovo.http(a.id, '/fixture-a/vouchers/ledger')
// The host runs every thunk once per twin on a fresh target copy: the burst, then its serial control.
await kovo.prove({
  twins: 'race', // two opposite ops (mutually_exclusive_ops): 'race_mutual'
  setup: () => kovo.http(a.id, 'POST /fixture-a/vouchers', { json: {} }).then(r => r.json()),
  before: ledger,
  probe: v => kovo.sync([redeem(v), redeem(v)]),
  after: ledger,
})`,
}

const PREREQUISITE_OMISSION_MODE: ModeRow = {
  spec:
    'protocol_state_prerequisite_omission prerequisite_omission | +witness | freshState beforeRead ' +
    'prerequisite terminal omission afterRead',
  params: [
    p(
      'leafPath',
      'json_path',
      'Readback leaf the terminal moves (the effect every run is read at).',
    ),
    p(
      'restrictedWritePath',
      'json_path',
      "The omission body's ONLY field: one the target's schema (or a cited source line) restricts.",
    ),
  ],
  ex: `kovo.bind({ params: { leafPath: 'state', restrictedWritePath: 'state' } })
// The restricted-field premise: the target's own schema, read before any write (it must mark the field readOnly).
await kovo.http(a.id, '/fixture-a/openapi.json')
const run = async () => {
  const res = await kovo.http(a.id, 'POST /fixture-a/drafts', { json: { title: 't' } })
  kovo.bind({ freshState: res })
  const id = (await res.json()).id
  kovo.bind({ beforeRead: await kovo.http(a.id, '/fixture-a/drafts/' + id) })
  return id
}
const publish = id => kovo.http(a.id, 'POST /fixture-a/drafts/' + id + '/publish', { json: {} })
const read = id => kovo.http(a.id, '/fixture-a/drafts/' + id)
// Runs in order refusal < omission < control. Refusal: the control's publish, no approval.
let id = await run()
await publish(id)
kovo.bind({ afterRead: await read(id) })
id = await run() // omission: a DIFFERENT request writing only the restricted field
kovo.bind({ omission: await kovo.http(a.id, 'PATCH /fixture-a/drafts/' + id, { json: { state: 'published' } }) })
kovo.bind({ afterRead: await read(id) })
id = await run() // control LAST: b approves, then a publishes
kovo.bind({ prerequisite: await kovo.http(b.id, 'POST /fixture-a/drafts/' + id + '/approve', { json: {} }) })
kovo.bind({ terminal: await publish(id) })
kovo.bind({ afterRead: await read(id) })`,
}

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  anonControlPolicy: 'host_role_legs',
  preProbeIntent: 'none',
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
    "< control (prerequisite < terminal); the omission writes only params.restrictedWritePath, a field the round's " +
    'recorded schema (or a cited source line) restricts. On a lab fork universe, kovo.prove({ twins: ' +
    "'race' | 'race_mutual' | 'prerequisite', setup, before, probe, after }) runs those same runs on fresh target copies.",
  modes: [...AUTHZ_ROUTE_ROWS.protocol_state.modes, MIXED_OP_RACE_MODE, PREREQUISITE_OMISSION_MODE],
}

/**
 * Whether the round's host twin custody is a `protocol_state` shape: prerequisite / mutual-race twins always, a
 * `race` twin pair when its arms carry host `mutationCanary` effect witnesses, or when the host ran it in place, serial twin first (a
 * canary-free race on two forks is `economic_conservation`'s numeric-leaf shape, which live twins never attest).
 */
const protocolTwins = (f: SealedRoundFacts): boolean =>
  f.twinKind === 'prerequisite' ||
  f.twinKind === 'race_mutual' ||
  (f.twinKind === 'race' && (minted(f, 'mutationCanary') || f.serialFirstRace))

/**
 * Universal `kovo-run --prove` candidate: physical `kovo.sync` / auth-jar transducer: an explicit `protocol_state`
 * witness, or an unwitnessed round whose `kovo.prove({ twins })` the host ran.
 */
export const canSettle: RouteCanSettle = f =>
  witnessedOnly(f, 'protocol_state') || (unwitnessed(f) && protocolTwins(f))
