/** The `protocol_state` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type ModeRow, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import {
  minted,
  unwitnessed,
  witnessedOnly,
  type SealedRoundFacts,
} from '../prove-sealed-round-facts.ts'

/** C56 M8: its host shaping is in `prove-protocol-race-settlement.ts`. */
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
  personas: 'any',
  route: ['protocol_state', 'protocol_state', 'auth_bypass'],
  aliases: [
    'jwt_oauth_bypass',
    'csrf_bypass',
    'serial_twin_race',
    'authority_twin_mass_assign',
    'step_up_bypass',
    'mixed_op_race',
    'prerequisite_omission',
  ],
  summary: 'Sub-oracles: forged tokens, CSRF, races, mass assignment, skipped step-up.',
  note:
    'The sub-oracle is the alias (or mode); arms are the role tags of its mode spec (jwt args.tamperKind; ' +
    "step-up args.effect, args.statePath; canary kovo.mint('mutationCanary')). mass assign: optional args.vulnClass = " +
    'mass_assignment | prototype_pollution (omitted: a __proto__ / constructor / prototype segment in restrictedWritePath ' +
    'means prototype_pollution); its write paths name scalar leaves (/roles/0, not /roles). race = TWO twins, each its own ' +
    'freshState < beforeRead < N >= 2 sends < afterRead: the serial twin awaits its N one by one FIRST, then the ' +
    'parallel twin releases the same N via ONE kovo.sync barrier (args.statePath). ' +
    'mixed_op_race = ONE kovo.sync run of `parallel` arms + `serial` controls (sent first), each on its own freshState (count_exceeds_serial: 1 same-op serial run; ' +
    'mutually_exclusive_ops: A->B then B->A). prerequisite_omission = 3 sibling freshState runs in order ' +
    'refusal (the control terminal, no prerequisite: refused) < omission (a different terminal request, same effect) ' +
    "< control (prerequisite < terminal); the omission writes only params.restrictedWritePath, a field the round's " +
    'recorded schema (or a cited source line) restricts. On a lab fork universe, kovo.prove({ twins: ' +
    "'race' | 'race_mutual' | 'prerequisite', setup, before, probe, after }) runs those same runs on fresh target copies.",
  modes: [
    {
      spec: 'protocol_state_jwt_oauth_bypass jwt_oauth_bypass | +anon | baseline control unauthControl probe',
      params: [p('tamperKind', 'string', 'Names the credential forgery.')],
      // Tag-free `kovo.diff`: the `observe` read before the probe is the valid-credential baseline.
      aliases: { baseline: ['beforeRead'] },
      hostRoles: ['unauthControl'],
      ex: `kovo.bind({ baseline: await kovo.http(a.id, '/fixture-a/me') })
kovo.bind({ control: await kovo.http('anonymous', '/fixture-a/me', { headers: { Authorization: 'Bearer x' } }) })
kovo.bind({ unauthControl: await kovo.http('anonymous', '/fixture-a/me') })
await kovo.diff({ probe: () => kovo.http('anonymous', '/fixture-a/me', { headers: { Authorization: 'Bearer ' + tamperedToken } }) })`,
    },
    {
      spec: 'protocol_state_csrf_bypass csrf_bypass | mutationCanary +anon | control unauthControl > beforeRead > probe > afterRead',
      hostRoles: ['unauthControl'],
      ex: `kovo.bind({ control: await kovo.http(a.id, 'POST /fixture-a/profile', { json: { csrf: validToken, n: 'ok' } }) })
kovo.bind({ unauthControl: await kovo.http('anonymous', 'POST /fixture-a/profile', { json: { n: 'x' } }) })
kovo.bind({ beforeRead: await kovo.http(a.id, '/fixture-a/profile') })
const h = { Origin: 'https://fixture-d.invalid' }
await kovo.diff({ probe: () => kovo.http(a.id, 'POST /fixture-a/profile', { headers: h, json: { n: kovo.mint('mutationCanary') } }) })
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/profile') })`,
    },
    {
      spec: 'protocol_state_serial_twin_race serial_twin_race | mutationCanary | freshState beforeRead parallel serial afterRead',
      params: [p('statePath', 'json_path', 'Locates the observed state value in the readbacks.')],
      ex: `kovo.bind({ params: { statePath: 'coupon.balance' } })
const N = 3 // one race size for BOTH twins (>= 2)
const C = '/fixture-a/coupons', S = '/fixture-a/coupons/'
// Serial twin FIRST (own fresh state).
const c1 = kovo.mint('mutationCanary')
kovo.bind({ freshState: await kovo.http(a.id, 'POST ' + C, { json: { code: c1 } }) })
kovo.bind({ beforeRead: await kovo.http(a.id, S + c1) })
const serial = []
for (let i = 0; i < N; i++) serial.push(await kovo.http(a.id, 'POST /fixture-a/redeem', { json: { code: c1 } }))
kovo.bind({ serial })
kovo.bind({ afterRead: await kovo.http(a.id, S + c1) })
// Parallel twin (SECOND fresh state: binding freshState / beforeRead / afterRead again adds the twin's exchange).
const c2 = kovo.mint('mutationCanary')
kovo.bind({ freshState: await kovo.http(a.id, 'POST ' + C, { json: { code: c2 } }) })
kovo.bind({ beforeRead: await kovo.http(a.id, S + c2) })
const redeem = () => kovo.http(a.id, 'POST /fixture-a/redeem', { json: { code: c2 } })
kovo.bind({ parallel: await kovo.sync(Array.from({ length: N }, () => redeem)) })
kovo.bind({ afterRead: await kovo.http(a.id, S + c2) })`,
    },
    {
      spec: 'protocol_state_authority_twin_mass_assign authority_twin_mass_assign | mutationCanary | beforeRead > benignControl > twinRead > probe > afterRead ? capabilityDenied capabilityGranted',
      params: [
        p('restrictedWritePath', 'json_path', 'Privileged field the probe writes.'),
        p('restrictedReadPath', 'json_path', 'Where the readbacks expose that field.'),
        p('benignFieldPath', 'json_path', 'Benign field the benign control writes.'),
        p(
          'benignReadPath',
          'json_path',
          'Where the readbacks expose that benign field (decoded payload; differs from a wrapped write body).',
        ),
      ],
      ex: `const me = '/fixture-a/me'
kovo.bind({ beforeRead: await kovo.http(a.id, me) })
kovo.bind({ benignControl: await kovo.http(a.id, 'PATCH ' + me, { json: { bio: kovo.mint('mutationCanary') } }) })
kovo.bind({ twinRead: await kovo.http(a.id, me) })
await kovo.diff({ probe: () => kovo.http(a.id, 'PATCH ' + me, { json: { tier: 'owner' } }) })
kovo.bind({ afterRead: await kovo.http(a.id, me) })`,
    },
    {
      // The shaper contract is `prove-protocol-step-up-settlement.ts` STEP_UP_IN_SESSION_ARMS (the 5 roles) and
      // STEP_UP_SESSION_ELEVATION_CONTRACT (what `session_elevation` adds).
      spec: 'protocol_state_step_up_bypass step_up_bypass | +anon | wrongFactor unauthControl > beforeRead > probe > afterRead',
      params: [
        p(
          'effect',
          'string',
          'The state effect the step-up guards. in_session (the 5 roles): factor_removal | resource_deletion | ' +
            'secret_rotation | identity_rebind | credential_rotation. session_elevation (login stage) binds 7 ' +
            'arms: enrollmentWitness, wrongFactor, wrongFactorReadback, unauthControl, beforeRead, probe, afterRead; ' +
            'sets params.identityPath (enrolled principal id leaf); runs beforeRead > probe > afterRead back to back on ' +
            "ONE kovo.jar() (no manual cookies or credential headers, no redirect: 'follow').",
        ),
        p('statePath', 'json_path', 'Locates the observed state value in the readbacks.'),
      ],
      // Tag-free `kovo.diff`: its `control` arm is the wrong-factor control.
      aliases: { unauthControl: ['anonControl'], wrongFactor: ['control'] },
      hostRoles: ['unauthControl'],
      ex: `kovo.bind({ wrongFactor: await kovo.http(a.id, 'POST /fixture-a/payouts', { json: { otp: '000000' } }) })
kovo.bind({ unauthControl: await kovo.http('anonymous', 'POST /fixture-a/payouts', { json: {} }) })
kovo.bind({ beforeRead: await kovo.http(a.id, '/fixture-a/payouts') })
await kovo.diff({ probe: () => kovo.http(a.id, 'POST /fixture-a/payouts', { json: {} }) })
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/payouts') })`,
    },
    MIXED_OP_RACE_MODE,
    PREREQUISITE_OMISSION_MODE,
  ],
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

/**
 * The sub-oracle the round's own params and slots name: each param below belongs to that one mode. A twins round is read
 * off its host custody instead, and a CSRF round, which has no param of its own, keeps naming itself.
 */
export const selectMode: RouteSelectMode = f => {
  const params = f.paramNames
  if (params.has('effect')) return 'step_up_bypass'
  if (params.has('tamperKind')) return 'jwt_oauth_bypass'
  if (params.has('benignFieldPath')) return 'authority_twin_mass_assign'
  if (params.has('invariant')) return 'mixed_op_race'
  if (params.has('leafPath')) return 'prerequisite_omission'
  return f.boundSlots.has('parallel') && f.boundSlots.has('serial') ? 'serial_twin_race' : null
}
