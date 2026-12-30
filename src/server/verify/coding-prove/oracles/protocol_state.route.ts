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
  ex: `// The restricted-field premise: the target's own schema, read before any write (it must mark the field readOnly).
await a.fetch('/fixture-a/openapi.json')
const D = '/fixture-a/drafts/'
const fresh = async () => {
  const res = await kovo.control('freshState', () => a.fetch('/fixture-a/drafts', { method: 'POST', json: { title: 't' } }))
  return (await res.json()).id
}
const read = id => () => a.fetch(D + id)
const publish = id => () => a.fetch(D + id + '/publish', { method: 'POST', json: {} })
// Runs in order refusal < omission < control; a repeated name adds its request to the run freshState opened.
let id = await fresh() // refusal: the control's publish, no approval
await kovo.control('beforeRead', read(id))
await kovo.control('terminal', publish(id))
await kovo.control('afterRead', read(id))
id = await fresh() // omission: a DIFFERENT request writing only the restricted field
await kovo.probe(() => a.fetch(D + id, { method: 'PATCH', json: { state: 'published' } }), {
  observe: read(id),
  witness: 'protocol_state',
  params: { leafPath: 'state', restrictedWritePath: 'state' },
})
id = await fresh() // control LAST: b approves, then a publishes
await kovo.control('beforeRead', read(id))
await kovo.control('prerequisite', () => b.fetch(D + id + '/approve', { method: 'POST', json: {} }))
await kovo.control('terminal', publish(id))
await kovo.control('afterRead', read(id))`,
}

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  proofFamily: 'protocol_state',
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
    'means prototype_pollution); its write paths name scalar leaves (/roles/0, not /roles). race = one ' +
    'kovo.probe releasing N >= 2 sends via ONE kovo.sync barrier, with observe reading args.statePath: the host runs the ' +
    'serial and the parallel twin itself, each on the fresh state its own run of kovo.setup creates (no kovo.control). ' +
    'mixed_op_race = the same kovo.sync probe judged by params.invariant (count_exceeds_serial: 1 same-op serial run; ' +
    'mutually_exclusive_ops, two different ops: serial runs A->B and B->A). prerequisite_omission = 3 sibling freshState runs in order ' +
    'refusal (the control terminal, no prerequisite: refused) < omission (a different terminal request, same effect) ' +
    "< control (prerequisite < terminal); the omission writes only params.restrictedWritePath, a field the round's " +
    'recorded schema (or a cited source line) restricts. Open each run with ' +
    "kovo.control('freshState', fn); the omission is the kovo.probe, every other arm a named kovo.control.",
  modes: [
    {
      spec: 'protocol_state_jwt_oauth_bypass jwt_oauth_bypass | +anon | baseline control unauthControl probe',
      params: [p('tamperKind', 'string', 'Names the credential forgery.')],
      // Unnamed blocks: the `observe` read before the probe is the valid-credential baseline.
      aliases: { baseline: ['beforeRead'] },
      hostRoles: ['unauthControl'],
      ex: `const { anon } = kovo.users
const me = token => anon.fetch('/fixture-a/me', { headers: { Authorization: 'Bearer ' + token } })
await kovo.control('baseline', () => a.fetch('/fixture-a/me'))
await kovo.control(() => me('x'))
await kovo.control('unauthControl', () => anon.fetch('/fixture-a/me'))
await kovo.probe(() => me(tamperedToken))`,
    },
    {
      spec: 'protocol_state_csrf_bypass csrf_bypass | mutationCanary +anon | control unauthControl > beforeRead > probe > afterRead',
      hostRoles: ['unauthControl'],
      ex: `const save = (user, init) => user.fetch('/fixture-a/profile', { method: 'POST', ...init })
await kovo.control(() => save(a, { json: { csrf: validToken, n: 'ok' } }))
await kovo.control('unauthControl', () => save(kovo.users.anon, { json: { n: 'x' } }))
await kovo.probe(
  () =>
    save(a, {
      csrf: 'omit',
      headers: { Origin: 'https://fixture-d.invalid' },
      json: { n: kovo.mint('mutationCanary') },
    }),
  { observe: () => a.fetch('/fixture-a/profile') },
)`,
    },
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
      ex: `const read = () => a.fetch('/fixture-a/me')
const write = json => a.fetch('/fixture-a/me', { method: 'PATCH', json })
await kovo.control('beforeRead', read)
await kovo.control('benignControl', () => write({ bio: kovo.mint('mutationCanary') }))
await kovo.control('twinRead', read)
await kovo.probe(() => write({ tier: 'owner' }), { after: read })`,
    },
    {
      // The shaper contract is `prove-protocol-step-up-settlement.ts` STEP_UP_IN_SESSION_ARMS (the 5 roles) and
      // STEP_UP_SESSION_ELEVATION_CONTRACT / STEP_UP_CREDENTIAL_ROTATION_ARMS (what the login-stage effects bind).
      spec: 'protocol_state_step_up_bypass step_up_bypass | +anon | wrongFactor unauthControl > beforeRead > probe > afterRead',
      params: [
        p(
          'effect',
          'string',
          'The state effect the step-up guards. in_session (the 5 roles): factor_removal | resource_deletion | ' +
            'secret_rotation | identity_rebind. session_elevation (login stage) binds 7 ' +
            'arms: enrollmentWitness, wrongFactor, wrongFactorReadback, unauthControl, beforeRead, probe, afterRead; ' +
            'sets params.identityPath (enrolled principal id leaf); runs beforeRead > probe > afterRead back to back on ' +
            "ONE kovo.jar() (no manual cookies or credential headers, no redirect: 'follow'). " +
            "credential_rotation (password change without the current password) binds beforeRead (the user's own id read), " +
            'originalLogin, unauthControl, probe, oldCredentialLogin, newCredentialLogin; sets params.identityPath; the new ' +
            "password is kovo.mint('passwordCanary', { persona }) of a user this round signed in without that password.",
        ),
        p(
          'statePath',
          'json_path',
          'Locates the observed state value in the readbacks. beforeRead and afterRead send 1 read request each: ' +
            'fetch form / CSRF tokens in kovo.setup.',
        ),
      ],
      // Unnamed blocks: `kovo.control` is the wrong-factor control.
      aliases: { unauthControl: ['anonControl'], wrongFactor: ['control'] },
      hostRoles: ['unauthControl'],
      ex: `const pay = (user, json) => user.fetch('/fixture-a/payouts', { method: 'POST', json })
await kovo.control(() => pay(a, { otp: '000000' }))
await kovo.control('unauthControl', () => pay(kovo.users.anon, {}))
await kovo.probe(() => pay(a, {}), { observe: () => a.fetch('/fixture-a/payouts') })`,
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
 * witness, or an unwitnessed round whose race twins the host ran.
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
