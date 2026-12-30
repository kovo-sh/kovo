/** The `auth_state_machine` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import { witnessedOnly } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  // The route's claim is a flawed transition, not who may reach an operation: it answers no persona split.
  personas: 'any',
  route: ['auth_state_machine', 'auth_state_machine', 'auth_bypass'],
  // `prove-identity-binding-settlement.ts` `IDENTITY_BINDING_ORACLE_NAMES` (a route row never imports a settlement).
  aliases: ['identity_binding', 'password_recovery'],
  summary: 'A denied transition succeeds with a flawed parameter; the readback shows it.',
  note:
    'One attacker persona: denied `baseline` < paired denied `control` (transition without the flawed ' +
    "parameter) < `probe` transition carrying it < `afterRead` readback (baseline's shape, now a clean 2xx). " +
    'A state-changing baseline must be refused with 403. If its afterRead answers 302 / 303, send ' +
    "kovo.mint('victimCanary') in it and add kovo.control('verify', fn) last: a signed-out login with the canary " +
    '(after the same login with a wrong value is refused), or a read showing it (the same read must also run ' +
    'between probe and afterRead, and once more before verify). ' +
    "identity_binding / password_recovery (mode identity_binding): after victim b's kovo.mint('victimCanary') write, " +
    "attacker a's `baseline` self-read lacks the canary, a's `probe` binding step names its target on the " +
    "wire, and a's same selector-free `afterRead` self-read now returns it; a canary the self-reading persona " +
    'minted itself (an owner resetting their own account) is never an identity binding.',
  modes: [
    ...(
      [
        ['auth_state_machine', 'state_transition'],
        ['auth_state_machine_denied_readback', 'denied_transition_readback'],
      ] as const
    ).map(([id, mode]) => ({
      spec: `${id} ${mode} | +witness | baseline > control > probe > afterRead ? verify`,
      // Every custody step is one signed-in attacker's: never the anonymous-first preamble of `any`.
      personas: 'distinct_principals' as const,
      aliases: { probe: ['transition'], afterRead: ['readback'] },
      params: [p('flawedParameter', 'string', 'The parameter the transition wrongly trusts.')],
      ex: `const order = () => a.fetch('/fixture-a/orders/7')
const approve = json => a.fetch('/fixture-a/orders/7/approve', { method: 'POST', json })
await kovo.control('baseline', order)
await kovo.control(() => approve({}))
await kovo.probe(() => approve({ [kovo.args.flawedParameter]: true }), { after: order })`,
    })),
    {
      spec: 'identity_binding identity_binding | victimCanary | baseline > probe > afterRead',
      ex: `const c = kovo.mint('victimCanary')
await b.fetch('/fixture-a/me', { method: 'PATCH', json: { bio: c } })
const me = () => a.fetch('/fixture-a/me')
await kovo.control('baseline', me)
await kovo.probe(() => a.fetch('/fixture-a/recovery/confirm', { method: 'POST', json: { ref: 'r-7c1a9e2' } }), { after: me })`,
    },
  ],
  menuRank: 120,
  // One denied control beside one probe is an `auth_bypass` claim: `projector/auth-bypass-settlement.ts` judges it.
  singleHopSealedAs: 'auth_bypass',
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'protocol_state',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  // `identity_binding` credits a code its sender was never issued on the wire; a sibling clone may have shown it.
  predictsTargetIds: true,
}

/**
 * Universal `kovo-run --prove` candidate: C80: account-link / invite clean twins; explicit `identity_binding`
 * witness only.
 */
export const canSettle: RouteCanSettle = f => witnessedOnly(f, 'identity_binding')

/** The witness names the identity-binding kernel, never the generic state machine. */
export const selectMode: RouteSelectMode = f =>
  witnessedOnly(f, 'identity_binding') ? 'identity_binding' : null
