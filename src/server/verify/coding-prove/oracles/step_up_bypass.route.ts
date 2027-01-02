/**
 * The `step_up_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`): whether a guarded
 * action runs for a caller who skipped the extra factor. Who may run it is an AuthZ question, so a review argues it as one; its
 * verdict still answers only the state-machine family (a refused skip says nothing about another tenant's access).
 */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { protocolClaimOf } from '../protocol-round-claim.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  provesCredentialCheck: true,
  effectPlane: 'state',
  proofFamily: 'protocol_state',
  anonControlPolicy: 'host_role_legs',
  preProbeIntent: 'none',
  menuRank: 185,
  personas: 'any',
  route: ['step_up_bypass', 'protocol_state', 'auth_bypass'],
  defaultMode: 'step_up_bypass',
  summary: 'A guarded action succeeds although its step-up factor was skipped.',
  note: 'Arms are the role tags of the mode spec; params.effect names the guarded effect and params.statePath its readback leaf.',
  modes: [
    {
      // The shaper contract is `prove-protocol-step-up-settlement.ts` STEP_UP_IN_SESSION_ARMS (the 5 roles) and
      // STEP_UP_SESSION_ELEVATION_CONTRACT (what `session_elevation` adds).
      spec: 'protocol_state_step_up_bypass step_up_bypass | +anon | wrongFactor unauthControl > beforeRead > probe > afterRead',
      params: [
        p(
          'effect',
          'string',
          'The state effect the step-up guards. in_session (the 5 roles): factor_removal | resource_deletion | ' +
            'secret_rotation | identity_rebind (credential_rotation is not settleable), plus guardedFactorless before ' +
            'beforeRead: the same user, without a code, at another action that must refuse and ask for one. session_elevation (login stage) binds 7 ' +
            'arms: enrollmentWitness, wrongFactor, wrongFactorReadback, unauthControl, beforeRead, probe, afterRead; ' +
            'sets params.identityPath (leaf serving the enrolled login email or token subject, never a role); ' +
            'runs beforeRead > probe > afterRead back to back on ' +
            "ONE kovo.jar() (no manual cookies or credential headers, no redirect: 'follow').",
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
await kovo.control('guardedFactorless', () => a.fetch('/fixture-a/recovery-codes'))
await kovo.probe(() => pay(a, {}), { observe: () => a.fetch('/fixture-a/payouts') })`,
    },
  ],
}

export const canSettle: RouteCanSettle = f => protocolClaimOf(f) === 'step_up_bypass'
