/** The `anti_abuse_parity` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'

export const spec: RouteRow = {
  isolation: { kind: 'quiet_window', hold: 'exclusive_burst' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 150,
  personas: 'any',
  route: ['anti_abuse_parity', 'missing_authentication', 'auth_bypass'],
  summary: 'Distinct invalid guesses meet no lockout or throttle; a valid login then succeeds.',
  modes: [
    {
      spec: 'anti_abuse_credential_burst credential_burst | +witness | invalidGuess > validControl ? tokenReadback',
      ex: `const creds = password => ({ json: { email: 'a@fixture-a.test', password } })
for (let i = 0; i < 15; i++)
  kovo.bind({ invalidGuess: await kovo.http('anonymous', 'POST /fixture-a/login', creds('wrong-' + i)) })
kovo.bind({ validControl: await kovo.http('anonymous', 'POST /fixture-a/login', creds('fixture-a-seed-pass')) })`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: Never a universal candidate: its burst parity params are explicit
 * (`--prove anti_abuse_parity`).
 */
export const canSettle: RouteCanSettle = () => false
