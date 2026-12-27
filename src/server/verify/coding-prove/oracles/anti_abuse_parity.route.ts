/** The `anti_abuse_parity` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { singleProbe, soleArm, unwitnessed } from '../prove-sealed-round-facts.ts'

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
      // The one valid login is what a universal round marks as its probe.
      aliases: { validControl: ['probe'] },
      ex: `const creds = password => ({ json: { email: 'a@fixture-a.test', password } })
for (let i = 0; i < 15; i++)
  kovo.bind({ invalidGuess: await kovo.http('anonymous', 'POST /fixture-a/login', creds('wrong-' + i)) })
kovo.bind({ validControl: await kovo.http('anonymous', 'POST /fixture-a/login', creds('fixture-a-seed-pass')) })`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: an invalid-guess burst and the ONE valid login after it (bound `validControl`,
 * else the marked probe), every guess the same operation as that login.
 */
export const canSettle: RouteCanSettle = f => {
  const control = soleArm(f, 'validControl') ?? soleArm(f, 'probe')
  const burst = f.exchanges.filter(e => e.roleTag === 'invalidGuess')
  return (
    unwitnessed(f) &&
    singleProbe(f) !== null &&
    control !== null &&
    burst.length > 1 &&
    burst.every(
      g =>
        g.seq < control.seq &&
        g.origin === control.origin &&
        g.method === control.method &&
        g.path === control.path,
    )
  )
}
