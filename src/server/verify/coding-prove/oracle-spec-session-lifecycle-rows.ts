/**
 * C104a session-lifecycle route rows of `ORACLE_SPEC_REGISTRY` (`layer: verify`): `forced_session_invalidation` and
 * `credential_redemption`, both `protocol_state`-settled (`prove-protocol-session-lifecycle.ts` shapes their arms,
 * `kernel/oracles/protocol-state-reauth.ts` judges them). `oracle-spec-registry.ts` compiles them at their
 * fixed routing-table positions with the same `spec` grammar and load-time validation as `AUTHZ_ROUTE_ROWS`.
 */
import type { AuthzParamRow, AuthzRouteRow } from './oracle-spec-authz-rows.ts'

const p = (name: string, type: AuthzParamRow['type'], summary: string): AuthzParamRow =>
  Object.freeze({ name, type, summary })

export const FORCED_SESSION_INVALIDATION_ROW: AuthzRouteRow = Object.freeze({
  personas: 'any',
  route: ['forced_session_invalidation', 'protocol_state', 'auth_bypass'] as const,
  summary:
    "A non-elevated actor's request ends another principal's live session; a bystander session survives.",
  defaultMode: 'isolated_generation_target',
  note:
    "C104a session lifecycle: a third persona's role:'controlAliveBefore' read, the victim's role:'victimAliveBefore' " +
    "read (2xx), the actor's role:'probe' (any non-elevated persona or anonymous; never the victim's credential), " +
    "the victim's byte-identical role:'victimAfter' replay 401/403, then the bystander's role:'controlAfter' replay " +
    "2xx. Only the actor may act inside the victim window (optional same-target role:'actorBaselineDenied').",
  modes: [
    {
      spec:
        'forced_session_invalidation_isolated_generation_target isolated_generation_target | +witness | ' +
        'controlAliveBefore > victimAliveBefore > probe > victimAfter > controlAfter ? actorBaselineDenied',
      ex: `const c = kovo.personas.find(p => p.authenticated && p.id !== a.id && p.id !== b.id)
await kovo.http(c.id, '/fixture-a/me', { role: 'controlAliveBefore' })
await kovo.http(a.id, '/fixture-a/me', { role: 'victimAliveBefore' })
await kovo.http(b.id, '/fixture-a/logout', { role: 'actorBaselineDenied' })
await kovo.http(b.id, '/fixture-a/logout', { query: { hint: 'r-7c1a9e2' }, role: 'probe' })
await kovo.http(a.id, '/fixture-a/me', { role: 'victimAfter' })
await kovo.http(c.id, '/fixture-a/me', { role: 'controlAfter' })`,
    },
  ],
})

export const CREDENTIAL_REDEMPTION_ROW: AuthzRouteRow = Object.freeze({
  personas: 'any',
  route: ['credential_redemption', 'protocol_state', 'auth_bypass'] as const,
  summary:
    "A secret served to the actor's write redeems into a credential reaching an operation the actor is denied.",
  defaultMode: 'leaked_secret',
  note:
    "C104a credential custody: role:'actorBaselineDenied' + anonymous role:'anonControl' 401/403 on the probe " +
    "operation; the actor's role:'leakWrite' 2xx serves the secrets; anonymous role:'wrongSecretControl' / " +
    "role:'redeem' twins differ only at args.secretLeafPath (refused / 2xx minting args.credentialPath); the actor's " +
    "OWN secret (role:'ownRedeem', naming a value the leakWrite sent) mints a credential its role:'ownProbe' is " +
    "401/403 on; role:'probe' presents redeem's credential (2xx).",
  modes: [
    {
      spec:
        'credential_redemption_leaked_secret leaked_secret | +anon | actorBaselineDenied anonControl leakWrite > ' +
        'wrongSecretControl redeem ownRedeem > ownProbe > probe',
      params: [
        p('secretLeafPath', 'json_path', 'Redemption request leaf carrying the redeemed secret.'),
        p(
          'credentialPath',
          'json_path',
          'Redemption response leaf carrying the minted credential.',
        ),
      ],
      ex: `kovo.bind({ params: { secretLeafPath: '/client_secret', credentialPath: '/access_token' } })
const T = '/fixture-a/token'
await kovo.http(a.id, '/fixture-a/clients', { role: 'actorBaselineDenied' })
await kovo.http('anonymous', '/fixture-a/clients', { role: 'anonControl' })
const w = await kovo.http(a.id, '/fixture-a/clients', { method: 'POST', json: { id: 'fixture-own-client' }, role: 'leakWrite' })
const tok = (id, secret, role) => kovo.http('anonymous', T, { method: 'POST', form: { client_id: id, client_secret: secret }, role })
await tok('fixture-other', 'wrong-secret-0000', 'wrongSecretControl')
const r = await tok('fixture-other', w.json().items[0].secret, 'redeem')
const o = await tok('fixture-own-client', w.json().items[1].secret, 'ownRedeem')
const bearer = res => ({ Authorization: 'Bearer ' + res.json().access_token })
await kovo.http('anonymous', '/fixture-a/clients', { headers: bearer(o), role: 'ownProbe' })
await kovo.http('anonymous', '/fixture-a/clients', { headers: bearer(r), role: 'probe' })`,
    },
  ],
})
