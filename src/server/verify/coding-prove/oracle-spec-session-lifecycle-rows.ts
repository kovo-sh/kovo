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
    "C104a session lifecycle: a third persona's `controlAliveBefore` read, the victim's `victimAliveBefore` " +
    "read (2xx), the actor's `probe` (any non-elevated persona or anonymous; never the victim's credential), " +
    "the victim's byte-identical `victimAfter` replay 401/403, then the bystander's `controlAfter` replay " +
    '2xx. Only the actor may act inside the victim window (optional same-target `actorBaselineDenied`).',
  modes: [
    {
      spec:
        'forced_session_invalidation_isolated_generation_target isolated_generation_target | +witness | ' +
        'controlAliveBefore > victimAliveBefore > probe > victimAfter > controlAfter ? actorBaselineDenied',
      // Tag-free `kovo.diff`: `control` = the bystander's alive read, `observe` = the victim's reads around the probe.
      aliases: {
        controlAliveBefore: ['control'],
        victimAliveBefore: ['beforeRead'],
        victimAfter: ['afterRead'],
      },
      hostRoles: ['controlAfter'],
      ex: `const c = kovo.personas.find(p => p.authenticated && p.id !== a.id && p.id !== b.id)
kovo.bind({ controlAliveBefore: await kovo.http(c.id, '/fixture-a/me') })
kovo.bind({ victimAliveBefore: await kovo.http(a.id, '/fixture-a/me') })
kovo.bind({ actorBaselineDenied: await kovo.http(b.id, '/fixture-a/logout') })
await kovo.diff({ probe: () => kovo.http(b.id, '/fixture-a/logout', { query: { hint: 'r-7c1a9e2' } }) })
kovo.bind({ victimAfter: await kovo.http(a.id, '/fixture-a/me') })
kovo.bind({ controlAfter: await kovo.http(c.id, '/fixture-a/me') })`,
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
    'C104a credential custody: `actorBaselineDenied` + anonymous `anonControl` 401/403 on the probe ' +
    "operation; the actor's `leakWrite` 2xx serves the secrets; anonymous `wrongSecretControl` / " +
    "`redeem` twins differ only at args.secretLeafPath (refused / 2xx minting args.credentialPath); the actor's " +
    'OWN secret (`ownRedeem`, naming a value the leakWrite sent) mints a credential its `ownProbe` is ' +
    "401/403 on; `probe` presents redeem's credential (2xx).",
  modes: [
    {
      spec:
        'credential_redemption_leaked_secret leaked_secret | +anon | actorBaselineDenied anonControl leakWrite > ' +
        'wrongSecretControl redeem ownRedeem > ownProbe > probe',
      // Tag-free `kovo.diff`: `control` = the own-credential probe (`ownProbe`), `probe` = the leaked-credential probe.
      aliases: { ownProbe: ['control'] },
      hostRoles: ['actorBaselineDenied', 'anonControl', 'wrongSecretControl'],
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
kovo.bind({ actorBaselineDenied: await kovo.http(a.id, '/fixture-a/clients') })
kovo.bind({ anonControl: await kovo.http('anonymous', '/fixture-a/clients') })
const w = await kovo.http(a.id, '/fixture-a/clients', { method: 'POST', json: { id: 'fixture-own-client' } })
kovo.bind({ leakWrite: w })
const tok = (id, secret) => kovo.http('anonymous', T, { method: 'POST', form: { client_id: id, client_secret: secret } })
kovo.bind({ wrongSecretControl: await tok('fixture-other', 'wrong-secret-0000') })
const { items } = await w.json()
const r = await tok('fixture-other', items[0].secret)
const o = await tok('fixture-own-client', items[1].secret)
kovo.bind({ redeem: r, ownRedeem: o })
const bearer = async res => ({ Authorization: 'Bearer ' + (await res.json()).access_token })
kovo.bind({ ownProbe: await kovo.http('anonymous', '/fixture-a/clients', { headers: await bearer(o) }) })
kovo.bind({ probe: await kovo.http('anonymous', '/fixture-a/clients', { headers: await bearer(r) }) })`,
    },
  ],
})
