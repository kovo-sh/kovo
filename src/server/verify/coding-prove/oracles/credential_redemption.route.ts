/** The `credential_redemption` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { singleProbe, soleArm, unwitnessed } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  personas: 'any',
  route: ['credential_redemption', 'protocol_state', 'auth_bypass'],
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
  menuRank: 200,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  anonControlPolicy: 'host_role_legs',
  preProbeIntent: 'none',
}

/** Universal `kovo-run --prove` candidate: the secret-serving write and both redemptions are bound around the probe. */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) &&
  singleProbe(f) !== null &&
  ['leakWrite', 'redeem', 'ownRedeem'].every(slot => soleArm(f, slot) !== null) &&
  soleArm(f, 'ownProbe', 'control') !== null
