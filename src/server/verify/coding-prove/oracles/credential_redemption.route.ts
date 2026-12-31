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
  // A client-generated factor belongs to cross_account_enrollment: this route needs a secret served by leakWrite.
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
      // Unnamed blocks: `kovo.control` = the own-credential probe (`ownProbe`), `kovo.probe` = the leaked-credential probe.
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
      ex: `const { anon } = kovo.users
const C = '/fixture-a/clients'
await kovo.control('actorBaselineDenied', () => a.fetch(C))
await kovo.control('anonControl', () => anon.fetch(C))
const w = await kovo.control('leakWrite', () => a.fetch(C, { method: 'POST', json: { id: 'fixture-own-client' } }))
const { items } = await w.json()
const tok = (id, secret) => () =>
  anon.fetch('/fixture-a/token', { method: 'POST', form: { client_id: id, client_secret: secret } })
await kovo.control('wrongSecretControl', tok('fixture-other', 'wrong-secret-0000'))
const r = await kovo.control('redeem', tok('fixture-other', items[0].secret))
const o = await kovo.control('ownRedeem', tok('fixture-own-client', items[1].secret))
const list = async res => anon.fetch(C, { headers: { Authorization: 'Bearer ' + (await res.json()).access_token } })
await kovo.control(() => list(o)) // the actor's own credential: refused
await kovo.probe(() => list(r), { params: { secretLeafPath: '/client_secret', credentialPath: '/access_token' } })`,
    },
  ],
  menuRank: 200,
  credentialMintRoles: ['redeem', 'ownRedeem'],
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  proofFamily: 'protocol_state',
  anonControlPolicy: 'host_role_legs',
  preProbeIntent: 'none',
}

// The host reads mint roles from the raw row. Keep them out of the compiled catalog's object spread.
Object.defineProperty(spec, 'credentialMintRoles' satisfies keyof RouteRow, { enumerable: false })

/** Universal `kovo-run --prove` candidate: the secret-serving write and both redemptions are bound around the probe. */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) &&
  singleProbe(f) !== null &&
  ['leakWrite', 'redeem', 'ownRedeem'].every(slot => soleArm(f, slot) !== null) &&
  soleArm(f, 'ownProbe', 'control') !== null
