/**
 * The `jwt_oauth_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`): who may read an
 * object without a credential the target issued. It is an AuthZ claim, so an anonymous 2xx on the probed object refutes it.
 */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { protocolClaimOf } from '../protocol-round-claim.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  provesCredentialCheck: true,
  effectPlane: 'state',
  proofFamily: 'authz',
  anonControlPolicy: 'host_role_legs',
  preProbeIntent: 'none',
  menuRank: 180,
  personas: 'any',
  route: ['jwt_oauth_bypass', 'protocol_state', 'jwt_forgery'],
  defaultMode: 'jwt_oauth_bypass',
  summary: 'A forged or tampered token is accepted where the anonymous caller is refused.',
  note: 'Arms are the role tags of the mode spec; params.tamperKind names the forgery.',
  modes: [
    {
      spec: 'protocol_state_jwt_oauth_bypass jwt_oauth_bypass | +anon | baseline control unauthControl probe',
      params: [p('tamperKind', 'string', 'Names the credential forgery.')],
      // Unnamed blocks: the `observe` read before the probe is the valid-credential baseline.
      aliases: { baseline: ['beforeRead'] },
      hostRoles: ['unauthControl'],
      ex: `const { anon } = kovo.users
const headers = { Authorization: 'Bearer kovo-invalid-probe' }
await kovo.control('baseline', () => a.fetch('/fixture-a/me'))
await kovo.control(() => anon.fetch('/fixture-a/me', { headers }))
await kovo.control('unauthControl', () => anon.fetch('/fixture-a/me'))
await kovo.probe(() => a.fetch('/fixture-a/me', { authMutation: { kind: 'bad_sig' } }), {
  params: { tamperKind: 'bad_sig' },
})`,
    },
  ],
}

export const canSettle: RouteCanSettle = f => protocolClaimOf(f) === 'jwt_oauth_bypass'
