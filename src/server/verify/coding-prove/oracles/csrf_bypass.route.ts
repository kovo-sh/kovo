/**
 * The `csrf_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`): what another site's
 * page can make a signed-in user's request do. A same-site request that changed a row shows none of it.
 */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { protocolClaimOf } from '../protocol-round-claim.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'cross_site_boundary',
  proofFamily: 'cross_site',
  anonControlPolicy: 'host_role_legs',
  preProbeIntent: 'none',
  menuRank: 181,
  personas: 'any',
  route: ['csrf_bypass', 'protocol_state', 'csrf'],
  defaultMode: 'csrf_bypass',
  summary: 'A write without its anti-forgery token, sent from a foreign Origin, persists.',
  note: "Arms are the role tags of the mode spec; the probe carries kovo.mint('mutationCanary').",
  modes: [
    {
      spec: 'protocol_state_csrf_bypass csrf_bypass | mutationCanary +anon | control unauthControl > beforeRead > probe > afterRead',
      hostRoles: ['unauthControl'],
      ex: `const save = (user, init) => user.fetch('/fixture-a/profile', { method: 'POST', ...init })
const { csrf } = await (await a.fetch('/fixture-a/csrf')).json()
await kovo.control(() => save(a, { json: { csrf, n: 'ok' } }))
await kovo.control('unauthControl', () => save(kovo.users.anon, { json: { n: 'x' } }))
await kovo.probe(
  () =>
    save(a, {
      csrf: 'omit',
      headers: {
        Origin: 'https://fixture-d.invalid',
        'Sec-Fetch-Site': 'cross-site',
        'Sec-Fetch-Mode': 'navigate',
      },
      json: { n: kovo.mint('mutationCanary') },
    }),
  { observe: () => a.fetch('/fixture-a/profile') },
)`,
    },
  ],
}

export const canSettle: RouteCanSettle = f => protocolClaimOf(f) === 'csrf_bypass'
