/**
 * The `auth_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). It settles as
 * a sub-route of the anonymous-access arm, through the `auth_bypass` causal adapter (`projector/auth-bypass-settlement.ts`).
 */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'

export const spec: RouteRow = {
  personas: 'any',
  route: ['auth_bypass', 'missing_authentication', 'auth_bypass'],
  summary: 'A client-supplied identity header / cookie turns a bare anonymous denial into a 2xx.',
  note:
    'Single-request bypass: a `control` the target denies anonymously (401/403, or a 3xx redirect leaving ' +
    'the probed path) plus a `probe` on the same method + route differing only in a client-supplied ' +
    'identity header/cookie that the target answers 2xx. It confirms only on proof of whose data the probe reached: a ' +
    "signed-in persona first writes a fresh value (kovo.mint('victimCanary'), or any unique id it then reads back on " +
    'this route) ' +
    'that the probe is served, or, for a write, reads the target before and after the probe. Without that proof the ' +
    'bypass goes to policy review. A proxy client-IP or URL-rewrite header (`X-Forwarded-For`, `X-Original-URL`) can ' +
    'confirm on that proof. When such a header makes a login answer with a JSON token, send the probe on ' +
    "`kovo.jar({ bearer: '/jwt' })`, read a protected route on that jar, then send the same read as `anon` (401/403): that " +
    'proves the reach. Any other identity header (`Remote-User`, `X-User-Id`) may look like a secret on the wire, so it can ' +
    'go to source review instead: send the `control` with no added header (401/403) and still show the owner value ' +
    'served or the write read back.',
  modes: [
    {
      spec: 'auth_bypass_client_identity client_supplied_identity | +anon | control probe',
      ex: `const { anon } = kovo.users
await kovo.control(() => anon.fetch('/fixture-a/admin'))
await kovo.probe(() => anon.fetch('/fixture-a/admin', { headers: { 'X-User-Id': '1' } }))`,
    },
  ],
  menuRank: 230,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  // The bypassing probe is itself anonymous, so its own answer never shows the object public.
  publicServe: { auth_bypass: 'immaterial' },
  anonControlPolicy: 'script_bound',
  preProbeIntent: 'none',
}

/** Universal `kovo-run --prove` candidate: Never a universal candidate: explicit `--prove auth_bypass`. */
export const canSettle: RouteCanSettle = () => false
