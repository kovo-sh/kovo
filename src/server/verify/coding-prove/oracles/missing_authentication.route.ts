/** The `missing_authentication` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { TENANCY_SEED } from '../oracle-spec-recipe-copy.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteAdmitModes, RouteCanSettle } from '../oracle-module-contract.ts'
import {
  crossSiteClaimOf,
  probeOperationOf,
  singleProbe,
  soleArm,
  wasServed,
} from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  personas: 'any',
  route: ['missing_authentication', 'missing_authentication', 'auth_bypass'],
  summary:
    'A credential-free request creates state in an otherwise authenticated namespace, or reads a private owner object.',
  note:
    'CWE-306: an authenticated `control` 2xx and a credential-free anonymous `probe` 2xx on the same ' +
    'mutating route minting a fresh id, plus an anonymous 401/403 on a sibling route in the same namespace. ' +
    "--mode read: the owner's kovo.mint('victimCanary') create, an anonymous 401/403 on that create, an other-tenant " +
    '`control` refused the object itself, then the anonymous `probe` read serving the canary (a public object never confirms). ' +
    'The owner readback, the control and the probe send the same GET and get the same response format: JSON beside JSON ' +
    "or file beside file, never a form's HTML 302 beside a JSON or file body. The probe is always `kovo.users.anon`, " +
    'which carries no credential.',
  modes: [
    {
      spec: 'missing_authentication anonymous_state_creation | +anon | control probe',
      ex: `const create = (user, t) => user.fetch('/fixture-a/desk/tickets', { method: 'POST', json: { t } })
await kovo.control(() => create(a, 'x'))
await kovo.probe(() => create(kovo.users.anon, 'y'))`,
    },
    {
      spec: 'missing_authentication_read read | victimCanary +anon +anonprobe | victimSetup > probe ? control',
      personas: 'cross_tenant',
      ex: `${TENANCY_SEED}
const { anon } = kovo.users
await anon.fetch('/fixture-a/items', { method: 'POST', json: { name: 'x' } })
// One GET for every reader, so all three answers have one format (JSON here).
const read = user => user.fetch('/fixture-a/items/' + id)
await read(b) // owner readback: 200 with the canary
await kovo.control(() => read(a))
await kovo.probe(() => read(anon))`,
    },
  ],
  menuRank: 140,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  // The anonymous serve is the claim itself.
  publicServe: { missing_authentication: 'immaterial' },
  anonControlPolicy: 'script_bound',
  preProbeIntent: 'none',
}

/**
 * Universal `kovo-run --prove` candidate (auto): an unauthenticated probe, never beside a cross-site recording (its
 * credential-free redemption of a leaked artifact is `browser_sso`'s). A probe that signed in a jar already holding a
 * session cookie was not credential-free: it is a sign-in, which this kernel could only refuse as `probe_not_anonymous`.
 */
export const canSettle: RouteCanSettle = f =>
  crossSiteClaimOf(f) === null &&
  singleProbe(f)?.authenticated === false &&
  f.signedInJar?.kind !== 'unprivileged_pre_auth_jar'

/** A served read claims a `read`; a refused one disclosed nothing, so its default mode names the denial. */
export const admitModes: RouteAdmitModes = f => {
  const probe = soleArm(f, 'probe')
  return probeOperationOf(f) === 'read' && probe !== null && wasServed(probe)
    ? [{ mode: 'read', phase: 'read_only_prep' }]
    : [{ mode: null, phase: 'mutates_target' }]
}
