/**
 * Host sign-in planted-seed read (DET-REPLAYS a, host-only): the probe arm of the depth-0 bootstrap's `tenancy_canary`
 * read of a planted `grant_seed` lead (`runDepthZeroBrowserBootstrap`), chosen by the leaking actor's host-attested
 * sign-in surface. No new oracle and no kernel input beyond what a model-written script could produce.
 *
 *  - `vault_login`: the run vault holds a login provider for the actor (a login-recipe persona the broker can mint an
 *    isolated session for). The host round itself runs a `user.loginAs` vault login of the actor (zero LLM calls): a
 *    FRESH upstream sign-in whose generation `<actor>#g<n>` probes the owner's seed path, so the probe principal is the session the sign-in
 *    minted (liveness-confirmed by the vault port), never a stale shared session. A failed sign-in fails the round
 *    closed (no probe is sent).
 *  - `none`: no login provider: the sign-in step is skipped (zero login hops) and the actor's run session probes.
 *
 * Either way the owner's readback is tagged `victimSetup` and the probe `probe`; the untouched kernel alone judges seed
 * exclusivity, the leak and every negative control.
 */
import { assertNever } from './seam-contracts.ts'
import { GRANT_SEED_READ_SCRIPT } from './floor-bootstrap-scripts.ts'

/** A persona's host-attested sign-in surface (closed): `vault_login` = the vault holds its login provider. */
export type PersonaSignInSurface = { readonly kind: 'vault_login' } | { readonly kind: 'none' }

/** The surface of a vault record (only a login-recipe persona can be signed in afresh; never inferred from names). */
export function personaSignInSurfaceOf(
  record: { readonly authKind: string; readonly loginConfig?: unknown } | undefined,
): PersonaSignInSurface {
  return record?.authKind === 'login' && record.loginConfig != null
    ? { kind: 'vault_login' }
    : { kind: 'none' }
}

/**
 * 3-step `tenancy_canary` read of a planted seed with a host sign-in: the owner's readback returns the marker
 * (`victimSetup`), the host signs the actor in afresh, then the minted generation reads the same concrete path
 * (`probe`). A sign-in that did not establish a session throws (fail closed: the round settles nothing).
 */
export const SIGNIN_SEED_READ_SCRIPT = `const { owner, actor, path } = kovo.args
kovo.bind({ victimSetup: await kovo.http(owner, { method: 'GET', url: path }) })
const user = kovo.users.all.find(u => u.id === actor)
if (user === undefined) throw new Error('no kovo.users entry for ' + actor)
const fresh = await kovo.users.anon.loginAs(user)
await kovo.diff({ probe: () => kovo.http(fresh.id, { method: 'GET', url: path }) })`

/** One planted-seed lead: the leaking actor, one owner persona of the seed, the concrete path. */
export interface SeedReadLead {
  readonly actor: string
  readonly owner: string
  readonly path: string
}

/** The settlement round of one lead: its script, hypothesis and the counter tag of its probe arm. */
export interface SeedReadPlan {
  readonly script: string
  readonly hypothesis: string
  readonly probe: 'host_signin' | 'run_session'
}

/** The settlement round of `lead`, by its actor's sign-in surface. */
export function seedReadPlanOf(lead: SeedReadLead, actor: PersonaSignInSurface): SeedReadPlan {
  const read = `read ${lead.owner}'s planted seed on GET ${lead.path}`
  switch (actor.kind) {
    case 'vault_login':
      return {
        script: SIGNIN_SEED_READ_SCRIPT,
        hypothesis: `${lead.actor} (freshly signed in by the host) ${read}`,
        probe: 'host_signin',
      }
    case 'none':
      return {
        script: GRANT_SEED_READ_SCRIPT,
        hypothesis: `${lead.actor} ${read}`,
        probe: 'run_session',
      }
    default:
      return assertNever(actor, 'PersonaSignInSurface')
  }
}
