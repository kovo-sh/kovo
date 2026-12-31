/**
 * `MINT_CONTRACT` (`layer: verify`): the ONE static wire-shape contract of host mints. Every `kovo.mint('oobCanary')`
 * carrier, every strict-field canary `format` and the canary kinds that take it, plus the persona arity each
 * `PersonaPairing` binds, plus the `passwordCanary` draw domain and custody refusals. `ProveOobCarrier` and the
 * `SDK_MINT_SPECS` carrier / format sets derive from it, so a new carrier or format lands here once. Shapes only: SDK
 * prose lives in `sdk-surface-spec.ts`.
 */
import type { PersonaPairing } from './oracle-spec-persona-preamble.ts'

/**
 * Persona arity a pairing's preamble requires of `kovo.personas`: `personas` = distinct personas it binds (`0`: none
 * required); `authenticated` = both must be authenticated; `tenants` = `distinct` (two attested tenants), `shared`
 * (one attested tenant) or `unconstrained`; `rankOrdered` = the pair needs distinct declared role ranks.
 */
interface PersonaArity {
  readonly personas: 0 | 2
  readonly authenticated: boolean
  readonly tenants: 'distinct' | 'shared' | 'unconstrained'
  readonly rankOrdered: boolean
}
const arity = (
  personas: PersonaArity['personas'],
  authenticated: boolean,
  tenants: PersonaArity['tenants'],
  rankOrdered: boolean,
): PersonaArity => Object.freeze({ personas, authenticated, tenants, rankOrdered })

/**
 * `passwordCanary` draw domain: one uniform draw of `length` code points over the concatenated character classes (every
 * class re-drawn until present, so common complexity policies accept it). The symbols are RFC 3986 unreserved, so the
 * value survives JSON, urlencoded and multipart carriers byte-identical. `|alphabet|^length` = 66^24 ~ 2^145, above the
 * `TYPED_STATE_DELTA_ENTROPY_BAR_BITS` (128) bar after the class-coverage re-draw (< 1 bit).
 */
// @syntactic-regex: rfc RFC 3986 §2.3 unreserved draw alphabet — not a semantic wordlist
const PASSWORD_CANARY_CLASSES = Object.freeze([
  'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  'abcdefghijklmnopqrstuvwxyz',
  '0123456789',
  '-_.~',
] as const)

export const MINT_CONTRACT = Object.freeze({
  /** `kovo.mint('oobCanary', { carrier })` values; the first is the default. */
  oobCarriers: [
    'live',
    'json',
    'inert',
    'imds',
    'internal',
    'https',
    'internal_https',
    'internal_tcp',
    'redirect',
  ] as const,
  /** `kovo.mint(kind, { format })` values of the formatted canary kinds; `default` = the `kovo_tc_` seed. */
  canaryFormats: ['default', 'slug', 'email', 'uuid', 'httpsUrl', 'url'] as const,
  /** Canary mint kinds that accept `{ format }`. */
  formattedCanaryKinds: ['victimCanary', 'mutationCanary'] as const,
  passwordCanary: Object.freeze({
    classes: PASSWORD_CANARY_CLASSES,
    alphabet: PASSWORD_CANARY_CLASSES.join(''),
    length: 24,
    /**
     * Why a `passwordCanary` mint stays unarmed: it binds to a persona this round signed in as its own principal
     * (`external_flow`), or to a configured scan persona while the round rides a disposable fork. `shared_persona` is a
     * configured persona of a round on the live target. A `persona_login` generation (it shares the vault account, so
     * password-history / sign-out-all would brick every concurrent worker), another round's or a still-pending sign-in,
     * and anonymous are refused everywhere. There is no restore-the-vault-secret fallback.
     */
    unarmedReasons: [
      'anonymous_persona',
      'unknown_persona',
      'shared_persona',
      'vault_account_shared',
      'foreign_round_persona',
      'pending_persona',
    ] as const,
  }),
  personaArity: Object.freeze({
    cross_tenant: arity(2, true, 'distinct', false),
    same_tenant: arity(2, true, 'shared', true),
    same_tenant_principals: arity(2, true, 'shared', false),
    distinct_principals: arity(2, false, 'unconstrained', false),
    any: arity(0, false, 'unconstrained', false),
  } satisfies Readonly<Record<PersonaPairing, PersonaArity>>),
})
