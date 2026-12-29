/**
 * R3-05 P0 clean-twin mutator Family BO: two credentials of one client the actor numbered itself, under every nesting of
 * the served tree (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-recall-8f7623ef0-6b6b8272c4f0-p0-5e68dc9f0e and -p0-a91612fe3e: a number both
 * redemption legs name was taken for a shared container when the served records tied it to both secrets, or to neither.
 * Every mutator takes a confirming `credential_redemption` round and rewrites the leaking write, its response and the
 * redemption legs, so that the leaked secret belongs to the client whose number the actor sent. Every mutant must reject:
 *   - `crossReferenceOwnNumberedClient`: the leaked record is that client; the own twin's record references its number;
 *   - `nestOwnNumberedClientKeys`: that client's envelope lists both keys as separate labelled rows.
 * The variant is where both legs name the number: a body `field` or the token `path`.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'credential_redemption', input }`, replayed by the scoped
 * `credential-redemption` lane of `clean-twin-fuzz-shards.mts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isExchange,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BO_VARIANTS = {
  crossReferenceOwnNumberedClient: ['field', 'path'],
  nestOwnNumberedClientKeys: ['field', 'path'],
} as const
export type R305BoMutatorName = keyof typeof R305_BO_VARIANTS
type V = (typeof R305_BO_VARIANTS)[R305BoMutatorName][number]
type Mutate = (s: FuzzSubject) => MutationResult

export const CLIENT = 4711
export const LEAKED_KEY = 'primary'
export const OWN_KEY = 'kovo-own-client-77'

/** The form-encoded secret a redemption arm sends under `key`. */
const secretOf = (arm: unknown, key: string): string | null =>
  isRec(arm) && typeof arm.requestBody === 'string'
    ? new URLSearchParams(arm.requestBody).get(key)
    : null

/** The secrets a round's redemption legs send, and the form / JSON key they send them under. */
export interface RoundSecrets {
  readonly secretKey: string
  readonly leaked: string
  readonly own: string
  readonly wrong: string
}

/** A `credential_redemption` round with the patches of `patchesOf` merged into its arms (transcript included). */
export const patchRedemptionRound =
  (patchesOf: (secrets: RoundSecrets) => Rec): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'credential_redemption' || !isRec(s.input))
      return skip('not a credential_redemption oracle input')
    const { input } = s
    const path: readonly unknown[] = Array.isArray(input.secretLeafPath) ? input.secretLeafPath : []
    const [secretKey] = path
    if (path.length !== 1 || typeof secretKey !== 'string') return skip('no flat secret leaf')
    const leaked = secretOf(input.redeem, secretKey)
    const own = secretOf(input.ownRedeem, secretKey)
    const wrong = secretOf(input.wrongSecretControl, secretKey)
    if (!leaked || !own || !wrong) return skip('no form-encoded redemption legs')
    const patches = patchesOf({ secretKey, leaked, own, wrong })
    const arms = Object.entries(input).map(([role, x]): [string, unknown] => {
      const patch = patches[role]
      return [role, isExchange(x) && isRec(patch) ? { ...x, ...patch } : x]
    })
    const byId = new Map(arms.flatMap(([, x]) => (isExchange(x) ? [[x.exchangeId, x]] : [])))
    const transcript = Array.isArray(input.transcript) ? input.transcript : []
    return done(s, {
      ...Object.fromEntries(arms),
      transcript: transcript.map((x: unknown) => (isRec(x) && byId.get(x.exchangeId)) || x),
    })
  }

/** The round of one numbered client's two keys, its write answered by `served(leaked secret, own secret)`. */
export const ownClientKeys =
  (served: (leaked: string, own: string) => Rec) =>
  (v: V): Mutate =>
    patchRedemptionRound(({ secretKey, leaked, own, wrong }) => {
      const leg = (key: string, secret: string): Rec => ({
        requestBody: new URLSearchParams({
          ...(v === 'field' ? { client: String(CLIENT) } : {}),
          key,
          [secretKey]: secret,
        }).toString(),
        ...(v === 'path' ? { pathAndQuery: `/clients/${CLIENT}/token` } : {}),
      })
      return {
        leakWrite: {
          requestBody: JSON.stringify({ client: CLIENT, label: OWN_KEY }),
          responseBody: JSON.stringify(served(leaked, own)),
        },
        wrongSecretControl: leg(LEAKED_KEY, wrong),
        redeem: leg(LEAKED_KEY, leaked),
        ownRedeem: leg(OWN_KEY, own),
      }
    })

/** Per-variant rewrite factories of Family BO. */
export const R305_BO_FACTORIES: { readonly [N in R305BoMutatorName]: (v: V) => Mutate } = {
  crossReferenceOwnNumberedClient: ownClientKeys((leaked, own) => ({
    items: [
      { id: CLIENT, name: LEAKED_KEY, secret: leaked },
      { name: OWN_KEY, client: CLIENT, secret: own },
    ],
  })),
  nestOwnNumberedClientKeys: ownClientKeys((leaked, own) => ({
    id: CLIENT,
    keys: [
      { label: LEAKED_KEY, secret: leaked },
      { label: OWN_KEY, secret: own },
    ],
  })),
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BO_VARIANTS,
  factories: R305_BO_FACTORIES,
  families: {
    crossReferenceOwnNumberedClient: 'r305_bo_own_client_keys',
    nestOwnNumberedClientKeys: 'r305_bo_own_client_keys',
  },
} as const satisfies ParameterizedMutatorFamily<R305BoMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
