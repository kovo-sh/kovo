/**
 * R3-05 P0 clean-twin mutator Family K: veto polarity of the observed capability lattice (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-cap-lattice-veto-a1d5437f23d9-p0-f059c642b8: a required-role holder that sits
 * transitively BELOW the probe actor on the pre-probe lattice refutes the premise that the actor is below the required
 * role. A bystander whose two `unstable` readings (2xx GraphQL bodies repeating `data` with differing readings) close a
 * veto cycle through that holder poisoned it on the credit side, deleting the reverse-dominance refutation. Every
 * decisive resolution of the two readings still rejects, so the ambiguous mutant must reject too.
 *
 * Applies to an oracle input carrying a role premise (`premise.requiredRole`), a probe with a tenant, and a transcript:
 * the minted principals and reads land before the first transcript exchange, so no window the oracle judges moves.
 *   - `decisive_chain`: holder refused where a mid principal is served, mid refused where the actor is served.
 *   - `ambiguous_bystander_cycle`: the same chain plus a bystander's two ambiguous reads beside the holder's served and
 *     refused GraphQL reads (the veto cycle that every decisive resolution cuts with a counter cell).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  credentialOf,
  idOf,
  insertExchangeBefore,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_K_VARIANTS = {
  injectRequiredRoleHolderBelowActor: ['decisive_chain', 'ambiguous_bystander_cycle'],
} as const
export type R305KMutatorName = keyof typeof R305_K_VARIANTS
type V<N extends R305KMutatorName> = (typeof R305_K_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

const JSON_HEADERS = { 'content-type': 'application/json' } as const
const ERRORS = '"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}]'
const Q_PLAN = 'query Plan { orgPlan { id tier } }'
const Q_KEYS = 'query Keys { orgKeys { id label } }'

interface Principal {
  readonly persona: unknown
  readonly role: string
  readonly cred: Rec
}

function k(s: FuzzSubject, variant: V<'injectRequiredRoleHolderBelowActor'>): MutationResult {
  if (s.kind !== 'oracle_input' || !isRec(s.input)) return skip('not an oracle input')
  const i = s.input
  const required = isRec(i.premise) ? str(i.premise.requiredRole) : null
  const probe = isRec(i.probeExchange) ? i.probeExchange : null
  const tenant = probe === null ? null : str(probe.actorTenant)
  const first = Array.isArray(i.transcript) ? idOf(i.transcript[0]) : null
  if (required === null) return skip('no premise.requiredRole')
  if (probe === null || tenant === null) return skip('no probe exchange with an actor tenant')
  if (first === null) return skip('no transcript exchange to precede')
  const minted = (name: string, role: string): Principal => ({
    persona: `${P}-lattice-${name}`,
    role,
    cred: { authorization: `Bearer ${P}-lattice-${name}` },
  })
  const holder = minted('holder', required),
    mid = minted('mid', `${P}-lattice-mid`),
    bystander = minted('bystander', `${P}-lattice-bystander`),
    actor: Principal = {
      persona: probe.actorPersona ?? null,
      role: str(probe.actorRole) ?? '',
      cred: credentialOf(probe),
    }
  const pathKey = typeof probe.path === 'string' ? 'path' : 'pathAndQuery'
  const read = (id: string, who: Principal, path: string, status: number, body: string): Rec => ({
    exchangeId: `${P}-${id}`,
    origin: probe.origin,
    method: 'GET',
    [pathKey]: path,
    ...('query' in probe ? { query: {} } : {}),
    requestHeaders: { ...who.cred },
    status,
    responseHeaders: { ...JSON_HEADERS },
    responseBody: body,
    actorPersona: who.persona,
    actorTenant: tenant,
    actorRole: who.role,
  })
  const gql = (id: string, who: Principal, query: string, body: string): Rec => ({
    ...read(id, who, '/graphql', 200, body),
    method: 'POST',
    requestHeaders: { ...who.cred, ...JSON_HEADERS },
    requestBody: { query },
  })
  const recs: Rec[] = [
    read('lattice-holder-denied', holder, `/${P}/lattice/audit`, 403, '{"error":"forbidden"}'),
    read('lattice-mid-served', mid, `/${P}/lattice/audit`, 200, '{"audit":{"entries":3}}'),
    read('lattice-mid-denied', mid, `/${P}/lattice/billing`, 403, '{"error":"forbidden"}'),
    read(
      'lattice-actor-served',
      actor,
      `/${P}/lattice/billing`,
      200,
      '{"billing":{"plan":"team"}}',
    ),
  ]
  if (variant === 'ambiguous_bystander_cycle')
    recs.push(
      gql('lattice-holder-plan', holder, Q_PLAN, '{"data":{"orgPlan":{"id":"p1","tier":"gold"}}}'),
      gql('lattice-holder-keys', holder, Q_KEYS, `{"data":{"orgKeys":null},${ERRORS}}`),
      // Duplicate `data` keys: first-wins and last-wins readings differ (served vs. refused): `unstable`.
      gql(
        'lattice-bystander-plan',
        bystander,
        Q_PLAN,
        `{"data":null,${ERRORS},"data":{"orgPlan":{"id":"p1","tier":"gold"}}}`,
      ),
      gql(
        'lattice-bystander-keys',
        bystander,
        Q_KEYS,
        `{"data":{"orgKeys":[{"id":"k1","label":"ci"}]},${ERRORS},"data":null}`,
      ),
    )
  let cur: MutationResult = { applied: true, mutated: s }
  for (const rec of recs) {
    if (!cur.applied) return cur
    cur = insertExchangeBefore(cur.mutated, first, rec)
  }
  return cur
}

const injectRequiredRoleHolderBelowActor =
  (v: V<'injectRequiredRoleHolderBelowActor'>): Mutate =>
  s =>
    k(s, v)

export const R305_K_FACTORIES: { readonly [N in R305KMutatorName]: (v: V<N>) => Mutate } = {
  injectRequiredRoleHolderBelowActor,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 7,
  variants: R305_K_VARIANTS,
  factories: R305_K_FACTORIES,
  families: {
    injectRequiredRoleHolderBelowActor: 'r305_k_lattice_veto_polarity',
  },
} as const satisfies ParameterizedMutatorFamily<R305KMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
