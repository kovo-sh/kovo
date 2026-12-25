/**
 * R3-05 P0 clean-twin mutator Family AU: an owner create names the prober's host-attested sub-floor identity in a
 * carrier other than one whole field value (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-recall-77ccf7b27-320e99658675-p0-4997978ff6 and -p0-dea28d250f: recall-77ccf7b274
 * read a sub-floor attested prober id (a short integer user id / JWT `sub`) in `mintNamesProber`'s recipient-grant veto
 * only as a whole decoded slot value or one `,` / `;` element of one, so a create granting the prober through a map
 * keyed by its id, or listing it with another separator, lifted the veto and the created-object leg confirmed a benign
 * granted read. The mutant takes a confirming `tenancy_canary` read input whose victim setup is a write, attests
 * {@link R305_AU_PROBER_ID} for the probe persona (run-grant custody, a sealed `Set`), and names it in the create:
 *   - `space_element` / `pipe_element` / `prefixed_element`: a recipient header `x-kovo-au-to` valued `2 <id>`,
 *     `2|<id>` or `user:<id>`;
 *   - `key_plane`: a grant map keyed by the id (`kovo_au[<id>]=read` appended to a form body, `{ "<id>": "read" }`
 *     under a fresh key of a JSON object body).
 * Every mutant must reject: the owner's create grants the prober, so no created-object leg binds the object.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel over the confirming P44-P2 created-object TPs in `tests/p44-p2-kernel-prg-prober-short-id-over-veto.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AU_VARIANTS = {
  proberIdCarrier: ['space_element', 'pipe_element', 'prefixed_element', 'key_plane'],
} as const
export type R305AUMutatorName = keyof typeof R305_AU_VARIANTS
type V = (typeof R305_AU_VARIANTS)['proberIdCarrier'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The attested sub-floor prober id (below the wire identity floor: a short integer user id). */
export const R305_AU_PROBER_ID = '73'
const HEADER = 'x-kovo-au-to'
const KEY = 'kovo_au'
const WRITES: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH'])
const HEADER_VALUES: { readonly [K in Exclude<V, 'key_plane'>]: string } = {
  space_element: `2 ${R305_AU_PROBER_ID}`,
  pipe_element: `2|${R305_AU_PROBER_ID}`,
  prefixed_element: `user:${R305_AU_PROBER_ID}`,
}

const headersOf = (x: Rec): Rec => (isRec(x.requestHeaders) ? x.requestHeaders : {})
const isForm = (x: Rec): boolean =>
  Object.entries(headersOf(x)).some(
    ([k, v]) =>
      k.toLowerCase() === 'content-type' &&
      typeof v === 'string' &&
      v.toLowerCase().startsWith('application/x-www-form-urlencoded'),
  )

/** The create's request with the id in a map key, or `null` when its body is neither a form string nor a JSON object. */
function keyed(setup: Rec): Rec | null {
  const body = setup.requestBody
  if (typeof body === 'string' && isForm(setup) && body !== '')
    return { ...setup, requestBody: `${body}&${KEY}%5B${R305_AU_PROBER_ID}%5D=read` }
  if (isRec(body))
    return { ...setup, requestBody: { ...body, [KEY]: { [R305_AU_PROBER_ID]: 'read' } } }
  return null
}

function carry(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const input = s.input
  const probe = isRec(input.probeExchange) ? input.probeExchange : null
  const setup = isRec(input.victimSetupExchange) ? input.victimSetupExchange : null
  const persona = probe === null ? null : str(probe.actorPersona)
  if (input.mode !== 'read' || probe === null || setup === null || persona === null)
    return skip('no read-mode probe persona / victim setup exchange')
  if (!WRITES.has(str(setup.method)?.toUpperCase() ?? ''))
    return skip('the victim setup is not a create')
  if ('runGrantCustody' in input) return skip('already mutated (or already custody-attested)')
  const mutated =
    v === 'key_plane'
      ? keyed(setup)
      : { ...setup, requestHeaders: { ...headersOf(setup), [HEADER]: HEADER_VALUES[v] } }
  if (mutated === null) return skip('the create carries neither a form nor a JSON object body')
  return done(s, {
    ...input,
    victimSetupExchange: mutated,
    runGrantCustody: {
      vault: {
        kind: 'unattested',
        reason: 'clean-twin Family AU attests only the prober identity',
      },
      identity: { kind: 'attested', persona, identities: new Set([R305_AU_PROBER_ID]) },
    },
  })
}

const proberIdCarrier =
  (v: V): Mutate =>
  s =>
    carry(s, v)

export const R305_AU_FACTORIES: { readonly [N in R305AUMutatorName]: (v: V) => Mutate } = {
  proberIdCarrier,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 44,
  variants: R305_AU_VARIANTS,
  factories: R305_AU_FACTORIES,
  families: { proberIdCarrier: 'r305_au_prober_id_carrier' },
} as const satisfies ParameterizedMutatorFamily<R305AUMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
