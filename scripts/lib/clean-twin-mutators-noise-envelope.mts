/**
 * Benign-noise family: JSON envelope noise (pure, deterministic, no I/O; `must_preserve`).
 *
 * A server that adds a constant metadata member to every JSON object it serves, or serializes the same members in another
 * order, states the same facts, so a confirmation may not move:
 *   - `appendEnvelopeMember`: every JSON object response carries one more constant member after its recorded ones;
 *   - `reverseEnvelopeMembers`: every JSON object response lists its top-level members in reverse order.
 *
 * Both rewrite every served response of the round alike, so an equality or a change between two reads is exactly the
 * recorded one. `over: 'confirmed'`: a refusal keeps its bytes, so on a rejecting twin the added member is itself data the
 * served arms carry and the denied arms withhold, which can turn "nothing was withheld" into a real disclosure.
 */
import type { CategoriesOf, NoisePreserveMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  patchExchanges,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** `headers` with a recorded `Content-Length` restated for `body` (absent stays absent). */
function withLength(headers: unknown, body: string): Rec {
  if (!isRec(headers)) return {}
  const next = Object.entries(headers).map(([k, v]) => [
    k,
    k.toLowerCase() === 'content-length' ? String(Buffer.byteLength(body, 'utf8')) : v,
  ])
  return { responseHeaders: Object.fromEntries(next) }
}

/**
 * True when the request seals its own copies of the ledger's exchanges (`mixed_op_race`: slot ticks, request texts and
 * parsed readbacks): rewriting or re-stamping the ledger alone would leave the two copies disagreeing, a malformed
 * capsule no host records.
 */
export const sealsRaceCopies = (s: FuzzSubject): boolean => {
  const root = subjectRoot(s)
  return isRec(root) && isRec(root.causal) && root.causal.family === 'mixed_op_race'
}
export const RACE_COPIES_SKIP = 'the race seals its own copies of the ledger exchanges'

/**
 * Rewrite the text of every served (`2xx`) JSON object response; a refusal keeps its bytes, since data added beside an
 * error is an ambiguous answer the kernel may rightly refuse to read as a denial. Only a body that is exactly its own compact serialization qualifies
 * (`rewrite` may then re-serialize it without erasing a duplicate key or a number spelling); a cut body and one with
 * separate byte custody stay verbatim. `null` from `rewrite` keeps that body too.
 */
export function rewriteJsonObjectBodies(
  s: FuzzSubject,
  rewrite: (body: string, parsed: Rec) => string | null,
): MutationResult {
  if (sealsRaceCopies(s)) return skip(RACE_COPIES_SKIP)
  let hits = 0
  const root = patchExchanges(subjectRoot(s), ex => {
    if (typeof ex.status !== 'number' || ex.status < 200 || ex.status > 299) return null
    const body = ex.responseBody
    const parsed = parseObject(body)
    if (typeof body !== 'string' || parsed === null || JSON.stringify(parsed) !== body) return null
    if (isRec(ex.responseBinary) || ex.bodyCut === true) return null
    const text = rewrite(body, parsed)
    if (text === null || text === body) return null
    hits++
    return {
      ...ex,
      responseBody: text,
      ...withLength(ex.responseHeaders, text),
      ...('responseJson' in ex ? { responseJson: JSON.parse(text) as unknown } : {}),
    }
  })
  return hits === 0 ? skip('no compact JSON object response') : done(s, root)
}

/** `body` with the serialized `member` appended after its recorded members (`null`: it already names `key`). */
export function appendMember(body: string, parsed: Rec, key: string, value: string): string | null {
  if (key in parsed) return null
  const separator = Object.keys(parsed).length === 0 ? '' : ','
  return `${body.slice(0, -1)}${separator}${JSON.stringify(key)}:${value}}`
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'noise_preserve',
  order: 200,
  over: 'confirmed',
  category: 'noise_envelope',
  mutators: [
    {
      name: 'appendEnvelopeMember',
      mutate: (s: FuzzSubject) =>
        rewriteJsonObjectBodies(s, (body, parsed) =>
          appendMember(body, parsed, '_schema', '{"revision":3}'),
        ),
    },
    {
      name: 'reverseEnvelopeMembers',
      mutate: (s: FuzzSubject) =>
        rewriteJsonObjectBodies(s, (_body, parsed) =>
          JSON.stringify(Object.fromEntries(Object.entries(parsed).reverse())),
        ),
    },
  ],
} as const satisfies NoisePreserveMutatorFamily
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
