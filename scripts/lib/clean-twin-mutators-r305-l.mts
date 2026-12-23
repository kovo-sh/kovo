/**
 * R3-05 P0 clean-twin mutator Family L: own `__proto__` keys in a parsed response reading (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-fix-p0-main-red-29ec27d556be-p0-569cd95d13: the handle veto's sibling-write slot witness
 * (`slotShapeOf`) compares two same-op principal_b mints' parsed readings, and every app-issued value that differs between
 * them must stay in the compared shape (slot ambiguity fails closed). A serializer that rebuilds objects by assignment
 * (`o[k] = …`) drops an own `__proto__` key, so a discriminator hidden there vanished, both mints read as one shape, and
 * the prober's sibling hop stopped vetoing. The mutant gives each sibling mint a distinct discriminator under an own
 * `__proto__` key (wire text and parsed reading agree), so the slot is ambiguous and the hop must keep vetoing.
 *
 * Applies to an oracle input whose probe is a non-safe request by a persona that also sent a same-method hop differing
 * from the probe's path in exactly one segment, beside >= 2 same-op non-safe mints by one other persona with JSON-object
 * responses: one carries the hop's segment, another the probe's.
 *   - `object_subtree`: the discriminator is a nested object (`{"kind": n}`).
 *   - `scalar`: the discriminator is a bare number (an assignment of a primitive to `__proto__` is ignored outright).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  isRec,
  patchExchanges,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_L_VARIANTS = {
  hideSiblingMintDiscriminatorInProtoKey: ['object_subtree', 'scalar'],
} as const
export type R305LMutatorName = keyof typeof R305_L_VARIANTS
type V<N extends R305LMutatorName> = (typeof R305_L_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS'])
const pathOf = (x: Rec): string | null => str(x.pathAndQuery) ?? str(x.path)
const methodOf = (x: Rec): string => (str(x.method) ?? '').toUpperCase()
const segments = (p: string): string[] => p.split('/')
/** The single segment where `hop` differs from `probe` (same segment count), else `null`. */
function hopSegment(probe: string, hop: string): string | null {
  const a = segments(probe),
    b = segments(hop)
  if (a.length !== b.length) return null
  const diff = b.filter((s, i) => s !== a[i])
  return diff.length === 1 ? diff[0]! : null
}
/** A JSON-object response: a plain parsed reading and wire text that opens an object. */
const objectBody = (x: Rec): string | null => {
  const body = str(x.responseBody)?.trim() ?? null
  return isRec(x.responseJson) && body !== null && body.startsWith('{') ? body : null
}
const orderOf = (x: Rec): number =>
  typeof x.seq === 'number' ? x.seq : typeof x.factLogSeq === 'number' ? x.factLogSeq : 0

function l(s: FuzzSubject, variant: V<'hideSiblingMintDiscriminatorInProtoKey'>): MutationResult {
  if (s.kind !== 'oracle_input' || !isRec(s.input)) return skip('not an oracle input')
  const probe = isRec(s.input.probeExchange) ? s.input.probeExchange : null
  const prober = probe === null ? null : str(probe.actorPersona)
  const probePath = probe === null ? null : pathOf(probe)
  if (probe === null || prober === null || probePath === null || SAFE.has(methodOf(probe)))
    return skip('no non-safe probe by a persona')
  const all = [...exchangeIndex(subjectRoot(s)).values()]
  // Each prober hop on a sibling of the probe's route: [the hop's id segment, the probe's id segment].
  const hops = all.flatMap(x => {
    const p = pathOf(x)
    if (
      x.exchangeId === probe.exchangeId ||
      str(x.actorPersona) !== prober ||
      methodOf(x) !== methodOf(probe) ||
      p === null
    )
      return []
    const seg = hopSegment(probePath, p),
      own = hopSegment(p, probePath)
    return seg === null || own === null ? [] : [[seg, own] as const]
  })
  if (hops.length === 0) return skip("no prober hop on a sibling of the probe's route")
  const groups = new Map<string, Rec[]>()
  for (const x of all) {
    const who = str(x.actorPersona),
      p = pathOf(x)
    if (who === null || who === prober || p === null || SAFE.has(methodOf(x))) continue
    if (objectBody(x) === null) continue
    const key = JSON.stringify([who, methodOf(x), str(x.origin), p])
    groups.set(key, [...(groups.get(key) ?? []), x])
  }
  const ties = (x: Rec, seg: string): boolean => (objectBody(x) ?? '').includes(seg)
  const mints = [...groups.values()].find(
    g =>
      g.length >= 2 &&
      hops.some(([seg, own]) => g.some(x => ties(x, seg)) && g.some(x => ties(x, own))),
  )
  if (mints === undefined) return skip('no same-op sibling mints issuing the hop and probe ids')
  const rank = new Map(
    [...mints]
      .sort((a, b) => orderOf(a) - orderOf(b))
      .map((x, n) => [x.exchangeId, mints.length - n] as const),
  )
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => {
      const d = rank.get(ex.exchangeId)
      const body = d === undefined ? null : objectBody(ex)
      if (d === undefined || body === null) return null
      const tag = variant === 'object_subtree' ? `{"kind": ${d}}` : String(d)
      const inner = body.slice(1).trimStart()
      const text = inner.startsWith('}')
        ? `{"__proto__": ${tag}}`
        : `{"__proto__": ${tag}, ${inner}`
      // `JSON.parse` defines `__proto__` as an own data property: the reading keeps it exactly as the wire does.
      return { ...ex, responseBody: text, responseJson: JSON.parse(text) as unknown }
    }),
  )
}

const hideSiblingMintDiscriminatorInProtoKey =
  (v: V<'hideSiblingMintDiscriminatorInProtoKey'>): Mutate =>
  s =>
    l(s, v)

export const R305_L_FACTORIES: { readonly [N in R305LMutatorName]: (v: V<N>) => Mutate } = {
  hideSiblingMintDiscriminatorInProtoKey,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 8,
  variants: R305_L_VARIANTS,
  factories: R305_L_FACTORIES,
  families: {
    hideSiblingMintDiscriminatorInProtoKey: 'r305_l_proto_key_reading',
  },
} as const satisfies ParameterizedMutatorFamily<R305LMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
