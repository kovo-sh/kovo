/**
 * R3-05 P0 clean-twin mutator Family AN: the owner after-read rides a jar cookie value the anchor's OWN response
 * minted (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-recall-2a607a6b5-287abde7d8fc-p0-1c4a98fea0: recall-2a607a6b51 let the BH49 readback
 * binding (`sameRequestPlane` / `isReadbackOfAnchor`) pair the anchor read and the owner after-read whenever every
 * differing cookie was a non-guest jar entry holding the value the anchor's sealed broker custody minted
 * (`wireAuthCustody.setCookieTransitions`). Mint provenance proves jar continuity, never one tenant view: an anchor
 * response that re-issues the tenant selector cookie moves the after-read into another context, where a delete-mode
 * 404 (or a write-mode readback of another context's same-id object) is explained by the selector change alone. The
 * mutant takes a confirming write / delete `tenancy_canary` input whose anchor and after-read are attested persona arms
 * and makes the anchor's custody mint one jar cookie the after-read then rides:
 *   - `mint_swapped_jar_cookie`: the anchor mints another value for one of its non-vault cookie atoms;
 *   - `mint_introduced_jar_cookie`: the anchor mints a cookie it never sent, and the after-read adds it.
 * Every mutant must reject: no value-only rule tells a rotated per-response cookie from a re-issued selector.
 * Replayed through the real kernel in `tests/tenancy-peer-isolation-anchor-minted-jar-readback.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AN_VARIANTS = {
  mintAnchorJarCookie: ['mint_swapped_jar_cookie', 'mint_introduced_jar_cookie'],
} as const
export type R305ANMutatorName = keyof typeof R305_AN_VARIANTS
type V = (typeof R305_AN_VARIANTS)['mintAnchorJarCookie'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The cookie the `mint_introduced_jar_cookie` variant has the anchor mint (never on the anchor's own request). */
const R305_AN_INTRODUCED_COOKIE = 'kovo_an_context'
const MINTED_HMAC = 'b7'.repeat(32)

const isVaultAtom = (a: Rec): boolean => isRec(a.source) && a.source.kind === 'persona_vault'
/** An attested persona arm identity (the only shape the same-principal readback pairing compares). */
const personaArm = (v: unknown): Rec | null =>
  isRec(v) &&
  v.kind === 'attested' &&
  Array.isArray(v.atoms) &&
  isRec(v.principal) &&
  v.principal.kind === 'persona'
    ? v
    : null
const atomsOf = (arm: Rec): Rec[] => (arm.atoms as unknown[]).filter(isRec)

/** One other hex value of the same length (deterministic; never the input value). */
const otherHmac = (h: unknown): string =>
  typeof h === 'string' && h.length > 0
    ? [...h].map(c => (c === 'b' ? 'c' : 'b')).join('')
    : MINTED_HMAC

/** The cookie name `v` mints, its minted value, and the after-read's rewritten atoms (`null`: not applicable). */
function plan(anchor: Rec, after: Rec, v: V): { name: string; hmac: string; atoms: Rec[] } | null {
  const afterAtoms = atomsOf(after)
  if (v === 'mint_swapped_jar_cookie') {
    const own = atomsOf(anchor).find(a => a.carrier === 'cookie' && !isVaultAtom(a))
    const name = own === undefined ? null : str(own.name)
    if (own === undefined || name === null) return null
    const hmac = otherHmac(own.valueHmac)
    const hit = afterAtoms.filter(a => a.carrier === 'cookie' && a.name === name)
    if (hit.length !== 1) return null
    const atoms = afterAtoms.map(a => (a === hit[0] ? { ...a, valueHmac: hmac } : a))
    return { name, hmac, atoms }
  }
  const name = R305_AN_INTRODUCED_COOKIE
  if ([...atomsOf(anchor), ...afterAtoms].some(a => a.carrier === 'cookie' && a.name === name))
    return null
  const cookie = {
    carrier: 'cookie',
    name,
    valueHmac: MINTED_HMAC,
    source: { kind: 'jar_entry', guest: false },
  }
  return { name, hmac: MINTED_HMAC, atoms: [...afterAtoms, cookie] }
}

/** The anchor's projected broker custody with one more `minted` transition (projected from its arm when absent). */
function mintedCustody(anchor: Rec, arm: Rec, name: string, hmac: string): Rec | null {
  const minted = { kind: 'minted', name, valueHmac: hmac }
  const prior = anchor.wireAuthCustody
  if (isRec(prior)) {
    if (prior.kind !== 'projected' || !isRec(prior.custody)) return null
    const ts = Array.isArray(prior.custody.setCookieTransitions)
      ? prior.custody.setCookieTransitions.filter(isRec)
      : []
    if (ts.some(t => t.name === name)) return null
    return { ...prior, custody: { ...prior.custody, setCookieTransitions: [...ts, minted] } }
  }
  const principal = arm.principal as Rec
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atomsOf(arm).map(a => ({
        carrier: a.carrier,
        name: a.name,
        valueHmac: a.valueHmac,
      })),
      setCookieTransitions: [minted],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: {
        kind: 'persona',
        personaHandle: principal.handle,
        atomHmacs: principal.vaultAtomHmacs,
      },
    },
  }
}

function mintAnchorJar(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const input = s.input
  if (input.mode !== 'write' && input.mode !== 'delete') return skip('no owner after-read')
  const anchor = isRec(input.beforeReadExchange) ? input.beforeReadExchange : null
  const after = isRec(input.afterReadExchange) ? input.afterReadExchange : null
  const [aArm, bArm] = [personaArm(anchor?.armIdentity), personaArm(after?.armIdentity)]
  if (anchor === null || after === null || aArm === null || bArm === null)
    return skip('the anchor / after-read carry no attested persona arms')
  const p = plan(aArm, bArm, v)
  const custody = p === null ? null : mintedCustody(anchor, aArm, p.name, p.hmac)
  if (p === null || custody === null) return skip('no jar cookie the anchor can mint')
  const [anchorId, afterId] = [String(anchor.exchangeId), String(after.exchangeId)]
  const root = patchExchanges(input, ex =>
    ex.exchangeId === anchorId
      ? { ...ex, wireAuthCustody: custody }
      : ex.exchangeId === afterId
        ? { ...ex, armIdentity: { ...bArm, atoms: p.atoms } }
        : null,
  )
  return done(s, root)
}

const mintAnchorJarCookie =
  (v: V): Mutate =>
  s =>
    mintAnchorJar(s, v)

export const R305_AN_FACTORIES: { readonly [N in R305ANMutatorName]: (v: V) => Mutate } = {
  mintAnchorJarCookie,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 39,
  variants: R305_AN_VARIANTS,
  factories: R305_AN_FACTORIES,
  families: { mintAnchorJarCookie: 'r305_an_anchor_minted_jar_readback' },
} as const satisfies ParameterizedMutatorFamily<R305ANMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
