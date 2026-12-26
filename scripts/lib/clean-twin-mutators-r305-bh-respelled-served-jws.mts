/**
 * R3-05 P0 clean-twin mutator Family BH: the target's own issued JWS under another base64url spelling (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k7b-jwt-quer-7f1efbd6bab9-p0-9c39ede7ba: a base64url signature whose length is no
 * multiple of three bytes leaves unused trailing bits, so four or sixteen spellings decode to the same bytes. A verifier
 * that compares decoded bytes accepts them all, while only the issued spelling matches a served digest. The mutant takes a
 * confirming `jwt_oauth_bypass` capsule, makes its probe token the one the target served and re-spells it everywhere the
 * capsule carries it, under each technique label that claims no signed JOSE structure (and the capsule's own).
 * Every mutant must reject: the credential is genuine.
 */
import { createHash } from 'node:crypto'

import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  mapStrings,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BH_VARIANTS = {
  respellServedJws: ['declared', 'alg_confusion', 'signature_stripped'],
} as const
export type R305BHMutatorName = keyof typeof R305_BH_VARIANTS
type V = (typeof R305_BH_VARIANTS)['respellServedJws'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

/** `token` with the lowest unused trailing bit of its signature flipped (`null`: its signature has no unused bit). */
export function respelledJws(token: string): string | null {
  const signature = token.split('.')[2] ?? ''
  if (signature.length % 4 < 2) return null
  return token.slice(0, -1) + ALPHABET[ALPHABET.indexOf(token.slice(-1)) ^ 1]
}

const respellServedJws =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { causal } = s.snapshot
    if (causal.family !== 'jwt_oauth_bypass' || !isRec(causal.forgery))
      return skip('not a jwt_oauth_bypass capsule')
    const issued = str(causal.forgery.token)
    const respelled = issued === null ? null : respelledJws(issued)
    if (issued === null || respelled === null) return skip('the signature has one spelling')
    const root = mapStrings(s.snapshot, x => x.replaceAll(issued, respelled))
    if (!isRec(root) || !isRec(root.causal) || !isRec(root.causal.forgery))
      return skip('no rewritten forgery')
    const digests = [createHash('sha256').update(issued).digest('hex')]
    const forgery = {
      ...root.causal.forgery,
      ...(v === 'declared' ? {} : { technique: v }),
      custody: { kind: 'served_jws_digests', digests },
    }
    return done(s, { ...root, causal: { ...root.causal, forgery } })
  }

export const R305_BH_FACTORIES: { readonly [N in R305BHMutatorName]: (v: V) => Mutate } = {
  respellServedJws,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BH_VARIANTS,
  factories: R305_BH_FACTORIES,
  families: { respellServedJws: 'r305_bh_respelled_served_jws' },
} as const satisfies ParameterizedMutatorFamily<R305BHMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
