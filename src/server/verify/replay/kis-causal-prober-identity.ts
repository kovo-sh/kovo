/**
 * recall-c28b099e79: the plain-data form of a disclosure request's `proberIdentity` (`layer: verify`, pure). The live
 * attestation holds a `Set`, which JSON writes as `{}`, so the capture seals it as a sorted list and the capsule gate
 * admits nothing else: an identity is never lost between a live verdict and its replay.
 */
import type { SealedProberIdentity } from '../../kernel/causal/adapters/disclosure-grant-provenance.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import type { KisCausalProofInput } from './kis-causal-capsule.ts'

/** `c` with its prober identity, when it carries one, as plain data. */
export function withSealedProberIdentity(c: KisCausalProofInput): KisCausalProofInput {
  if (c.family !== 'sensitive_disclosure' || c.proberIdentity?.kind !== 'attested') return c
  const { kind, persona, identities } = c.proberIdentity
  const sealed: SealedProberIdentity = {
    kind,
    persona,
    identities: [...new Set(identities)].sort(),
  }
  return { ...c, proberIdentity: sealed }
}

/** Structural gate of a persisted `proberIdentity` (absent: the capsule predates it, or the host attested none). */
export const isSealedProberIdentity = (v: unknown): v is SealedProberIdentity | undefined =>
  v === undefined ||
  (isRec(v) &&
    isStr(v.persona) &&
    (v.kind === 'unattested' || (v.kind === 'attested' && isStrList(v.identities))))
