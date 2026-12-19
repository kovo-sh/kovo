/**
 * The raw path-segment, persona + tenant and bound-operation helpers the tenancy created-id oracles share. OB-B2: the
 * COHORT-B-N3-HTML-PEER owner-exclusive denial witness (and its N3-302 forbidden redirect follow) moved to the k2 PRG
 * leg (`peerDenials`, `src/server/kernel/support/object-binding-prg-arms.ts`), which reads it on the sealed ledger alone.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { normStr } from '../support/tenant-identity.ts'

/** Non-empty path segments of a request target (query / fragment dropped). */
export const pathSegments = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
export const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
/** Same principal: persona + tenant. */
export const sameOwner = (a: FactExchange, b: FactExchange): boolean =>
  normStr(a.actorPersona) === normStr(b.actorPersona) && normStr(a.tenant) === normStr(b.tenant)
/** `cited` binds `claim`'s decoded operation and origin through the kernel evidence-binding layer. */
export const sameBoundOperation = (claim: FactExchange, cited: FactExchange): boolean =>
  bindEvidence([
    operationRequirement(claim, cited),
    { dimension: 'origin', claim: claim.origin, citation: cited.origin },
  ]).bound
