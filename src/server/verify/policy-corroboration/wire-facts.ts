/**
 * The ONE set of principal / object facts the Tier 1.5 lead selector (`lead-admission.ts`), the `$0` thin wire
 * (`thin-wire-effect.ts`) and the case file (`case-file.ts`) read off a sealed Kernel-Input Snapshot. Pure over recorded host
 * facts: zero I/O, zero wordlists; every ambiguity resolves to "no restriction credit".
 *
 *   - `isAnonymousKisFact`: who sent it (a prove round seals its anonymous arm under the reserved `anonymous` handle
 *     with no `isAnonymous` flag, so every reader must share this predicate);
 *   - `servesAnonymously` / `publicServeRefutes`: what makes an access-control / tenancy object public;
 *   - `dominatesOnWire`: whether the recorded wire itself ranks one principal above another (never a config role);
 *   - `wirePeerDenialsOf`: the only same-operation refusals that restrict the probe actor (same concrete object, same
 *     known tenant, a peer the wire ranks above the actor, or an equal of an actor the wire proves restricted);
 *   - `mintsOf` / `leafCarries`: whose host mint a response leaf carries;
 *   - `priorRunExchangesOf`: the run-wide exchanges (possible grants) that touch the probed object or its actor.
 *
 * The readings live in five siblings, and this file re-exports every public one: `wire-request.ts` (sender, operation,
 * object), `wire-answer.ts` (outcome, leaves, refusals), `wire-public-serving.ts`, `wire-peer-rank.ts` and
 * `wire-prior-run.ts` (mints, prior run). No sibling imports this file.
 */
export {
  isAnonymousKisFact,
  isOwnAnswer,
  decodedRequestOf,
  reviewedOperationOf,
  operationKeyOf,
  isSameOperation,
  sameOperationFactsOf,
  pathAndQueryOf,
  principalOf,
  mintedValuesOf,
  maskMinted,
  objectArgsOf,
  probedObjectOf,
  restWitnessArgsKeyOf,
  argumentValuesOf,
  namesProbedObject,
  graphqlDocumentsOf,
  namesNoObject,
  requestTextOf,
  mayNameSameObject,
} from './wire-request.ts'
export type { Principal, ProbedObject } from './wire-request.ts'
export {
  outcomeExchangeOf,
  statusMayHaveLanded,
  isAnonymousLoginBounce,
  isLoginBounce,
  responseLeavesOf,
  emptyJsonRootOf,
  isTypedForbiddenFact,
  isRefusedProbe,
  statesDataFreeRefusal,
  stateLeavesOf,
  servedReadingOf,
  allStateLeavesOf,
  leafCarries,
} from './wire-answer.ts'
export type { StateReading } from './wire-answer.ts'
export {
  servesAnonymously,
  servesWithoutCredential,
  publicServeRefutes,
  objectExposureOf,
  anonymousServesOf,
  bareRefusalOf,
  probedObjectServedAnonymously,
  servesProbeAnonymously,
} from './wire-public-serving.ts'
export {
  isTypedRefusalOfProbe,
  isPolicyRefusalOf,
  carriesSameHeaders,
  comparableHeadersOf,
  dominatesOnWire,
  isRestrictedOnWire,
  rankingReadsOf,
  isConfiguredEqual,
  wirePeerDenialsOf,
} from './wire-peer-rank.ts'
export {
  EFFECT_MINT,
  mintsOf,
  ownDataHandlesOf,
  claimReferencedIds,
  probeReachOf,
  priorRunExchangesOf,
} from './wire-prior-run.ts'
export type { ProbeReach, PriorRunExchanges } from './wire-prior-run.ts'
