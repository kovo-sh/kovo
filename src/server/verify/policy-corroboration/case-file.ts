/**
 * The Tier 2 Judged Defense-Attorney's case file, behind one import path: what a review is asked (`review-standard.ts`),
 * the blinded document of one open lead (`case-doc.ts`) and its printed text (`case-text.ts`).
 */
export { DEFENSE_ATTORNEY_SYSTEM_PROMPT, UNTRUSTED_DATA_RULE } from './review-standard.ts'
export { defenseCaseDocOf, routedCaseLeadOf } from './case-doc.ts'
export type {
  CaseActorOrder,
  CaseExchangeRow,
  CaseIdentityRead,
  CaseOwnerIdentityRead,
  CasePreWriteOwner,
  DefenseCaseDoc,
  DefenseCaseInput,
} from './case-doc.ts'
export { projectDefenseCaseFile } from './case-text.ts'
export type { CaseObservedDenial, CaseObservedExchange, CaseParty } from './case-denial-lines.ts'
export { WIRE_READING_GUIDE } from './verdict-facts-shared.ts'
export {
  probeObjectSiblingDenied,
  shownDenialKeysOf,
  shownIdentityKeysOf,
  shownSiblingsOf,
} from './sibling-facts.ts'
export type {
  CaseLead,
  ObservedDenialFact,
  ObservedExchangeFact,
  RoutedCaseLead,
  ShownSiblings,
} from './sibling-facts.ts'
