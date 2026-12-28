/**
 * Every sentence the "Known vulnerabilities" page can say, in one table to be read and approved as it stands. `{name}` is
 * filled in with a recorded value. What a reject code or a skip reason means is said by `attempt-reasons.ts` and
 * `skip-reasons.ts`, as on the timeline.
 *
 * What was recorded is stated; what was not is "No record of ...", never that Kovo did not do it. The one exception is
 * `noRequestSent`, for a run whose saved requests are as many as the ones it let out. No sentence says why a flaw was missed.
 */
import type { LeadRejectClass } from '../../../src/actions/run-timeline.ts'
import type { ReviewResultKind, ReasonText } from '../shared.ts'
import { rejectSentence } from './run-timeline/attempt-reasons.ts'
import { skipSentence } from './run-timeline/skip-reasons.ts'

export const KNOWN_VULNS_WORDING_CATALOG = {
  // The page
  tab: 'Known vulnerabilities',
  heading: 'Known vulnerabilities ({count})',
  foundCount: '{count} found',
  missedCount: '{count} missed',
  notScoredCount: '{count} not scored',
  loading: 'Loading…',

  // Notices about the whole run
  keyNewerThanRun: 'Answer key from {date}, newer than this run',
  unroutedProof: '1 proof does not say which route it hit',
  unroutedProofs: '{count} proofs do not say which route they hit',
  kernelRecordsLost: 'Kernel records that could not be saved in this run: {count}',
  reportUnreadable: 'The run’s report.json could not be read.',
  reportOtherRun: 'The run’s report.json does not name this run.',

  // Found or missed, as the run's own report.json says
  found: 'Found',
  foundByReview: 'Found by the review (advisory)',
  missed: 'Missed',
  notScored: 'Not scored',

  // The headline of one flaw: the furthest step with a record
  furthestRequest: 'Furthest step on record: a request',
  furthestProof: 'Furthest step on record: a proof',
  furthestKernel: 'Furthest step on record: the kernel',
  furthestLead: 'Furthest step on record: a lead',
  furthestReview: 'Furthest step on record: a review',
  noRequestSent: 'No request was sent',
  noRequestRecord: 'No record of a request',

  // Notices about one flaw
  sharedRoute: 'Shares its route with {others}; the records cannot tell them apart.',
  matchingUnavailable:
    'Matching is not available for this single-address API without a recorded operation name.',

  // What the records hold for one flaw
  requestCount: 'Requests: {count}',
  proofCount: 'Proofs: {count}',
  kernelCount: 'Kernel records: {count}',
  leadCount: 'Leads: {count}',
  noProofRecord: 'No record of a proof',
  noKernelRecord: 'No record of reaching the kernel',
  noLeadRecord: 'No record of a lead',
  proofConfirmed: 'Proof confirmed ({check})',
  proofRejected: 'Proof rejected ({check})',
  kernelOutcome: 'Kernel: {outcome} ({check})',
  leadOf: 'Lead ({vulnClass})',
  leadNotPlanned: 'No record of a review',
  planNotRecorded: 'What the review did with each lead: not recorded for this run',
  reviewPassSkipped: 'The review did not start',
  unclassified: 'unclassified',

  // How the review of one lead ended
  flaw_seen_live: 'Upheld: a flaw seen in live traffic (advisory)',
  flaw_source_only: 'Upheld: a flaw in the source only (advisory)',
  no_violation: 'Cleared: no violation',
  not_enough_evidence: 'Not enough evidence',
  verdict_dropped: 'The verdict was dropped',
  skipped: 'Skipped',
  merged: 'Merged into another lead',
  failed_unusable_reply: 'The review gave no usable reply',
  failed_budget: 'The review ran out of budget',
  failed_model: 'The review’s model call failed',
  failed_request_size: 'The review’s request was too large to send',
  failed_host: 'The review failed',
  failed_timeout: 'The review ran out of time',
  interrupted: 'The review was interrupted',
  not_reached: 'No record of a review',
  running: 'The review is under way',
  did_not_finish: 'No record of how the review ended',
  reviewedTwice: 'Reviewed twice',

  // Requests and what surrounds them
  personaNotRecorded: 'persona not recorded',
  /** The host and the root agent send under one name, and nothing else says which it was. */
  runSession: 'Run session (host or root agent)',
  agentNotRecorded: 'Agent not recorded',
  kernelChecked: 'kernel: {outcome}',
  kernelEvidence: 'evidence in a kernel record',
  openReview: 'Open the review',
  showRequest: 'Show request',
  similarRoutes: 'Similar routes (not counted above)',
  similarRoute: '{route}: {count}',

  // The answer
  showAnswer: 'Show the answer',
  answer: 'Answer',
  solutionLinkedByRoute: 'Linked by route, not by ID',
  solutionNotConfirmed: 'Solution not confirmed for this flaw',
  noAnswer: 'The answer key has no solution text for this flaw.',
  severity: 'Severity',
  vulnClass: 'Class',
  expectedCheck: 'Expected check',
  routes: 'Routes',
  parameter: 'Parameter',

  // One request and its answer
  exchange: 'Request and response',
  requestBody: 'Request body',
  responseBody: 'Response body',
  noRequestBodyRecord: 'No record of a request body',
  noResponseBodyRecord: 'No record of a response body',
  emptyResponseBody: 'The response had no body.',
  bodyNotText: 'This body is not text, so it is not shown.',
  bodyFileMissing: 'The saved body is missing from this copy.',
  bodyFirstPart: 'Only the first part of this body is in this copy.',
} as const satisfies Readonly<Record<string, string>> & Readonly<Record<ReviewResultKind, string>>

type Catalog = typeof KNOWN_VULNS_WORDING_CATALOG
type NamesIn<Text extends string> = Text extends `${string}{${infer Name}}${infer Rest}`
  ? Name | NamesIn<Rest>
  : never
type Values<Key extends keyof Catalog> = [NamesIn<Catalog[Key]>] extends [never]
  ? []
  : [values: Readonly<Record<NamesIn<Catalog[Key]>, string | number>>]

/** The catalog's sentence with its values filled in; one that is left out does not compile. */
export function say<Key extends keyof Catalog>(key: Key, ...[values]: Values<Key>): string {
  const given: Readonly<Record<string, string | number>> = values ?? {}
  return KNOWN_VULNS_WORDING_CATALOG[key].replace(/\{(\w+)\}/g, (_, name: string) =>
    String(given[name]),
  )
}

/** A code no registry knows is shown as itself, marked as such. */
export const rejectReason = (code: string, known: LeadRejectClass | undefined): ReasonText => ({
  code,
  text: rejectSentence(known) ?? say('unclassified'),
})
export const skipReason = (code: string): ReasonText => ({
  code,
  text: skipSentence(code) ?? say('unclassified'),
})
