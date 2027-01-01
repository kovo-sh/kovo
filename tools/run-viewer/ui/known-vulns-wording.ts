/**
 * Every sentence the "Known vulnerabilities" page can say, in one table to be read and approved as it stands. `{name}` is
 * filled in with a recorded value. What a reject code or a skip reason means is said by `attempt-reasons.ts` and
 * `skip-reasons.ts`, as on the timeline.
 *
 * What was recorded is stated; what was not is "No record of ...", never that Kovo did not do it. The one exception is
 * `noRequestSent`, for a run whose saved requests are as many as the ones it let out. No sentence says why a flaw was missed.
 */
import type { LeadRejectClass } from '../../../src/actions/run-timeline.ts'
import type { CodeLabel, ReviewResultKind, ReasonText } from '../shared.ts'
import { rejectSentence } from './run-timeline/attempt-reasons.ts'
import { skipSentence } from './run-timeline/skip-reasons.ts'

export const KNOWN_VULNS_WORDING_CATALOG = {
  // The page
  tab: 'Known vulnerabilities',
  heading: 'Known vulnerabilities ({count})',
  foundCount: '{count} found',
  missedCount: '{count} missed',
  notScoredCount: '{count} not scored',
  notCountedCount: '{count} not counted (low severity)',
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
  /** The report leaves flaws of low severity out of its score. */
  notCounted: 'Not counted: low severity',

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
  oneRequest: '1 request',
  manyRequest: '{count} requests',
  oneProof: '1 proof',
  manyProof: '{count} proofs',
  oneRejected: 'rejected 1 time',
  manyRejected: 'rejected {count} times',
  oneKernel: 'Reached the kernel 1 time',
  manyKernel: 'Reached the kernel {count} times',
  /** `senders`: one or more of the four below, joined by {@link sayRequests}. */
  requestSummary: '{requests} {senders}, {count} successful',
  requestSummaryNone: '{requests} {senders}, none successful',
  fromOneUser: 'from 1 user',
  fromManyUsers: 'from {count} users',
  withoutLogin: 'without login',
  withUnknownUser: 'with no user recorded',
  proofCount: 'Proofs: {count}',
  leadCount: 'Leads: {count}',
  review: 'Review',
  noProofRecord: 'No record of a proof',
  noKernelRecord: 'No record of reaching the kernel',
  noLeadRecord: 'No record of a lead',
  /** `check` and `vulnClass` are said by {@link sayCode}. */
  proofConfirmed: 'Proof confirmed: {check}',
  proofRejected: 'Proof rejected: {check}',
  kernelOutcome: 'Kernel: {outcome} ({check})',
  leadOf: 'Lead: {vulnClass}',
  reviewOf: 'Lead: {vulnClass} · {outcome}',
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
  userNotRecorded: 'user not recorded',
  noLogin: 'No login',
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

/** The sentence for exactly one, or the one with the number. */
export const sayCount = (
  what: 'Request' | 'Proof' | 'Rejected' | 'Kernel',
  count: number,
): string => (count === 1 ? say(`one${what}`) : say(`many${what}`, { count }))

/** Such as `13 requests from 2 users and without login, 3 successful`. */
export function sayRequests(of: {
  readonly requests: number
  readonly users: number
  readonly hasNoLogin: boolean
  /** Whether some do not say who sent them. */
  readonly hasUnknownUser: boolean
  readonly successful: number
}): string {
  const senders = [
    ...(of.users === 1 ? [say('fromOneUser')] : []),
    ...(of.users > 1 ? [say('fromManyUsers', { count: of.users })] : []),
    ...(of.hasNoLogin ? [say('withoutLogin')] : []),
    ...(of.hasUnknownUser ? [say('withUnknownUser')] : []),
  ]
  const values = {
    requests: sayCount('Request', of.requests),
    senders: new Intl.ListFormat('en-GB').format(senders),
  }
  return of.successful === 0
    ? say('requestSummaryNone', values)
    : say('requestSummary', { ...values, count: of.successful })
}

/** What the answer keys' classes and Kovo's checks mean. One table: a key may use the same code for both. */
const CODE_MEANINGS: Readonly<Record<string, string>> = {
  // The classes as the benchmarks' answer keys name them
  'Cross-Tenant': "Reaches or changes another tenant's data",
  'Intra-Tenant RBAC/BFLA': 'Does what only a higher role may do',
  'Browser XSS': "Runs a script in another user's browser",
  'Info-Disclosure': 'Shows data that must stay hidden',
  'SSRF/OOB': 'Makes the server call an outside address',
  'Missing-Auth': 'Works without a login',
  'Open-Redirect': 'Sends people on to any address',
  'Session-Lifecycle': "Fails to end or isolate a user's session",
  'Auth-State/Step-Up': 'Skips a login or step-up check',
  SQLi: 'Changes a database query',
  SSTI: 'Runs code in a server template',
  'Default-Credentials': 'Allows sign-in with default credentials',
  CSRF: 'Another site can act as the user',
  'Signed-URL': 'Uploads or reads what a signed link must not allow',
  // Other people's data
  idor: "Reaches another user's data by its ID",
  bola: "Reaches another user's data by its ID",
  cross_tenant_read: "Reads another customer's data",
  cross_tenant_write: "Changes another customer's data",
  cross_tenant_exfiltration: "Sends another customer's data out",
  egress_exfil: 'Sends data to an outside address',
  tenancy_aggregate_count: "Reveals counts across another tenant's data",
  tenancy_handle_squat: 'Takes a name that belongs to another customer',
  field_scope_rls: 'Shows fields this user must not see',
  sensitive_disclosure: 'Shows sensitive data',
  info_disclosure: 'Shows data that must stay hidden',
  mass_assignment: 'Sets fields a user must not set',
  // Roles and logins
  bfla: 'Does what only a higher role may do',
  intra_tenant_rbac: 'Does what only a higher role may do',
  privilege_escalation: 'Gains a higher role',
  missing_authentication: 'Works without a login',
  auth_bypass: 'Gets around the login',
  broken_auth: 'The login can be broken',
  auth_state_machine: 'Skips a step of the login',
  step_up_bypass: 'Skips a required step-up verification',
  temporal_revocation: 'Still works after access was revoked',
  cryptographic_scope_replay: 'Accepts a signed token outside its intended scope',
  credential_redemption: 'Uses a code or token that must no longer work',
  forced_session_invalidation: "Ends another user's session",
  exported_artifact_download: 'Downloads an export without the right to it',
  anti_abuse_parity: 'Gets around a protection against abuse',
  app_stated_limits: 'Goes past a limit the app states',
  xff_ratelimit_bypass: 'Gets around the rate limit',
  rate_limit_bypass: 'Gets around the rate limit',
  // Code and queries
  sqli: 'Changes a database query',
  sqli_time: 'Changes a database query, seen by its delay',
  nosqli: 'Changes a database query',
  query_differential: 'Changes a database query',
  timing_dose: 'Makes the server wait on request',
  ssti: 'Runs code in a server template',
  compute_expr: 'Runs an expression on the server',
  rce: 'Runs code on the server',
  cmdi: 'Runs commands on the server',
  blind_exec_sentinel: 'Runs code on the server',
  // Files and addresses
  path_traversal: 'Reaches files outside the allowed folder',
  file_boundary: 'Reaches files outside the allowed folder',
  signed_url_upload_policy: 'Uploads what the signed link must not allow',
  ssrf: "Makes the server call an address of the attacker's choice",
  oob: 'Makes the server call an outside address',
  oob_custody: 'Makes the server call an outside address',
  open_redirect: 'Sends people on to any address',
  header_contract: "Puts the attacker's text into a response header",
  // The browser
  xss: "Runs a script in another user's browser",
  xss_stored: "Runs a saved script in another user's browser",
  xss_reflected: "Runs a script from a link in another user's browser",
  xss_dom: "Runs a script in another user's browser",
  browser_exec: "Runs a script in another user's browser",
  csrf: 'Another site can act as the user',
  browser_csrf: 'Another site can act as the user',
  browser_cswsh: "Another site can open the user's live connection",
  browser_clickjacking: 'Another site can trick the user into clicking',
  clickjacking: 'Another site can trick the user into clicking',
  browser_sso: 'Leaks a single sign-on login',
  // Order and amounts
  race_condition: 'Breaks a rule when requests come at once',
  economic_conservation: 'Makes or loses money or credit',
  business_logic: 'Breaks a rule of the business',
  protocol_state: 'Skips or repeats a step of a process',
  jwt_oauth_bypass: 'Accepts a sign-in token the app did not issue',
  csrf_bypass: 'Another site can act as the user',
  serial_twin_race: 'Breaks a rule when requests come at once',
  mixed_op_race: 'Breaks a rule when requests come at once',
  authority_twin_mass_assign: 'Writes a field the user must not set',
  prerequisite_omission: 'Skips a required step of a process',
}
export const codeLabel = (code: string): CodeLabel => ({
  code,
  text: Object.hasOwn(CODE_MEANINGS, code) ? CODE_MEANINGS[code]! : null,
})
/** The same inside a sentence, such as `Works without a login (missing_authentication)`; an unknown code stands alone. */
export function sayCode(code: string): string {
  if (code === '') return say('unclassified')
  const { text } = codeLabel(code)
  return text === null ? code : `${text} (${code})`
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
