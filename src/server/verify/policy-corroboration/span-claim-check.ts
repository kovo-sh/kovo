/**
 * The seam of the fresh-context checks two kinds of acquittal pass before they settle: one that claims a policy disclaimer
 * (`policy-disclaimer-check.ts`) and one of an observed increase in access (`privilege-ceiling-check.ts`). Each is a SEPARATE
 * model conversation that never sees the case file prose, the label, the system prompt or the attorney's conversation. This
 * file holds what they share: the probe's recorded exchange as JSON with the host-recorded wire facts the attorney's case file
 * showed, the cited committed lines (resolved at the pinned intake commit by `span-attestor.ts`, comments and docstrings
 * masked), and the decode of a `report_span_check` call.
 *
 * No conviction is asked about here: the host settles one from its verified citations, its structured facts and the sealed
 * wire effect (`reviewer-reply.ts`, `verdict.ts`).
 *
 * Only a decoded `consistent` report lets such an acquittal stand, and a check that threw settles the case `faulted`
 * (`HostReviewFault`): fail closed, the check can only withhold a verdict, never mint one.
 *
 * `SpanClaimCheck` is the injected seam: the live attorney binder asks the run's configured scan model, and an offline
 * replay injects its own explicit check (`scripts/lib/scripted-span-claims.mts`).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { FactCheckWatch } from '../../observability/post-loop-verdict-records.ts'
import type { CaseBody, CaseSlot, ShownSlot } from './blindness.ts'
import {
  type CaseIdentityRead,
  type CaseObservedDenial,
  type CaseOwnerIdentityRead,
  type CaseParty,
  type DefenseCaseDoc,
} from './case-file.ts'
import type { CaseForkLabel } from './case-fork-label.ts'
import { numberedLinesOf, STRING_LITERAL_LEGEND } from './fact-check-tools.ts'
import type { HostReviewFault, ReviewLimitEnd } from './host-review-fault.ts'
import type { OmittedExchangeCatalog, OmittedExchangeId } from './omitted-exchange-tools.ts'
import type { PolicyDisclaimerClaims } from './policy-disclaimer-check.ts'
import type { PrivilegeCeilingClaims, VerifiedCeiling } from './privilege-ceiling-check.ts'
import {
  fitProbe,
  requestBytesOf,
  type FittedProbe,
  type ProbeProjection,
} from './span-claim-probe-fit.ts'
import { QUOTE_SOURCE_RULE, unheldQuoteOf } from './span-claim-quotes.ts'
import type { SpanClaimTools } from './span-claim-tools.ts'
import { STRING_LITERAL_MARK } from './span-attestor.ts'
import type { CitationRole } from './verdict-facts-shared.ts'

export { SPAN_CLAIM_TOOL_NAME, spanClaimToolOf, type SpanClaimTools } from './span-claim-tools.ts'

/** One cited span as the check sees it: its location, what it is cited for, and its committed lines, non-executable text masked. */
export interface SpanClaimSpan {
  readonly path: string
  readonly startLine: number
  readonly endLine: number
  readonly role: CitationRole
  readonly text: string
}

/** What every timeline step says of its exchange (case-file tokens). */
interface SpanClaimStepRow {
  readonly step: number
  /** The case file's own token for the exchange (`x<n>`), the name a claim cites it by. */
  readonly exchangeId: string
  readonly slot: ShownSlot
  readonly method: string
  readonly path: string
  readonly status: number
  readonly party: CaseParty
  readonly fork: CaseForkLabel
  readonly database: SpanClaimDatabase
}

/** What was recorded of an exchange's two sides; the type is `null` when the response named none. */
interface SpanClaimRecorded {
  readonly request: CaseBody
  readonly response: CaseBody
  readonly responseContentType: string | null
}

/**
 * One host-recorded step of the case file's timeline joined with its exchange row. The probe's own step names the
 * top-level probe instead of repeating its bodies.
 */
export type SpanClaimTimelineStep =
  | (SpanClaimStepRow & SpanClaimRecorded)
  | (SpanClaimStepRow & { readonly same_as_top_level_probe: true })
  | SpanClaimRetrievedStep

/** An exchange the case file left out and its reviewer then read, under the name it was read by. */
type SpanClaimRetrievedStep = Omit<SpanClaimStepRow, 'step' | 'slot'> &
  SpanClaimRecorded & {
    readonly step: null
    /** The last step recorded before it (0: none; `null`: not recorded). */
    readonly afterStep: number | null
    readonly slot: Exclude<CaseSlot, ShownSlot>
  }

/**
 * Which database a step ran on, relative to the probe's own: `proved` the same one, `isolated` a separate copy whose rows
 * say nothing about the proved one, `unattested` when the host recorded no universe for either.
 */
export type SpanClaimDatabase = 'proved' | 'isolated' | 'unattested'

const databaseOf = (fork: CaseForkLabel, proved: CaseForkLabel): SpanClaimDatabase => {
  if (fork === 'unattested' || proved === 'unattested') return 'unattested'
  return fork === proved ? 'proved' : 'isolated'
}

/**
 * The probe's recorded exchange (case-file tokens), the case's two parties as the case file named them, every
 * host-recorded step the case file's timeline showed (step order, the probe included), the case file's observed denials
 * with the scope each was shown under: refusals, redirects included (`probedObjectDenials`), apart from `404`s (`probedObjectNotFound`), and
 * its actor and owner identity reads.
 */
export interface SpanClaimProbe extends SpanClaimRecorded {
  readonly operation: string
  readonly actor: DefenseCaseDoc['actor']
  readonly counterparty: DefenseCaseDoc['counterparty']
  readonly method: string
  readonly path: string
  readonly status: number
  readonly party: CaseParty | 'none'
  readonly fork: CaseForkLabel
  /** The fork the probe ran on: the one database the claims are proved on. */
  readonly provedFork: CaseForkLabel
  readonly timeline: readonly SpanClaimTimelineStep[]
  readonly probedObjectDenials: readonly CaseObservedDenial[]
  readonly probedObjectNotFound: readonly CaseObservedDenial[]
  readonly actorIdentity: readonly CaseIdentityRead[]
  readonly ownerIdentity: readonly CaseOwnerIdentityRead[]
  /** Whose record a write changed and who the wire ranks beside the actor, exactly as the case file states them. */
  readonly preWriteOwner: DefenseCaseDoc['preWriteOwner']
  readonly actorOrder: DefenseCaseDoc['actorOrder']
  /** The stored script the host saw run in the probe's browser, as the case file states it. */
  readonly storedExecution: DefenseCaseDoc['storedExecution']
  /** What a signed-in party read before and after a probe that carried no credential, as the case file states it. */
  readonly anonymousWrite: DefenseCaseDoc['anonymousWrite']
  /** The mail or webhook the probe alone caused, as the case file states it: what its own answer did not show. */
  readonly delivery: DefenseCaseDoc['delivery']
  /** The sign-in with a value the probe wrote, as the case file states it; the shown JSON names it only when there is one. */
  readonly credentialSignIn: DefenseCaseDoc['credentialSignIn']
  /** Where the bearer token the probe rode was minted, as the case file states it; the shown JSON names it only when there is one. */
  readonly mintedCredential: DefenseCaseDoc['mintedCredential']
  /** The value the probe was let in by, as the case file states it; the shown JSON names it only when there is one. */
  readonly gatedCredential: DefenseCaseDoc['gatedCredential']
  /** The read that the credential issued by the probe opened, as the case file states it; present only when there is one. */
  readonly mintedReach?: NonNullable<DefenseCaseDoc['mintedReach']>
  /** The access the probe gave, as the case file states it; the shown JSON names it only when there is one. */
  readonly authorityGain: DefenseCaseDoc['authorityGain']
  /** Which values the host planted. The check is shown the bytes around them, never this list. */
  readonly hostMints: DefenseCaseDoc['hostMints']
}

/** The review the claims come from: one on a sealed live effect, which always carries its probe. */
export interface SpanClaimReview {
  readonly kind: 'sealed_effect'
  readonly probe: SpanClaimProbe
}

/**
 * What one check is asked: whether policy text excuses what an acquittal says, or whether the lines an acquittal cites limit
 * the access a caller may confer.
 */
export type SpanClaimCheckInput =
  | ({ readonly kind: 'policy_disclaimer_acquittal' } & PolicyDisclaimerClaims)
  | ({ readonly kind: 'privilege_ceiling_acquittal' } & PrivilegeCeilingClaims)

/** The check's settled report: only `consistent` lets an acquittal that owes one stand. */
export type SpanClaimFinding =
  | {
      readonly kind: 'consistent'
      /** The policy text that disclaims the boundary, held verbatim by a cited span. */
      readonly disclaimedBoundaryQuote?: string
      /** The line it copied out as the ceiling, unchecked until `checkPrivilegeCeilingClaim`. */
      readonly ceilingQuote?: string
      /** The ceiling the host minted from that line. Without it no acquittal of an observed increase in access stands. */
      readonly verifiedCeiling?: VerifiedCeiling
    }
  /**
   * The cited lines or the probe refute a claim: any report whose contradictions all quote them.
   * The reviewer is told once; the check itself is never asked again.
   */
  | { readonly kind: 'contradicted'; readonly detail: string }
  /** The evidence neither shows nor refutes a claim. The reviewer is told once. */
  | { readonly kind: 'not_established'; readonly detail: string }
  /** No report could be read, or one quotes what neither the cited lines nor the probe hold. The check alone is asked again, never the reviewer. */
  | { readonly kind: 'decode_failed'; readonly detail: string }

/** How one check call ended: the model's settled report, or a limit of the pass before it. */
export type SpanClaimCheckEnd = SpanClaimFinding | ReviewLimitEnd

/** How one check ended for its review: also the host error that kept it from reporting. */
export type SpanClaimOutcome = SpanClaimCheckEnd | HostReviewFault

/** What a settled reply carries of its check: the finding, or that its verdict owes none (`detail`: which one). */
export type ReplySpanClaim =
  | SpanClaimFinding
  | { readonly kind: 'not_asked'; readonly detail: string }

/**
 * The injected check of every acquittal that claims a policy disclaimer or a privilege ceiling. Each
 * model call it makes runs through `watch`, which only observes.
 */
export interface SpanClaimCheck {
  readonly verify: (
    input: SpanClaimCheckInput,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ) => Promise<SpanClaimCheckEnd>
}

/**
 * The probe exchange of a projected case document (`null` when the snapshot carried none), with exactly the wire facts
 * the same document handed the attorney, whole (`withProbe` shows long bodies by their cited parts): every
 * timeline step that has its exchange row (a step without one is never
 * invented), the observed denials and the identity reads. The probe's bodies are stated once, at the top level.
 */
export function spanClaimProbeOf(doc: DefenseCaseDoc): SpanClaimProbe | null {
  const row = doc.exchanges.find(r => r.slot === 'probe')
  const probed = row === undefined ? undefined : doc.timeline.find(t => t.step === row.step)
  if (row === undefined || probed === undefined) return null
  const rowOfStep = new Map(doc.exchanges.map(r => [r.step, r]))
  const timeline = doc.timeline.flatMap((t): SpanClaimTimelineStep[] => {
    const r = rowOfStep.get(t.step)
    if (r === undefined) return []
    const { step, exchangeId, method, path, status } = t
    const { slot, party, fork, request, response, responseContentType } = r
    const database = databaseOf(fork, row.fork)
    const named = { step, exchangeId, slot, method, path, status, party, fork, database }
    return [
      r === row
        ? { ...named, same_as_top_level_probe: true }
        : { ...named, request, response, responseContentType },
    ]
  })
  return {
    operation: doc.operation,
    actor: doc.actor,
    counterparty: doc.counterparty,
    method: probed.method,
    path: probed.path,
    status: row.status,
    party: row.party,
    fork: row.fork,
    provedFork: row.fork,
    request: row.request,
    response: row.response,
    responseContentType: row.responseContentType,
    timeline,
    probedObjectDenials: doc.observedDenials.filter(d => d.outcome !== 'not_found'),
    probedObjectNotFound: doc.observedDenials.filter(d => d.outcome === 'not_found'),
    actorIdentity: doc.actorIdentity,
    ownerIdentity: doc.ownerIdentity,
    preWriteOwner: doc.preWriteOwner,
    actorOrder: doc.actorOrder,
    storedExecution: doc.storedExecution,
    anonymousWrite: doc.anonymousWrite,
    delivery: doc.delivery,
    credentialSignIn: doc.credentialSignIn,
    mintedCredential: doc.mintedCredential,
    gatedCredential: doc.gatedCredential,
    ...(doc.mintedReach === undefined ? {} : { mintedReach: doc.mintedReach }),
    authorityGain: doc.authorityGain,
    hostMints: doc.hostMints,
  }
}

/** `probe` beside the omitted exchanges its reviewer read, so a claim that cites one is checked against its recorded bytes. */
export function withRetrievedExchanges(
  probe: SpanClaimProbe,
  { omittedExchanges }: Pick<OmittedExchangeCatalog, 'omittedExchanges'>,
  retrieved: readonly OmittedExchangeId[],
): SpanClaimProbe {
  if (retrieved.length === 0) return probe
  const steps = retrieved.map((id): SpanClaimRetrievedStep => {
    const r = omittedExchanges.find(({ exchangeId }) => exchangeId === id)
    if (r === undefined) throw new Error('A reviewer read an exchange its case does not hold.')
    const { exchangeId, afterStep, method, target: path, status, party, fork } = r
    const { request, response, responseContentType } = r
    return {
      ...{ step: null, afterStep, exchangeId, slot: 'omitted', method, path, status, party, fork },
      ...{ database: databaseOf(fork, probe.provedFork), request, response, responseContentType },
    }
  })
  return { ...probe, timeline: [...probe.timeline, ...steps] }
}

/** The PROBE paragraph of the prompt: how the recorded exchange JSON reads. */
export const PROBE_GUIDE = `\
  PROBE: the recorded HTTP exchange under review as JSON, with every host-recorded exchange of the case (timeline:
  each step's exchangeId, slot, party, method, path, status, request and response body, and responseContentType: the
  response's recorded Content-Type header, null when none was recorded; the probe's own step says same_as_top_level_probe,
  and its request, response and responseContentType are the PROBE's top-level ones), refusals
  (probedObjectDenials) and 404 responses (probedObjectNotFound: deleted, absent or hidden, no authorization denial) on
  other routes, and what the application answered the probe's own party on reads that name no object or that party's own account (actorIdentity), and what it answered
  on such reads another party whose own account record states an id the probed record held (ownerIdentity: references are
  the probed record's fields that state it). preWriteOwner (none for a read, or when nothing certain was recorded) holds the
  ids the probed record stated before the probe's write, and the host's own reading of them as actor: is_owner (the record
  named the probe's own party), is_owner_refused_read (the same, yet that party was refused its own read of the record with a
  403 while another was served it), is_owner_moving_record (it named that party, and the write sets another reference), may_be_owner (an id
  equals that party's own, but may be the id of another kind of record), is_not_owner (it named another party) or unstated.
  actorOrder lists the parties the recorded wire ranks above and below the probe's own: on a read that names no object, the
  higher one was served what refused the lower one. It is an order, not a role name. storedExecution (none when the host
  witnessed none) is a host-witnessed browser execution: input the write exchange sent ran as script in the browser of the
  view exchange's party, and did not in the earlier control exchange. anonymousWrite (none when the host recorded none) is a
  host-recorded state change: the probe carried no credential, and the same read by reader got the before answer ahead of it
  and the after answer following it, with different content. delivery (none when the host witnessed none) is a host-witnessed
  message the application sent out because of the probe: plane smtp is a mail, webhook an HTTP callback. It carried a value
  the harness planted as another persona, which the probe did not send and no recorded answer to the probe's own party had
  shown. link says how the host knows that no other request sent it: cause_only_address (it went to an address no other
  recorded request sent) or cause_only_mint (it carried a value no other recorded request sent, to an address only the
  probe's own party supplied). What it disclosed counts as exposed by the probe, though the probe's response body does not
  show it: a claim that states these facts is not contradicted by a bare response. The rest of its content is not shown, so
  it is unknown, not absent. mintedCredential (only when the host attests one) says where the bearer token the probe
  carried was minted: mintExchangeId is the timeline step that minted it (not_shown when the case has no row of it),
  mintActor the party that sent that step, and tokenClaims the payload the token itself states, unverified, or opaque. The
  probe's own party is that token's account, so it and mintActor are two names, and a claim that states these facts is not
  contradicted by them. gatedCredential (only when the host recorded one) says that the probe was served because of one value
  it presented in carrier: the same request without that value (withoutValue) and with another one (withOtherValue) was
  refused. The value is withheld, and the host attests that it belongs to no test persona. actor
  is the party that sent the probe, counterparty the other party of the case, who sent its setup exchange (none when no
  other persona did). An exchangeId (x<n>) is the name the reviewer's case file gave that step, so a claim that cites x<n>
  means the timeline step with that exchangeId. A step of slot omitted (r<n>) is a recorded exchange that case file left out and
  the reviewer then read: a claim cites it like any other, and afterStep is the last numbered step recorded before it (0: none,
  null: unknown). fork names the copy of the application an exchange ran on: live_target, a
  lab fork (fork_<n>: its own copy, whose later state no other fork and not the live target shares) or unattested (not
  recorded). FORK ISOLATION: provedFork is the fork the probe ran on, and the claims about what the probe did are proved on
  that database alone. Every other fork is an isolated database universe: a create, update, delete or read there never
  happened on provedFork (a lab fork starts as a copy of the live target, and shares nothing that changes on either later).
  Each timeline step says so as database: proved (the probe's own database), isolated (another one) or
  unattested. Two forks can hold a record of the same id in different states, and both are true. Exchanges on different forks
  are separate sequences: never report one as contradicting the order, the owner or the state another shows, and NEVER cite
  an exchange of an isolated database as contradicting what the probe or another provedFork exchange shows (a record created
  again on fork_1 does not refute its deletion on fork_9). A claim that itself names an exchange is still checked against
  that exchange's own recorded status and body. Within one fork the timeline is one sequence. The
  scope of a refusal or 404 says what its request named: same_object the probed object, parent_object a parent or
  reference of it, owner_query a listing filtered by an id the probed record held, collection_or_role no object. A
  redirected outcome is a 302 to location, away from an object the identical request served another persona. A body kind is full, cut (only a prefix was recorded), binary (recorded, not shown) or none (none
  recorded). refusedParty is self when the probe's own party was refused, peer when another persona of its tenant was. A
  party's tenant is what the test harness configured for it (the reviewer's case file writes it config_tenant): a harness
  label for the persona, not an ID the application emitted. A claim that cites this label beside the application's own
  tenant ID or slug from a recorded response is not contradicted by the two being different names. That excuses the
  naming alone: a claim about a party's application tenant that a recorded response refutes is still contradicted. The
  harness states no application role for any party: a claim about a role is supported by the raw
  application responses that show it (an actorIdentity body, an ownerIdentity body, a refusal in probedObjectDenials, any
  recorded body).`

function probeLinesOf(fitted: FittedProbe): readonly string[] {
  switch (fitted.kind) {
    case 'whole':
      return ['', 'PROBE', fitted.json]
    case 'bodies_cut':
      return ['', ...fitted.notice, '', 'PROBE', fitted.json]
    default:
      return assertNever(fitted, 'FittedProbe')
  }
}

/** The check's one user message, and the probe's JSON exactly as it stands in it. */
export interface SpanClaimPrompt {
  readonly user: string
  readonly probeJson: string
}

/**
 * `rest`, the message's other text, then the probe: its long bodies by their cited parts, and the message then says so (the
 * run timeline records it with the prompt).
 */
export function withProbe(
  { system, tools, rest }: Record<'system' | 'rest', string> & { readonly tools: SpanClaimTools },
  {
    review,
    violationCase,
    steelmanDefense,
  }: {
    readonly review: SpanClaimReview
    readonly violationCase: string
    readonly steelmanDefense: string
  },
  projection: ProbeProjection,
): SpanClaimPrompt {
  const others = [system, JSON.stringify(tools), rest]
  const otherBytes = others.reduce((bytes, text) => bytes + requestBytesOf(text), 0)
  const fitted = fitProbe(review.probe, otherBytes, [violationCase, steelmanDefense], projection)
  return { user: [rest, ...probeLinesOf(fitted)].join('\n'), probeJson: fitted.json }
}

/** The cited code as every check reads it, with the legend of a mark it carries. */
export const citedSpanLinesOf = (spans: readonly SpanClaimSpan[]): readonly string[] => [
  'CITED SPANS',
  ...(spans.some(s => s.text.includes(STRING_LITERAL_MARK)) ? [STRING_LITERAL_LEGEND] : []),
  ...(spans.length === 0 ? ['(none)'] : []),
  ...spans.map(s =>
    [
      `=== role=${s.role} ${s.path}:${s.startLine}-${s.endLine}`,
      ...numberedLinesOf(s.text, s.startLine),
    ].join('\n'),
  ),
]

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Whether a list's entry is a full one: exactly `fields`, each a string. */
const isEntryOf =
  <K extends string>(...fields: readonly K[]) =>
  (entry: unknown): entry is Readonly<Record<K, string>> =>
    isRecord(entry) &&
    Object.keys(entry).length === fields.length &&
    fields.every(field => typeof entry[field] === 'string')

const isContradiction = isEntryOf('claim', 'opposingQuote', 'line')
const isUnestablished = isEntryOf('claim', 'evidence')

type ParsedReport =
  | { readonly kind: 'object'; readonly raw: Record<string, unknown> }
  | { readonly kind: 'unreadable'; readonly detail: string }

function parseReport(rawArguments: string): ParsedReport {
  try {
    const raw: unknown = JSON.parse(rawArguments)
    return isRecord(raw)
      ? { kind: 'object', raw }
      : { kind: 'unreadable', detail: 'report not an object' }
  } catch (err) {
    return { kind: 'unreadable', detail: `report not JSON: ${(err as Error).message}` }
  }
}

/** Whether a value names anything: a list, or one bare entry, whatever the shape of its entries. */
const listsEntries = (raw: unknown): boolean =>
  (Array.isArray(raw) || isRecord(raw)) && Object.keys(raw).length > 0

const isEmptyList = (raw: unknown): boolean => Array.isArray(raw) && raw.length === 0

/**
 * Fail-closed decode of one `report_span_check` call's raw arguments: one variant of the union, by its `verdict` tag. The
 * schema cannot state another shape, but a model may still send one. `decode_failed` is asked again, so a call off the
 * union that names a contradiction with a quote from `quotable` (`quotableTextsOf`) stays `contradicted`: no second draw may
 * replace what the evidence shows. A contradiction that is no full entry, or quotes any other text, shows nothing: it is left
 * out beside one that does, and a report of such entries alone, or of none, is asked again. An empty list of another variant
 * names nothing and is ignored.
 */
export function decodeSpanClaimReport(
  rawArguments: string,
  quotable: () => readonly string[],
): SpanClaimFinding {
  const undecoded = (detail: string): SpanClaimFinding => ({ kind: 'decode_failed', detail })
  const parsed = parseReport(rawArguments)
  if (parsed.kind === 'unreadable') return undecoded(parsed.detail)
  const { verdict, contradictions = [], unestablished = [], ...unexpected } = parsed.raw
  if (verdict === 'contradicted' || listsEntries(contradictions)) {
    if (isEmptyList(contradictions))
      return undecoded(`verdict contradicted lists no contradiction: ${QUOTE_SOURCE_RULE}`)
    const listed: readonly unknown[] = Array.isArray(contradictions) ? contradictions : []
    const named = listed.filter(isContradiction)
    const texts = quotable()
    const held = named.filter(e => unheldQuoteOf([e.opposingQuote], texts) === null)
    if (held.length > 0) {
      const lines = held.map(
        e => `${e.claim.trim()} -> ${e.line.trim()}: ${e.opposingQuote.trim()}`,
      )
      return { kind: 'contradicted', detail: lines.join('; ') }
    }
    const [unheld] = named
    return undecoded(
      unheld === undefined || named.length < listed.length
        ? `contradictions not a list of { claim, opposingQuote, line }: ${QUOTE_SOURCE_RULE}`
        : `opposingQuote ${JSON.stringify(unheld.opposingQuote)} is in no cited line and not in the PROBE: ${QUOTE_SOURCE_RULE}`,
    )
  }
  const [extra] = Object.keys(unexpected)
  if (extra !== undefined) return undecoded(`unexpected key ${extra}`)
  if (!isEmptyList(contradictions)) return undecoded('contradictions is not a list')
  const open: readonly unknown[] | null = Array.isArray(unestablished) ? unestablished : null
  if (open === null || !open.every(isUnestablished))
    return undecoded('unestablished not a list of { claim, evidence }')
  if (verdict === 'not_established' || (verdict === 'consistent' && open.length > 0)) {
    const lines = open.map(e => `${e.claim.trim()} -> ${e.evidence.trim()}`)
    return { kind: 'not_established', detail: lines.join('; ') || '(no detail)' }
  }
  if (verdict !== 'consistent') return undecoded(`verdict ${String(verdict)}`)
  return { kind: 'consistent' }
}
