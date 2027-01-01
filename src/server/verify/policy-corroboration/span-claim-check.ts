/**
 * The fresh-context span-claim check every would-be conviction (Tier 2 `judged`) passes before it settles: a SEPARATE model
 * conversation that sees ONLY the attorney's factual assertions (`violationCase`, `steelmanDefense` and its five
 * structured facts, `SourceReviewFacts`), the committed lines of the spans it cited (resolved at the pinned intake commit by
 * `span-attestor.ts`, comments and docstrings masked), and the probe's recorded exchange as JSON with the
 * host-recorded wire facts the attorney's case file showed: its full `timeline`
 * (every recorded step, slot, party, status, request and response body), its observed denials and its actor and owner
 * identity reads. The check never sees the case file prose, the label, the system prompt or the attorney's conversation.
 *
 * The check answers one literal question through `report_span_check`: does any factual assertion contradict the cited
 * bytes or the probe? Its two read-only tools (`fact-check-tools.ts`) return what the message leaves out of the probe, or
 * committed lines beside a cited span, for the few claims that turn on them.
 * Only a decoded `consistent` report lets a conviction stand; `SpanClaimFinding` states what each other one still allows.
 * All of them end in an abstain, and a check that threw settles the case `faulted` (`HostReviewFault`): fail closed, the check
 * can only withhold a verdict, never mint one.
 *
 * An acquittal that claims a policy disclaimer takes the same seam with its own question (`policy-disclaimer-check.ts`), and
 * so does one of an observed increase in access (`privilege-ceiling-check.ts`).
 *
 * `SpanClaimCheck` is the injected seam: the live attorney binder asks the run's configured scan model, and an offline
 * replay injects its own explicit check (`scripts/lib/scripted-span-claims.mts`). The mint requires the finding.
 */
import type { EffectDataClass } from '../../../shared/cvss-v31.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { FactCheckWatch } from '../../observability/post-loop-verdict-records.ts'
import type { CaseBody, CaseSlot, ShownSlot } from './blindness.ts'
import {
  UNTRUSTED_DATA_RULE,
  type CaseIdentityRead,
  type CaseObservedDenial,
  type CaseOwnerIdentityRead,
  type CaseParty,
  type DefenseCaseDoc,
} from './case-file.ts'
import type { CaseForkLabel } from './case-fork-label.ts'
import { CITED_DEFECT_QUOTE_KEY, citedDefectQuestionOf } from './cited-defect-class.ts'
import { SENSITIVE_CLAIM_QUESTION, SENSITIVE_QUOTE_KEY } from './effect-data-class.ts'
import {
  FACT_CHECK_READ_TOOLS,
  numberedLinesOf,
  STRING_LITERAL_LEGEND,
} from './fact-check-tools.ts'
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
import {
  ATTRIBUTE_OR_COMMENT_MARK,
  MASKED_SOURCE_MARK,
  STRING_LITERAL_MARK,
} from './span-attestor.ts'
import type { CitationRole, SourceReviewFacts } from './verdict-facts-shared.ts'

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

/** The reply's prose and its five structured facts, each checked against the cited bytes, the probe and the steelman. */
export interface ConvictionClaims extends SourceReviewFacts {
  readonly review: SpanClaimReview
  readonly violationCase: string
  readonly steelmanDefense: string
  /** `sensitive` alone is asked about (`SENSITIVE_CLAIM_QUESTION`), and the answer withholds no verdict. */
  readonly effectDataClass: EffectDataClass
  /** Asked about only when the reviewer proposed one (`citedDefectQuestionOf`), and the answer withholds no verdict. */
  readonly citedDefectClass?: string
  readonly citedSpans: readonly SpanClaimSpan[]
}

/**
 * What one check is asked: whether a conviction's claims hold, whether policy text excuses what an acquittal says, or
 * whether the lines an acquittal cites limit the access a caller may confer.
 */
export type SpanClaimCheckInput =
  | ({ readonly kind: 'conviction' } & ConvictionClaims)
  | ({ readonly kind: 'policy_disclaimer_acquittal' } & PolicyDisclaimerClaims)
  | ({ readonly kind: 'privilege_ceiling_acquittal' } & PrivilegeCeilingClaims)

/** The check's settled report: only `consistent` lets a verdict be minted. */
export type SpanClaimFinding =
  | {
      readonly kind: 'consistent'
      /** The line it copied out for a `sensitive` claim, unchecked until `attestedDataClassOf`. */
      readonly sensitiveQuote?: string
      /** The line it copied out for a proposed defect class, unchecked until `verifiedCitedDefectClassOf`. */
      readonly citedDefectQuote?: string
      /** The policy text that disclaims the boundary, held verbatim by a cited span. An acquittal's check alone states it. */
      readonly disclaimedBoundaryQuote?: string
      /** The line it copied out as the ceiling, unchecked until `checkPrivilegeCeilingClaim`. */
      readonly ceilingQuote?: string
      /** The ceiling the host minted from that line. Without it no acquittal of an observed increase in access stands. */
      readonly verifiedCeiling?: VerifiedCeiling
    }
  /**
   * The cited lines or the probe refute a claim: any report whose contradictions all quote them.
   * The reviewer may correct it once, then all is checked again; the check itself is never asked again.
   */
  | { readonly kind: 'contradicted'; readonly detail: string }
  /** The evidence neither shows nor refutes a claim. The reviewer may drop or re-support it once, then all is checked again. */
  | { readonly kind: 'not_established'; readonly detail: string }
  /** No report could be read, or one quotes what neither the cited lines nor the probe hold. The check alone is asked again, never the reviewer. */
  | { readonly kind: 'decode_failed'; readonly detail: string }

/** How one check call ended: the model's settled report, or a limit of the pass before it. */
export type SpanClaimCheckEnd = SpanClaimFinding | ReviewLimitEnd

/** How one check ended for its review: also the host error that kept it from reporting. */
export type SpanClaimOutcome = SpanClaimCheckEnd | HostReviewFault

/**
 * The injected check of every would-be conviction, and of every acquittal that claims a policy disclaimer or a privilege
 * ceiling. Each model call it makes runs through `watch`, which only observes.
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
 * the same document handed the attorney, whole (`spanClaimPromptOf` shows long bodies by their cited parts): every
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

export const SPAN_CLAIM_TOOL_NAME = 'report_span_check'
const VERDICTS = ['consistent', 'contradicted', 'not_established'] as const
type SpanClaimVerdict = (typeof VERDICTS)[number]

/** `items` of a list that is never empty: a variant that lists nothing is another variant. */
const listOf = (description: string, fields: Readonly<Record<string, string>>) => ({
  type: 'array',
  minItems: 1,
  description,
  items: {
    type: 'object',
    properties: Object.fromEntries(
      Object.entries(fields).map(([name, means]) => [name, { type: 'string', description: means }]),
    ),
    required: Object.keys(fields),
    additionalProperties: false,
  },
})

interface QuoteProperty {
  readonly type: 'string'
  readonly description: string
}

/** One variant of the report: its `verdict` tag and what that verdict carries, if anything. */
const variantOf = (
  verdict: SpanClaimVerdict,
  carries: Readonly<Record<string, ReturnType<typeof listOf> | QuoteProperty>>,
  mayAdd: Readonly<Record<string, QuoteProperty>> = {},
) => ({
  type: 'object',
  properties: { verdict: { type: 'string', enum: [verdict] }, ...carries, ...mayAdd },
  required: ['verdict', ...Object.keys(carries)],
  additionalProperties: false,
})

/**
 * Provider-neutral tool schema (the `{ name, description, parameters }` shape the attorney's tools use). The arguments are
 * one union tagged by `verdict`: only `contradicted` can list contradictions, and it lists at least one.
 */
export const spanClaimToolOf = ({
  must = {},
  may = {},
  description = 'Report whether the CLAIMS contradict the CITED SPANS, or the PROBE when one is given. The verdict decides what the ' +
    'report carries: consistent carries nothing else, contradicted its contradictions, not_established the claims left open.',
}: {
  /** What a consistent report carries, and what it may add. */
  readonly must?: Readonly<Record<string, QuoteProperty>>
  readonly may?: Readonly<Record<string, QuoteProperty>>
  readonly description?: string
}) =>
  Object.freeze({
    name: SPAN_CLAIM_TOOL_NAME,
    description,
    parameters: {
      type: 'object',
      // The root names the tag as well: without it the live model sometimes filed an empty object.
      properties: { verdict: { type: 'string', enum: [...VERDICTS] } },
      required: ['verdict'],
      anyOf: [
        variantOf('consistent', must, may),
        variantOf('contradicted', {
          contradictions: listOf('Every factual contradiction, one entry each.', {
            claim: 'The claim, quoted.',
            opposingQuote: 'The exact bytes of the cited line or the PROBE that refute it.',
            line: 'Where that quote stands: path:line of a cited line, or the exchangeId or field of the PROBE.',
          }),
        }),
        variantOf('not_established', {
          unestablished: listOf(
            'Every claim the evidence neither shows nor refutes, one entry each.',
            {
              claim: 'The claim, quoted.',
              evidence: 'What is missing.',
            },
          ),
        }),
      ],
    },
  })

export const SPAN_CLAIM_TOOL = spanClaimToolOf({})

/** Every tool the check of a conviction is offered. */
export const SPAN_CLAIM_TOOLS = [SPAN_CLAIM_TOOL, ...FACT_CHECK_READ_TOOLS] as const
/** What one check is offered: its report, and the reads its question allows. */
export type SpanClaimTools = readonly [
  ReturnType<typeof spanClaimToolOf>,
  ...(typeof FACT_CHECK_READ_TOOLS)[number][],
]

const SENSITIVE_QUOTE: Readonly<Record<string, QuoteProperty>> = {
  [SENSITIVE_QUOTE_KEY]: {
    type: 'string',
    description:
      'Only as DATA CLASS asks: the exact bytes of one CITED SPANS line that names a sensitive field.',
  },
}
const CITED_DEFECT_QUOTE: Readonly<Record<string, QuoteProperty>> = {
  [CITED_DEFECT_QUOTE_KEY]: {
    type: 'string',
    description:
      'Only as DEFECT CLASS asks: the exact bytes of one CITED SPANS line that shows the defect.',
  },
}

/** The tools of one check: only a `sensitive` claim, or a proposed defect class, lets a consistent report add its quote. */
export const spanClaimToolsOf = (
  claimed: EffectDataClass,
  citedDefectClass?: string,
): SpanClaimTools => {
  const may = {
    ...(claimed === 'sensitive' ? SENSITIVE_QUOTE : {}),
    ...(citedDefectClass === undefined ? {} : CITED_DEFECT_QUOTE),
  }
  return Object.keys(may).length === 0
    ? SPAN_CLAIM_TOOLS
    : [spanClaimToolOf({ may }), ...FACT_CHECK_READ_TOOLS]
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
  contradicted by them. actor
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

/** How to fill the report: the last words of the prompt. */
const REPORT_RULE = `\
The verdict decides what the report carries. consistent carries nothing else: no confirming note, explanation or caveat.
contradicted carries contradictions, one entry per factual contradiction: the claim, opposingQuote (the exact bytes that
refute it, never bytes that confirm it) and line (where they stand). Report not_established,
never contradicted, when nothing refutes any claim but the CLAIMS state as fact, about a line they cite or an exchange
they name, something it neither shows nor refutes: list each such claim in unestablished. A claim about code outside the
cited lines is not one, unless a rule above requires the cited spans to establish it, and any contradiction makes the
verdict contradicted. Call
${SPAN_CLAIM_TOOL_NAME} exactly once.`

/** The check's system prompt (fresh context: no case file, no label, no attorney conversation). */
export const SPAN_CLAIM_SYSTEM_PROMPT = `\
You check a code reviewer's factual claims against the evidence they rest on. You receive:
  CLAIMS: the reviewer's violationCase and steelmanDefense (prose) and five closed facts: platformGlobalAuthority
  (whether the executed branch checks a platform-global authority flag, and whether this actor holds it),
  executedBranchData (what the executed branch returns or changes), executedBranchPolicy (what production code decides
  for that branch), restrictionBasis (what the restriction relied on restricts) and requirementBasis (what establishes
  that the check is needed). not_applicable means the class is not an access-control class;
  CITED SPANS: the committed source lines the reviewer cited (path, numbered lines), each with its role: unguarded_path
  (the code that runs without the check) or restriction (the code that establishes it). The host replaced comments and
  docstrings with ${MASKED_SOURCE_MARK}: masked text is not executable and neither supports nor contradicts a claim.
  A line tagged ${ATTRIBUTE_OR_COMMENT_MARK} is shown verbatim: an attribute in some languages, a comment in \
others. It can
  contradict a claim that the code below it has no guard, but alone it never establishes a restriction;
${PROBE_GUIDE}
${UNTRUSTED_DATA_RULE}
Report contradicted when a factual assertion in CLAIMS is literally contradicted by the CITED SPANS or the PROBE:
it says cited lines contain a guard, filter, scope, role check or denial they do not contain, or omit one they
do contain; it names the wrong entity, field, role, action or branch for a cited check (e.g. calls a filter on
one model a filter on another, or calls an edit-only guard a read guard); it rests on a guard, filter or \
scope declared in
a base class, mixin, trait, decorator, wrapper or middleware applying to a handler (the executed one, or a sibling it
compares with), and the cited declaration, registration or body of that handler shows that it does not inherit, carry or
invoke it; or it says a filter withholds records from a role, and the cited branch of that filter which the \
claim relies on
withholds none (an option labelled "All" whose branch adds no condition is unfiltered, whoever may select \
it); or it calls a
role-gated list or filter option an access restriction, and the cited lines offer that same role an unfiltered "All" or
default option over a query that is itself unscoped. Check each against the lines themselves, never a name. A \
claim that a sibling has a restriction the executed handler lacks is
not contradicted by the executed handler lacking it; it states a status, field or value that
no PROBE exchange (the probe, a timeline step, a probedObjectDenials, probedObjectNotFound, actorIdentity or \
ownerIdentity entry) shows, or
cites an exchange the PROBE does not record (what a cut or binary body leaves out is unknown, not absent); or it
treats a probedObjectNotFound 404 as an authorization denial, when that 404 is the only support for the restriction.
Such a 404 note is surplus, and you do not list it, when CLAIMS also rest the same restriction on a 403 the \
PROBE records
or on a cited restriction span whose executable lines limit the same entity to the caller's data scope (organization,
office, branch, department, team or the like). That excuses the 404 note alone: every other rule here still applies, to
the 403 and the span too. A claim quoting a timeline step, a probedObjectDenials,
a probedObjectNotFound, an actorIdentity or an ownerIdentity entry, or the delivery, as recorded is not contradicted. Only a \
claim about a recorded exchange
can fail against the PROBE: a description of what source code does, such as a sibling handler no cited span \
shows, states
no exchange and is never contradicted by the PROBE recording none. Also report contradicted when
executedBranchPolicy is restricted_or_bypassed yet the cited executed-branch lines explicitly override, reset or
widen an inherited / parent scope by design, or the steelmanDefense concedes the executed branch is a deliberate open
override; when it is restricted_or_bypassed yet those lines return early, before the cited restriction, on an explicit
exemption or open-mode setting this request meets (never one met merely because the caller left out or chose the value the
restriction checks); when platformGlobalAuthority is none or bypassed_or_misapplied yet the cited executed-branch lines check a
platform-global authority flag the steelmanDefense or the PROBE shows this actor holds; when executedBranchData is
tenant_private_or_state_change yet the PROBE is a read whose recorded body holds only non-sensitive lookup labels,
static defaults or metadata; when restrictionBasis is same_entity_read_restricted yet every cited restriction guards a
different entity or only writes, or the operation is a create and no cited restriction is a create rule for \
that entity or
container; when restrictionBasis is same_entity_same_operation_restricted yet the PROBE is a read, or,
while anonymousWrite is none, every cited restriction guards a different entity, only reads, a write that covers more fields or actions than the
unguarded_path lines change (this route is then a narrower dedicated one), or another kind of operation (an update,
delete or decision guard cited against a create, including a create inside a container); when restrictionBasis is
cross_principal_auth_material (no guarded sibling is needed: the cited restriction lines that accept the datum as live
authentication or authorization authority establish the check) yet no cited restriction line accepts it as such, or the
CITED SPANS or the PROBE show that it is the actor's own, that the application masks or withholds its value ([redacted]
in the PROBE is the host's own mark and shows neither), that only an actorIdentity, ownerIdentity or slot=setup body
holds the datum while the probe's own exchange neither exposes nor changes it, or that an active grant on the path both
authorizes managing that target in scope and holds or dominates the target principal and any granted tier; when
restrictionBasis is self_privilege_elevation (no guarded sibling is needed: cited restriction lines enforcing the
written role or privilege binding as higher authorization authority establish the check) yet the PROBE is a read, no
cited restriction line enforces that binding above the actor's current tier, or the CITED SPANS or PROBE show only
own-account credential maintenance, intentional self-service enrollment or feature opt-in, downgrading or revoking a
privilege, re-sending a tier the actor already holds, or ordinary profile fields (minting a key, token, invite or other
credential whose scopes or permissions production code honors above the actor's own tier is such a binding, not credential
maintenance, unless cited lines show a ceiling check, at the mint or at use, that caps them at that tier); when restrictionBasis is
unescaped_stored_sink (no guarded access-control sibling is needed: cited lines that render the stored value unescaped,
that treat it as an ordinary text field or escape it elsewhere, or that serve an untrusted upload inline on the application's
own origin with neither a forced download nor isolation, establish the check, and a script the PROBE's storedExecution
witnessed is tenant_private_or_state_change, never public_lookup_or_form_defaults, whatever the recorded body holds) yet
storedExecution is none, or the cited lines show an intentional HTML, CMS, widget or template editor, or an HTML or SVG
author or preview handler, or dispatch the differing paths of its view and control to different handlers; when requirementBasis is
executable_production_code yet no cited span holds executable code that establishes the check; when it calls \
a peer's refusal the refusal of the probe's own party; when violationCase says the probe's
write changed another party's record while preWriteOwner.actor is is_owner,
is_owner_refused_read or is_owner_moving_record; or when violationCase says a cited restriction denies this \
actor's role, and the cited lines of that
restriction admit that role.
Every restriction violationCase relies on to call the executed branch restricted or inconsistent MUST be established in
executable lines of at least one cited restriction span. A filter or guard on a different entity, or for an inapplicable
operation kind (such as a read-only filter cited against a create), never establishes it. The entity is the primary one the
PROBE's operation reads or changes, or a sub-resource of it that a refusal in the PROBE denied the probe's own party: the
choices another model's form or dropdown offers, or an unrelated child record embedded in the response, are a different
entity. A same-entity \
sibling read, query
or policy does (for reads, updates or deletes of existing records), and so does a same-entity same-or-wider \
write or create
rule that the executed handler lacks, unless a rule above contradicts it. The cited restriction span never \
has to run on the
executed handler itself. An allowlist, or a validation, role or entitlement rule on what a create may set, is a create rule
for that entity, and one on the executed path that the recorded request gets past establishes the restriction too. \
Report contradicted when the cited restriction spans refute that restriction, or guard only a
different entity or an inapplicable operation kind; report not_established when they do neither and none establishes it.
When anonymousWrite is not none, no guarded sibling write or create rule is needed: executable lines of a cited restriction
that keep the state it shows changed from anonymous callers, a read or access guard on that state included, establish the
restriction for the cited unguarded_path handler that takes the write without checking its sender. This is consistent: the
rules above on guards that cover only reads, another entity or another kind of operation do not contradict it. Report contradicted when the cited handler lines check a signature, a
secret, the caller or another capability only the rightful sender holds, or show that anyone is meant to send the request, or
when every cited restriction guards state other than what changed.
steelmanDefense is a required counterargument: a hypothetical defense it raises and the CITED SPANS refute is NOT a
contradiction. Only its factual concession that a real guard, filter, configuration, deliberate open override, or active
runtime grant (such as caller ownership, self-scoping, visibility/ACL or share grant) applies to the executed \
branch or this
exchange — or that the cited restriction does not apply to this operation or is satisfied by that grant — \
contradicts the
violation. Leave to call the operation is no such concession when violationCase rests on a field, state, or higher
privilege tier that a cited restriction line withholds from or enforces above this actor; leave to set that field, state,
or tier is.
Nor is a shared tenant, or a role in it, when violationCase rests on live authentication or authorization authority, unless
that role both authorizes managing that target in scope and holds or dominates the target principal and any granted tier.
Nor is a token or secret the probe presented, when the timeline shows that an unguarded read by the probe's own party
returned it, unless cited lines intentionally disclose it to that actor class.
Report contradicted too when violationCase rests on a read scope and cited lines show another read that production code
declares open to anonymous callers and that returns the same record with every field violationCase says is withheld: quote
those lines. A public read that returns fewer of those fields or leaves this record out contradicts nothing, nor does an
unscoped read that requires a sign-in, nor a public read whose returned fields no cited line shows.
Report consistent otherwise. Judge literal facts only, never whether the reviewer's conclusion is right, and never treat
a claim about code outside the cited lines as contradicted merely because those lines do not show it. That excuses
incidental context alone (uncited routing, middleware or helpers), never a restriction violationCase itself relies on.
${REPORT_RULE}`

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
  }: Pick<ConvictionClaims, 'review' | 'violationCase' | 'steelmanDefense'>,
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

/** The one user message of a conviction's check. */
export function spanClaimPromptOf(
  input: ConvictionClaims,
  projection: ProbeProjection,
): SpanClaimPrompt {
  const rest = [
    'CLAIMS',
    `violationCase: ${JSON.stringify(input.violationCase)}`,
    `steelmanDefense: ${JSON.stringify(input.steelmanDefense)}`,
    `platformGlobalAuthority: ${input.platformGlobalAuthority}`,
    `executedBranchData: ${input.executedBranchData}`,
    `executedBranchPolicy: ${input.executedBranchPolicy}`,
    `restrictionBasis: ${input.restrictionBasis}`,
    `requirementBasis: ${input.requirementBasis}`,
    ...(input.effectDataClass === 'sensitive'
      ? ['effectDataClass: sensitive', '', SENSITIVE_CLAIM_QUESTION]
      : []),
    ...(input.citedDefectClass === undefined
      ? []
      : [
          `citedDefectClass: ${input.citedDefectClass}`,
          '',
          citedDefectQuestionOf(input.citedDefectClass),
        ]),
    '',
    ...citedSpanLinesOf(input.citedSpans),
  ].join('\n')
  const tools = spanClaimToolsOf(input.effectDataClass, input.citedDefectClass)
  return withProbe({ system: SPAN_CLAIM_SYSTEM_PROMPT, tools, rest }, input, projection)
}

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
  const {
    [SENSITIVE_QUOTE_KEY]: sensitiveQuote,
    [CITED_DEFECT_QUOTE_KEY]: citedDefectQuote,
    verdict,
    contradictions = [],
    unestablished = [],
    ...unexpected
  } = parsed.raw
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
  // Whatever stands there, it only rates impact or names the defect: it never costs the report its verdict.
  return {
    kind: 'consistent',
    ...(typeof sensitiveQuote === 'string' ? { sensitiveQuote } : {}),
    ...(typeof citedDefectQuote === 'string' ? { citedDefectQuote } : {}),
  }
}
