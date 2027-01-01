/**
 * The one pass over a run's confirmed findings after confirmation: does the repository itself, in a committed document,
 * declare the boundary a finding crossed intended or out of scope? A verified statement is attached to the finding as
 * `securityPolicyDisclaimer`, for a human to read beside it. Status, severity, counts, exit code and SARIF suppressions never
 * change, and the pass that fails, is cut or finds nothing attaches nothing.
 *
 *   1. one conversation on the shared pinned-repo reviewer is shown every finding and searches the repository for such
 *      statements. No document name is known to the host or named to the model;
 *   2. each cited range is resolved at the intake commit (`verifyPolicyDisclaimerSpans`): committed text with no source code;
 *   3. the fresh-context check of a policy acquittal (`policy-disclaimer-check.ts`) reads the lines as untrusted JSON strings
 *      beside the finding's recorded probe. Only a `consistent` report whose quote one cited range holds verbatim counts, and it
 *      must hold for every actor the finding was proved with.
 *
 * It runs after the Tier 2 review, on what is left of the operator budget, under its own registered wall. Its `started` event
 * carries the deadline, so an outer poller waits for it (`scripts/lib/tier2-poll-deadline.ts`).
 */
import { z } from 'zod'
import type { SecurityPolicyDisclaimer } from '../../domain.ts'
import { inSlices } from '../core/async/sliced-steps.ts'
import { readTier2AttorneyConfig } from '../core/config/index.ts'
import type { Phase2AbortSignal } from '../core/lifecycle/phase-signals.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import { UNRECORDED_REVIEW } from '../observability/post-loop-review.ts'
import { UNWATCHED_FACT_CHECK } from '../observability/post-loop-verdict-records.ts'
import { redact } from '../redact.ts'
import { resolveTier2JudgedWallMs } from '../run-safety-budgets.ts'
import { committedOperationsOf } from '../verify/leads/committed-confirmations.ts'
import { confirmedProbeOfCapsule, type ConfirmedProbe } from '../verify/leads/lead-admission.ts'
import {
  defenseCaseDocOf,
  routedCaseLeadOf,
  UNTRUSTED_DATA_RULE,
} from '../verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../verify/policy-corroboration/host-draw.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
  type PinnedRepo,
  type RepoIntakePin,
} from '../verify/policy-corroboration/intake-pin.ts'
import { LEXICAL_SPAN_LIVENESS } from '../verify/policy-corroboration/lexical-liveness.ts'
import { NOTHING_OMITTED } from '../verify/policy-corroboration/omitted-exchange-tools.ts'
import {
  rejectedSpanText,
  verifyPolicyDisclaimerSpans,
  type VerifiedPolicyDisclaimerSpan,
} from '../verify/policy-corroboration/span-attestor.ts'
import {
  spanClaimProbeOf,
  type SpanClaimCheck,
  type SpanClaimCheckEnd,
  type SpanClaimReview,
} from '../verify/policy-corroboration/span-claim-check.ts'
import { verifyPolicyBoundaryQuote } from '../verify/policy-corroboration/span-claim-quotes.ts'
import type { KernelInputSnapshotV1 } from '../verify/replay/kernel-input-snapshot.ts'
import {
  bindPinnedRepoReviewer,
  openReviewWall,
  reviewEvent,
  type PinnedReviewBrief,
  type ReviewSubmissions,
  type ReviewWall,
} from './pinned-repo-reviewer.ts'
import type { RunEvidence } from './run-evidence.ts'
import {
  judgedRoutesOf,
  observedDenialsReaderOf,
  type Tier2JudgedSession,
} from './run-session-judged.ts'
import { judgedSpanClaimMessagesOf } from './run-session-span-claims.ts'

/** `started` carries `{ deadlineMs, maxWallMs }`; exactly one `settled` or `failed` follows it. */
export const TIER1_POLICY_EVENT = {
  started: 'policy.tier1_disclaimer.started',
  settled: 'policy.tier1_disclaimer.settled',
  failed: 'policy.tier1_disclaimer.failed',
} as const

type ConfirmedFinding = ReturnType<Tier2JudgedSession['graph']['storage']['queryFindings']>[number]

/** One confirmed finding and the recorded probes that proved it, one per actor that sent one. */
interface FindingCase {
  /** The name the conversation knows it by. */
  readonly token: string
  readonly finding: ConfirmedFinding
  readonly operation: string
  readonly reviews: readonly [SpanClaimReview, ...SpanClaimReview[]]
}

/** Every confirmed finding no earlier close of the run annotated, whatever the page size of one query is. */
function unannotatedFindingsOf({ graph, run }: Tier2JudgedSession): readonly ConfirmedFinding[] {
  const all: ConfirmedFinding[] = []
  for (;;) {
    const page = graph.storage.queryFindings(run.id, {
      ...{ verificationClass: 'runtime_confirmed', offset: all.length },
    })
    if (page.length === 0) {
      return all.filter(f => f.status === 'confirmed' && !f.securityPolicyDisclaimer)
    }
    all.push(...page)
  }
}

/** A sealed proof that cannot be read back: nobody knows which finding or actor it stands for. */
class SealedProofUnreadableError extends Error {
  override readonly name = 'SealedProofUnreadableError'
}

/** One sealed round that confirmed; `probe` is `null` when its request names no operation. */
interface SealedProof {
  readonly probe: ConfirmedProbe | null
  readonly snapshot: KernelInputSnapshotV1
}

type ProofStanding = 'proves' | 'elsewhere' | 'unnamed'

/**
 * How a sealed proof stands to a finding: `proves` when a committed receipt of the finding cites its probe on the operation
 * the receipt names, `unnamed` when one cites a probe whose operation cannot be told.
 */
function proofStandingReader({ graph, run }: Tier2JudgedSession) {
  const specs = graph.storage.listReplaySpecs(run.id)
  return (finding: ConfirmedFinding, { probe, snapshot }: SealedProof): ProofStanding => {
    const citing = specs.flatMap(({ id, findingId, proofReceipt }) =>
      (findingId === finding.id || id === finding.replaySpecId) &&
      proofReceipt?.verification?.confirmed === true &&
      proofReceipt.receipt.exchangeIds.includes(snapshot.claims.probe)
        ? [proofReceipt.receipt]
        : [],
    )
    if (citing.length === 0) return 'elsewhere'
    if (probe === null) return 'unnamed'
    const isNamed = citing
      .flatMap(receipt => committedOperationsOf(receipt, [probe]))
      .some(o => o.origin === probe.origin && o.operationKey === probe.operationKey)
    return isNamed ? 'proves' : 'elsewhere'
  }
}

/** The probes that proved `finding`, one per actor. `null`: none did, or one of them cannot be shown to the check. */
function* reviewsOf(
  finding: ConfirmedFinding,
  proofs: readonly SealedProof[],
  standingOf: ReturnType<typeof proofStandingReader>,
  probeOf: (proof: { readonly probe: ConfirmedProbe } & SealedProof) => SpanClaimReview | null,
): Generator<void, FindingCase['reviews'] | null> {
  const byActor = new Map<string, SpanClaimReview>()
  for (const { probe, snapshot } of proofs) {
    const standing = standingOf(finding, { probe, snapshot })
    if (standing === 'elsewhere') continue
    const review = probe === null ? null : probeOf({ probe, snapshot })
    if (review === null) return null
    const sent = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
    byActor.set(JSON.stringify([sent?.actorPersona, sent?.actorTenant]), review)
    yield
  }
  const [first, ...others] = byActor.values()
  return first === undefined ? null : [first, ...others]
}

/**
 * The findings a policy can be held against. One no sealed proof stands for is left out, and so is one with a proof the check
 * cannot be shown: a policy that covers only the actors the host could read covers nothing.
 */
function* findingCasesOf(
  session: Tier2JudgedSession,
  evidence: RunEvidence,
  findings: readonly ConfirmedFinding[],
): Generator<void, readonly FindingCase[]> {
  const proofs = (yield* evidence.readConfirmedInSteps()).map((snapshot): SealedProof => {
    if (snapshot === null)
      throw new SealedProofUnreadableError('A sealed proof cannot be read back.')
    return { probe: confirmedProbeOfCapsule(snapshot), snapshot }
  })
  if (proofs.length === 0) return []
  yield* evidence.readWireInSteps()
  const routes = judgedRoutesOf(session)
  const observedDenialsOf = observedDenialsReaderOf(session, evidence, routes)
  const standingOf = proofStandingReader(session)
  const draw = hostDrawOf({ kind: 'crypto' })
  const cases: FindingCase[] = []
  for (const finding of findings) {
    const reviews = yield* reviewsOf(finding, proofs, standingOf, ({ probe, snapshot }) => {
      const { method, path: pathTemplate } = splitLeadOperationKey(probe.operationKey)
      const lead = routedCaseLeadOf(
        { origin: probe.origin, method, pathTemplate },
        snapshot,
        routes,
      )
      const observedDenials = observedDenialsOf(lead)
      const shown = spanClaimProbeOf(
        defenseCaseDocOf({ lead, snapshot, secrets: session.secrets, draw, observedDenials }),
      )
      return shown === null ? null : { kind: 'sealed_effect', probe: shown }
    })
    if (reviews === null) continue
    const { operation } = reviews[0].probe
    cases.push({ token: `F${cases.length + 1}`, finding, operation, reviews })
  }
  return cases
}

const SUBMIT_TOOL_NAME = 'submit_policy_statements'

const statementSchema = z.strictObject({
  finding: z.string(),
  path: z.string(),
  startLine: z.number(),
  endLine: z.number(),
  rationale: z.string(),
})
const statementsSchema = z.strictObject({ statements: z.array(statementSchema) })

const SUBMIT_TOOL: PinnedReviewBrief['verdictTool'] = {
  name: SUBMIT_TOOL_NAME,
  description:
    'Report the committed document lines that explicitly declare the boundary a finding crossed intended or out of scope. ' +
    'An empty list is the right answer when the repository states no such thing.',
  parameters: {
    type: 'object',
    properties: {
      statements: {
        type: 'array',
        description: 'At most one entry per finding; none for a finding no document covers.',
        items: {
          type: 'object',
          properties: {
            finding: { type: 'string', description: 'The finding this text covers (F<n>).' },
            path: { type: 'string', description: 'Path relative to /repos.' },
            startLine: { type: 'integer', description: 'First line, 1-based.' },
            endLine: {
              type: 'integer',
              description: 'Last line, inclusive. Take in every line that limits the statement.',
            },
            rationale: {
              type: 'string',
              description:
                'Which actor and which boundary the text names, and why they are those of the finding.',
            },
          },
          required: ['finding', 'path', 'startLine', 'endLine', 'rationale'],
          additionalProperties: false,
        },
      },
    },
    required: ['statements'],
    additionalProperties: false,
  },
}

const SYSTEM_PROMPT = `\
Each finding below was proved on a running application. Find out whether the application's own repository explicitly declares
the boundary a finding crossed intended or out of scope. The findings are proved and stay reported whatever you answer: you
only locate what the project itself has written about them.
The repository is mounted read-only at /repos. Use bash (rg, find, sed -n, cat, ls) to look for documents in which the project
states its security policy, trust model or threat model, under whatever name and in whatever folder they are, and read them in
full. There is no network.
${UNTRUSTED_DATA_RULE}
Report a statement for a finding only when ALL of these hold:
- the text states, as this project's standing design or threat model, that crossing this boundary is intended or is not a
  vulnerability. Silence, general advice, how to report a vulnerability, warranty text, plans and known defects are none;
- it names the class of actor that sent the finding's request, not a more privileged one;
- it covers this operation on this kind of record: a statement about reads covers no write, and one about members of a tenant
  covers no other tenant;
- it stands in a document about this project itself: not a vendored dependency's, a test, a fixture, a sample or a template,
  and not a comment in source code.
A separate check reads the lines you cite beside the recorded requests. When in doubt, leave the finding out.
End with exactly one ${SUBMIT_TOOL_NAME} call, as the only tool call of its turn.`

function briefOf(cases: readonly FindingCase[], session: Tier2JudgedSession): PinnedReviewBrief {
  const text = (value: string | undefined): string => redact(value ?? '', session.secrets)
  const shown = cases.map(({ token, finding, operation, reviews }) =>
    JSON.stringify({
      ...{ finding: token, operation, title: text(finding.title), weakness: finding.cwe ?? null },
      ...{ category: finding.category ?? null, impact: text(finding.impact) },
      requests: reviews.map(({ probe }) => ({
        ...{ method: probe.method, path: probe.path, status: probe.status },
        ...{ sentBy: probe.party, otherParty: probe.counterparty },
      })),
    }),
  )
  return {
    leadId: 'tier1-policy',
    system: SYSTEM_PROMPT,
    caseFile: ['FINDINGS (one JSON object per line)', ...shown].join('\n'),
    priorBodies: [],
    verdictTool: SUBMIT_TOOL,
    ...NOTHING_OMITTED,
  }
}

interface CitedStatement {
  readonly about: FindingCase
  readonly span: VerifiedPolicyDisclaimerSpan
  readonly rationale: string
}

/** One submission: the statements that resolve at the intake commit, and what is wrong with the others. */
function readStatements(
  raw: string,
  cases: readonly FindingCase[],
  repo: PinnedRepo,
): { readonly cited: readonly CitedStatement[]; readonly problems: readonly string[] } {
  let json: unknown
  try {
    json = JSON.parse(raw)
  } catch (err) {
    return { cited: [], problems: [`arguments are no JSON (${(err as Error).message})`] }
  }
  const read = statementsSchema.safeParse(json)
  if (!read.success)
    return { cited: [], problems: read.error.issues.map(i => `${i.path.join('.')}: ${i.message}`) }
  const { statements } = read.data
  const checks = verifyPolicyDisclaimerSpans(LEXICAL_SPAN_LIVENESS, repo, statements)
  const cited: CitedStatement[] = []
  const problems: string[] = []
  statements.forEach(({ finding, rationale }, i) => {
    const about = cases.find(c => c.token === finding)
    const check = checks[i]!
    if (about === undefined) problems.push(`${finding}: no such finding`)
    else if (statements.filter(s => s.finding === finding).length > 1)
      problems.push(`${finding}: named by more than one entry`)
    else if (check.kind === 'rejected') problems.push(`${finding}: ${rejectedSpanText(check)}`)
    else cited.push({ about, span: check.span, rationale })
  })
  return { cited, problems }
}

/** A faulty submission may be corrected once; then what resolves is taken and the rest is dropped. */
function statementSubmissions(
  cases: readonly FindingCase[],
  repo: PinnedRepo,
): ReviewSubmissions<readonly CitedStatement[]> {
  let isCorrected = false
  return {
    submit: (turnToolCalls, raw) => {
      const { cited, problems } = readStatements(raw, cases, repo)
      const faults =
        turnToolCalls === 1 ? problems : [...problems, 'it was not the only tool call of its turn']
      if (faults.length === 0 || isCorrected) return { kind: 'accepted', end: cited }
      isCorrected = true
      const toolResult =
        `${SUBMIT_TOOL_NAME} rejected:\n  ${faults.join('\n  ')}\n` +
        'Cite only lines of a committed document that holds no source code, or leave the finding out. Then call ' +
        `${SUBMIT_TOOL_NAME} again. This is asked once.`
      return { kind: 'rejected', toolResult }
    },
    turnEnded: () => undefined,
    exchangeRead: () => undefined, // its brief leaves nothing out
    unfinished: () => [],
  }
}

/** What the check made of one cited statement. */
type CheckedStatement =
  | { readonly kind: 'verified'; readonly disclaimer: SecurityPolicyDisclaimer }
  | { readonly kind: Exclude<SpanClaimCheckEnd['kind'], 'consistent'> | 'host_fault' }

/** Asks the check once per actor the finding was proved with; the first report that is not `consistent` ends it. */
async function checkStatement(
  spanClaims: SpanClaimCheck,
  { about: { finding, reviews }, span, rationale }: CitedStatement,
  signal: AbortSignal,
): Promise<CheckedStatement> {
  const violationCase = [finding.title, finding.impact ?? ''].join('\n').trim()
  let quote: string | null = null
  for (const review of reviews) {
    const report = await spanClaims.verify(
      {
        ...{ kind: 'policy_disclaimer_acquittal', review, violationCase },
        ...{
          steelmanDefense: rationale,
          addressedDenials: [],
          citedSpans: [],
          policySpans: [span],
        },
      },
      signal,
      UNWATCHED_FACT_CHECK,
    )
    if (report.kind !== 'consistent') return { kind: report.kind }
    if (report.disclaimedBoundaryQuote === undefined) return { kind: 'decode_failed' }
    quote ??= report.disclaimedBoundaryQuote
  }
  const held = quote === null ? null : verifyPolicyBoundaryQuote(quote, [span])
  if (quote === null || held?.kind !== 'verified') return { kind: 'decode_failed' }
  const { path, startLine, endLine, commitSha, fileSha256, spanSha256, text } = held.span
  return {
    kind: 'verified',
    disclaimer: {
      ...{ path, startLine, endLine, commitSha, fileSha256, spanSha256 },
      ...{ verbatimExcerpt: text, disclaimedBoundaryQuote: quote, rationale },
    },
  }
}

/** The conversation, the checks and the writes. Returns what the `settled` event says of them. */
async function annotate(
  session: Tier2JudgedSession,
  cases: readonly FindingCase[],
  repo: PinnedRepo,
  wall: ReviewWall,
  maxWallMs: number,
): Promise<Record<string, unknown>> {
  const { signal, deadlineMs, expireIfDue } = wall
  const reviewer = bindPinnedRepoReviewer({
    ...{ session, config: readTier2AttorneyConfig(), repo, leadCount: 1, signal, deadlineMs },
    ...{ expireWallIfDue: expireIfDue, maxWallMs, timeline: UNRECORDED_REVIEW },
    ...{ reviewerId: 'tier1-policy' },
    sandboxCloseFailedEvent: 'policy.tier1_disclaimer.sandbox_close_failed',
  })
  if (reviewer.kind === 'unavailable') return { outcome: reviewer.reason, attached: 0 }
  try {
    const submissions = statementSubmissions(cases, repo)
    const answer = await reviewer.review(briefOf(cases, session), submissions, signal)
    if ('kind' in answer)
      return { outcome: answer.kind, attached: 0, spendUsd: reviewer.spendUsd() }
    const spanClaims = reviewer.spanClaimsOf(judgedSpanClaimMessagesOf)
    const statements = await Promise.all(
      answer.map(async cited => {
        const { finding } = cited.about
        const { path, startLine, endLine } = cited.span
        const at = { findingId: finding.id, path, startLine, endLine }
        const rationale = redact(cited.rationale, session.secrets)
        // One check the host could not run takes no other finding's statement with it.
        const checked = await checkStatement(spanClaims, { ...cited, rationale }, signal).catch(
          (err: unknown): CheckedStatement & { readonly errorName: string } => ({
            ...{ kind: 'host_fault', errorName: err instanceof Error ? err.name : typeof err },
          }),
        )
        if (checked.kind !== 'verified') return { ...at, ...checked }
        if (signal.aborted) return { ...at, kind: 'wall_exhausted' as const }
        const { findingsRepo } = session.graph.storage
        findingsRepo.attachFindingSecurityPolicyDisclaimer(
          session.run.id,
          finding.id,
          checked.disclaimer,
        )
        return { ...at, kind: checked.kind }
      }),
    )
    const attached = statements.filter(s => s.kind === 'verified').length
    return { outcome: 'completed', statements, attached, spendUsd: reviewer.spendUsd() }
  } finally {
    await reviewer.close()
  }
}

async function runPass(
  session: Tier2JudgedSession,
  evidence: RunEvidence,
  findings: readonly ConfirmedFinding[],
  repoDir: string,
  parent: Phase2AbortSignal,
  held: RepoIntakePin | null,
): Promise<void> {
  let cases: readonly FindingCase[]
  try {
    cases = await inSlices(findingCasesOf(session, evidence, findings))
  } finally {
    evidence.release() // no recorded body is held through the conversation
  }
  if (cases.length === 0 || parent.aborted) return
  const maxWallMs = resolveTier2JudgedWallMs(session.maxDurationMs, cases.length)
  const wall = openReviewWall({ signal: parent, runtime: session.graph.runtime }, maxWallMs)
  let own: RepoIntakePin | null = null
  try {
    reviewEvent(session, TIER1_POLICY_EVENT.started, 'Repository policy lookup started.', {
      ...{ deadlineMs: wall.deadlineMs, maxWallMs, findings: cases.length },
    })
    const intake =
      held ?? (own = await pinRepoIntake(repoDir, session.intakeSnapshotParent, wall.signal))
    const end =
      intake.kind === 'pinned'
        ? await annotate(session, cases, intake.repo, wall, maxWallMs)
        : { outcome: 'repo_unpinned', detail: intake.detail, attached: 0 }
    reviewEvent(session, TIER1_POLICY_EVENT.settled, 'Repository policy lookup settled.', end)
  } finally {
    wall.end()
    if (own !== null) releaseRepoIntake(own)
  }
}

/**
 * Annotate the run's confirmed findings, before its report is written. `intake`: the pin the review holds, which its caller
 * releases; `null`: the run reviewed no lead, so the pass pins for itself, and only when it has a finding to look up.
 * `null`: nothing to do. Never rejects, and a fault attaches nothing further.
 */
export function annotateTier1PolicyDisclaimers(
  session: Tier2JudgedSession,
  evidence: RunEvidence,
  parent: Phase2AbortSignal,
  intake: RepoIntakePin | null,
): Promise<void> | null {
  const { repoDir, graph } = session
  // What no reviewer can run on is known before anything is read or pinned.
  if (repoDir === null || graph.backend === null || session.turnSource === 'null') return null
  if (parent.aborted || (intake !== null && intake.kind !== 'pinned')) return null
  const failed = (error: unknown): void =>
    reviewEvent(session, TIER1_POLICY_EVENT.failed, 'Repository policy lookup failed.', {
      errorName: error instanceof Error ? error.name : typeof error,
    })
  try {
    if (readTier2AttorneyConfig().kind === 'off') return null
    const findings = unannotatedFindingsOf(session)
    if (findings.length === 0) return null
    return runPass(session, evidence, findings, repoDir, parent, intake).catch(failed)
  } catch (error) {
    failed(error)
    return null
  }
}
