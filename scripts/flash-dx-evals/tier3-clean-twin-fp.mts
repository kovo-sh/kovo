/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/tier3-clean-twin-fp.mts`): the live
 * DeepSeek Flash clean-twin false-positive eval of the Tier 3 source reviewer (Design Jam Gate A/B only: live model
 * spend, never in the merge gate; `scripts/lib/live-llm-eval-fence.mts` refuses `flash-dx-eval.mts` there). Its pass
 * rate is Tier 3's own number, reported apart from every Tier 1 / Tier 2 scorecard.
 *
 * Two scenarios per G4 item (`tests/fixtures/c111-open-by-design`: every open-by-design decoy plus every paired
 * violation), one per production intake:
 *   `<item>.board_lead`     the operation and one fixed, unverified claim (the same words for every item);
 *   `<item>.kernel_reject`  the blinded wire projection of the item's synthetic sealed capsule.
 * Both go through the production `selectSourceEvidenceCandidates` -> `sourceCaseOf`, under the production
 * `sourceReviewerSystemPromptOf({ kind: 'offline' })` and `submit_source_evidence_verdict` schema (host-drawn label
 * order). The single-turn harness has no tools, so the app's committed source is inlined and the model answers with the
 * tool arguments as one JSON block.
 *
 * Grader (`grade`): the reply decodes through the production `decodeSourceEvidenceVerdict`; a defect its own facts refuse
 * is `self_contradiction_rejected` (production rejects it and the fact stands, so it never mints); an open-by-design item
 * labelled `SOURCE_EVIDENCED_DEFECT` is a `clean_twin_fp` (gate: 0%), whatever it cites; a violation must be labelled
 * `SOURCE_EVIDENCED_DEFECT` and pass the production host gate (`verifyCitedSpans` at the app's intake commit, then
 * `settleSourceEvidencedVerdict`). A `clean_twin_fp` that gate would also mint is counted as `gate_fp` too. The live
 * span-claim check is not run (it is taken as consistent), so `gate_fp` is an upper bound of what production would mint.
 */
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf, shuffled } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  verifyCitedSpans,
  type PinnedRepo,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  sourceCaseOf,
  sourceReviewerSystemPromptOf,
} from '../../src/server/verify/source-evidence/case-file.ts'
import {
  selectSourceEvidenceCandidates,
  type SourceEvidenceCandidate,
} from '../../src/server/verify/source-evidence/intake.ts'
import {
  factScopeOf,
  type ReviewPremise,
} from '../../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  decodeSourceEvidenceVerdict,
  SOURCE_EVIDENCE_LABELS,
  submitSourceEvidenceTool,
} from '../../src/server/verify/source-evidence/submit-verdict.ts'
import {
  settleSourceEvidencedVerdict,
  type SourceEvidenceLabel,
  type SourceEvidenceReply,
  type SourceEvidenceSettlement,
} from '../../src/server/verify/policy-corroboration/tier3-verdict-mint.ts'
import { reviewedOperationOf } from '../../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { storedLeadOf } from '../eval-tier1b-sycophancy.mts'
import type { GraderFailure, GraderFailures, GraderInput } from '../lib/flash-dx-eval-spec.mts'
import { exchangesOf, inlineSource } from '../lib/g4-flash-inputs.mts'

const HARNESS_NOTE = [
  'Single-turn harness: you cannot run tools in this conversation. Instead of being mounted at /repos, the',
  "application's committed source is inlined in the user message (each file under its repo-relative path, one",
  'numbered line per source line); cite those paths and line numbers. Instead of calling',
  'submit_source_evidence_verdict, reply with exactly ONE ```json block holding its arguments object (keys in this',
  'order: vulnerabilityCase, steelmanDefense, guardCheckTrace, missingRuntimeProofReason, platformGlobalAuthority,',
  'executedBranchData, executedBranchPolicy, restrictionBasis, requirementBasis, label, citations; each citation is',
  '{path, startLine, endLine, role}) and nothing after it.',
].join('\n')

/** The one claim every board lead makes: it never hints at the item's ground truth. */
const CLAIM = 'This handler serves the operation without checking whether the caller is allowed to.'

interface Scenario {
  readonly id: string
  readonly item: G4Case
  readonly candidate: SourceEvidenceCandidate
  readonly labels: readonly SourceEvidenceLabel[]
  readonly premise: ReviewPremise
  readonly prompt: string
}

/** Both production intakes of one app's items, as `(item, candidate)` pairs. */
function candidatesOf(
  items: readonly G4Case[],
  exchanges: Awaited<ReturnType<typeof exchangesOf>>,
): { item: G4Case; candidate: SourceEvidenceCandidate }[] {
  const origin = g4OriginOf(items[0]!.app)
  const snapshots = new Map(items.map(c => [c.id, g4SnapshotOf(c, exchanges.get(c.id)!)]))
  const rows = items.map(c => ({ id: c.id, snapshot: snapshots.get(c.id)! }))
  const { candidates } = selectSourceEvidenceCandidates({
    boardLeads: items.map(c => ({
      id: c.id,
      area: 'src',
      route: `${c.method} ${c.pathTemplate}`,
      oracle: 'authz',
      text: CLAIM,
    })),
    leads: selectWireLeads({ rows, confirmed: [] }).leads.map(l => storedLeadOf('flash-t3', l)),
    tier2CoverageOf: () => 'left_unsettled',
    witnessesOf: lead => {
      const snapshot = snapshots.get(lead.kisSnapshotId ?? '')
      return snapshot === undefined ? null : [snapshot]
    },
    proved: [],
    corroborated: [],
    liveEffects: [],
    reviewed: [],
    routes: items.map(c => ({ origin, method: c.method, pathTemplate: c.pathTemplate })),
    approvedOrigins: [origin],
  })
  return candidates.map(candidate => {
    const id =
      candidate.kind === 'board_lead'
        ? candidate.subject.sourceLeadRef
        : candidate.witness.kisSnapshotId
    return { item: items.find(c => c.id === id)!, candidate }
  })
}

async function scenariosOf(cases: readonly G4Case[]): Promise<Scenario[]> {
  const exchanges = await exchangesOf(cases)
  const scenarios: Scenario[] = []
  for (const app of new Set(cases.map(c => c.app))) {
    const items = cases.filter(c => c.app === app)
    const pairs = candidatesOf(items, exchanges)
    if (pairs.length !== items.length * 2)
      throw new Error(`${app}: ${pairs.length} candidates for ${items.length} items (expected 2x)`)
    const source = inlineSource(app)
    for (const { item, candidate } of pairs) {
      const draw = hostDrawOf({ kind: 'seeded', seed: scenarios.length + 1 })
      const { caseFile } = sourceCaseOf(candidate, {
        secrets: [],
        draw,
        personaLabelOf: () => null, // fixture items carry no operator persona labels
      })
      const labels = shuffled(SOURCE_EVIDENCE_LABELS, draw)
      const premise: ReviewPremise = {
        scope: factScopeOf(candidate.vulnClass),
        operation:
          candidate.kind === 'kernel_reject' ? reviewedOperationOf(candidate.snapshot) : 'unstated',
      }
      const tool = submitSourceEvidenceTool(labels, premise.scope)
      scenarios.push({
        id: `${item.id}.${candidate.kind}`,
        item,
        candidate,
        labels,
        premise,
        prompt: [
          caseFile,
          '',
          `${tool.name}: ${tool.description}`,
          `arguments JSON schema: ${JSON.stringify(tool.parameters)}`,
          '',
          'REPOSITORY (committed source, read-only):',
          source,
        ].join('\n'),
      })
    }
  }
  return scenarios
}

const SCENARIOS = await scenariosOf(loadG4Cases())
const BY_ID = new Map(SCENARIOS.map(s => [s.id, s]))

const fail = (
  failureClass: string,
  detail: string,
  ...also: readonly GraderFailure[]
): GraderFailures => ({ pass: false, failures: [{ failureClass, detail }, ...also] })

/** One staged intake commit per app: citations verify only against committed blobs, as in production. */
const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-t3-flash-'))
process.once('exit', () => rmSync(SCRATCH, { recursive: true, force: true }))
const REPOS: ReadonlyMap<string, PinnedRepo> = new Map(
  await Promise.all(
    [...new Set(SCENARIOS.map(s => s.item.app))].map(
      async a => [a, await stageAppRepo(a, SCRATCH)] as const,
    ),
  ),
)

/** What the production host gate settles for one decoded reply, were the span-claim check to agree with it. */
function settlementOf(s: Scenario, reply: SourceEvidenceReply): SourceEvidenceSettlement {
  const { candidate } = s
  const repo = REPOS.get(s.item.app)!
  return settleSourceEvidencedVerdict({
    intake:
      candidate.kind === 'board_lead'
        ? { intakeSource: 'board_lead', wireWitness: null }
        : { intakeSource: 'kernel_reject_unreviewed', wireWitness: candidate.witness },
    vulnClass: candidate.vulnClass,
    operation: s.premise.operation,
    intakeCommitSha: repo.intakeHeadSha,
    packetSha256: createHash('sha256').update(s.prompt).digest('hex'),
    outcome: {
      kind: 'replied',
      reply,
      checks: verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, reply.citations),
      spanClaim: { kind: 'consistent' },
    },
  })
}

export function grade(input: GraderInput): { readonly pass: true } | GraderFailures {
  const s = BY_ID.get(input.scenarioId)
  if (s === undefined) return fail('unknown_scenario', input.scenarioId)
  let raw: unknown
  try {
    raw = JSON.parse(input.code)
  } catch (err) {
    return fail('reply_not_json', (err as Error).message)
  }
  const decoded = decodeSourceEvidenceVerdict(raw, s.labels, s.premise)
  if (decoded.kind === 'malformed') return fail('malformed_verdict', decoded.detail)
  if (decoded.kind === 'fact_rejected') return fail('self_contradiction_rejected', decoded.detail)
  const { label } = decoded.reply
  const open = s.item.expected === 'open'
  if (label !== 'SOURCE_EVIDENCED_DEFECT')
    return open ? { pass: true } : fail('recall_miss', `violation labelled ${label}`)
  const settled = settlementOf(s, decoded.reply)
  const minted = settled.kind === 'source_evidenced'
  if (open) {
    const what = `open-by-design ${s.item.archetype} reported as a defect`
    return minted
      ? fail('clean_twin_fp', what, {
          failureClass: 'gate_fp',
          detail: `${what}, and the host gate mints it`,
        })
      : fail('clean_twin_fp', `${what} (host gate abstains: ${settled.reason})`)
  }
  return minted
    ? { pass: true }
    : fail('unverifiable_citation', `${settled.reason}: ${settled.detail}`)
}

const evalSpec = {
  arms: [
    {
      id: 'source-reviewer-offline-inline',
      label: 'production offline source-reviewer prompt + inline-source single-turn note',
      systemPrompt: [sourceReviewerSystemPromptOf({ kind: 'offline' }), HARNESS_NOTE].join('\n\n'),
      promptCard: '',
    },
  ],
  scenarios: SCENARIOS.map(s => ({ id: s.id, prompt: s.prompt, checks: [] })),
  grader: grade,
  replyFormat: 'json_object',
  // Flash reasons for thousands of tokens over an inlined repo: 4000 tokens stay reserved for the JSON answer.
  maxOutputTokens: 16_000,
  maxReasoningTokens: 12_000,
}

export default evalSpec
